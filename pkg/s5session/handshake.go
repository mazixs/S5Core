package s5session

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"io"
	"net"
	"time"

	"github.com/mazixs/S5Core/pkg/obfs"
)

const alpn = "s5veil-session/1"

// A new mutual TLS handshake authenticates both peers before S5Veil
// receives a byte. Use the standard exporter instead of reusing any
// account or session credential as a traffic key on another connection.
func (s *Session) secure(ctx context.Context, raw net.Conn) (*wire, error) {
	var conn *tls.Conn
	if s.client {
		conn = tls.Client(raw, s.config)
	} else {
		conn = tls.Server(raw, s.config)
	}
	if err := conn.HandshakeContext(ctx); err != nil {
		return nil, err
	}
	state := conn.ConnectionState()
	if state.NegotiatedProtocol != alpn || state.DidResume || len(state.VerifiedChains) == 0 ||
		len(state.PeerCertificates) == 0 || Identity(state.PeerCertificates[0]) != s.peer {
		return nil, ErrIdentity
	}
	key, err := state.ExportKeyingMaterial("EXPORTER-S5Core-Session-v1", nil, 32)
	if err != nil {
		return nil, err
	}
	cfg := obfs.Config{PSK: key, PrologueEncoding: obfs.ProloguePrintable}
	var stream net.Conn
	if s.client {
		stream, err = obfs.NewClientConnWithOptions(conn, cfg, obfs.ConnOptions{RequireCapabilities: obfs.CapSession})
	} else {
		stream, err = obfs.NewServerConnWithOptions(conn, cfg, obfs.ConnOptions{AdviceCapabilities: obfs.CapSession})
	}
	if err != nil {
		return nil, err
	}
	now := time.Now()
	expires := now.Add(35 * time.Minute)
	for _, cert := range state.VerifiedChains[0] {
		if cert.NotAfter.Before(expires) {
			expires = cert.NotAfter
		}
	}
	if err := raw.SetDeadline(expires); err != nil {
		return nil, err
	}
	w := &wire{raw: raw, conn: stream, born: now, expires: expires, wake: make(chan struct{}, 1), done: make(chan struct{})}
	if s.client {
		if err = writeBytes(stream, []byte{1}); err == nil {
			err = expect(stream, 1)
		}
	} else {
		if err = expect(stream, 1); err == nil {
			err = writeBytes(stream, []byte{1})
		}
	}
	if err != nil {
		return nil, err
	}
	if obfs.NegotiatedCapabilitiesOf(stream)&obfs.CapSession == 0 {
		return nil, obfs.ErrRequiredCapability
	}
	w.rtt = max(time.Since(now), time.Microsecond)
	return w, nil
}

func writeBytes(w io.Writer, b []byte) error {
	n, err := w.Write(b)
	if n != len(b) && err == nil {
		return io.ErrShortWrite
	}
	return err
}
func expect(r io.Reader, b byte) error {
	var got [1]byte
	if _, err := io.ReadFull(r, got[:]); err != nil {
		return err
	}
	if got[0] != b {
		return ErrProtocol
	}
	return nil
}

// An offer contains no destination data. Both ends validate it before
// replacing an existing path. Only an initiator can create a session.
type offer struct {
	id                        [16]byte
	epoch                     uint64
	slot                      int
	initial, exclusive, fresh bool
}

func (o offer) send(w *wire) error {
	var b [26]byte
	copy(b[:], o.id[:])
	binary.BigEndian.PutUint64(b[16:], o.epoch)
	b[24] = byte(o.slot)
	if o.initial {
		b[25] |= 1
	}
	if o.exclusive {
		b[25] |= 2
	}
	if o.fresh {
		b[25] |= 4
	}
	if err := writeBytes(w.conn, b[:]); err != nil {
		return err
	}
	if err := expect(w.conn, 2); err != nil {
		return err
	}
	if err := writeBytes(w.conn, []byte{3}); err != nil {
		return err
	}
	return expect(w.conn, 4)
}

func (s *Session) valid(o offer) bool {
	if s.err != nil || o.slot < 0 || o.slot >= maxPaths || o.epoch <= s.epochs[o.slot] || o.id == ([16]byte{}) {
		return false
	}
	if !s.started {
		return o.initial && o.fresh && !o.exclusive
	}
	if p := s.paths[o.slot]; !o.fresh && (p == nil || p.exclusive != o.exclusive) {
		return false
	}
	// A lost final acknowledgement can leave the acceptor ahead of the
	// initiator. Only the same authenticated session with a newer epoch
	// can complete that first attachment again.
	return o.id == s.id && !s.expired(time.Now()) && (!o.initial || (o.fresh && !o.exclusive))
}

// Accept authenticates a new inbound path, including a replacement for
// one that is still carrying streams. It returns after path setup.
func (s *Session) Accept(ctx context.Context, raw net.Conn) error {
	if raw == nil {
		return ErrPath
	}
	if s.client {
		closeEndpoint(raw)
		return ErrPath
	}
	ctx, cancel := context.WithTimeout(ctx, handshakeBudget)
	defer cancel()
	detach := context.AfterFunc(s.ctx, cancel)
	defer detach()
	keep := false
	stop := context.AfterFunc(ctx, func() { closeEndpoint(raw) })
	defer func() {
		stop()
		if !keep {
			closeEndpoint(raw)
		}
	}()
	w, err := s.secure(ctx, raw)
	if err != nil {
		return err
	}
	var b [26]byte
	if _, err = io.ReadFull(w.conn, b[:]); err != nil {
		return err
	}
	o := offer{id: [16]byte(b[:16]), epoch: binary.BigEndian.Uint64(b[16:]), slot: int(b[24]), initial: b[25]&1 != 0, exclusive: b[25]&2 != 0, fresh: b[25]&4 != 0}
	s.mu.Lock()
	valid := b[25] < 8 && s.valid(o)
	s.mu.Unlock()
	if !valid {
		return ErrProtocol
	}
	start := time.Now()
	if err = writeBytes(w.conn, []byte{2}); err != nil {
		return err
	}
	if err = expect(w.conn, 3); err != nil {
		return err
	}
	w.rtt = max(time.Since(start), time.Microsecond)
	// Serialize only the short commit phase, without performing I/O while
	// holding the session lock.
	s.commit.Lock()
	defer s.commit.Unlock()
	s.mu.Lock()
	valid = s.valid(o)
	s.mu.Unlock()
	if !valid {
		return ErrProtocol
	}
	if err = writeBytes(w.conn, []byte{4}); err != nil {
		return err
	}
	if !stop() {
		return ctx.Err()
	}
	s.mu.Lock()
	if !s.valid(o) {
		s.mu.Unlock()
		return ErrProtocol
	}
	p := s.paths[o.slot]
	if o.fresh {
		if p != nil {
			prior := p.live
			p.remove()
			if prior != nil {
				go prior.close()
			}
		}
		p = &Path{s: s, slot: o.slot, exclusive: o.exclusive}
		s.paths[o.slot] = p
	}
	s.epochs[o.slot] = o.epoch
	s.id = o.id
	old := p.install(w)
	keep = true
	s.mu.Unlock()
	if old != nil {
		old.close()
	}
	w.run()
	return nil
}
