// Package s5session adds optional bidirectional streams to authenticated
// S5Veil connections. The caller owns the route and listener. A Session
// belongs to one peer, one account and one routing policy for its lifetime.
package s5session

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"log/slog"
	"net"
	"strings"
	"sync"
	"time"
)

const (
	maxPaths        = 4
	slots           = 64 // half initiated by each peer
	window          = 64 << 10
	chunk           = 8 << 10
	resumeWindow    = 20 * time.Second
	handshakeBudget = 8 * time.Second
)

var (
	ErrDenied   = errors.New("s5session: service unavailable")
	ErrLimit    = errors.New("s5session: capacity exhausted")
	ErrPath     = errors.New("s5session: path unavailable")
	ErrExpired  = errors.New("s5session: session expired")
	ErrProtocol = errors.New("s5session: invalid exchange")
	ErrIdentity = errors.New("s5session: peer identity mismatch")
)

// Peer identifies one exact leaf certificate. Both ends also verify the
// chain with the configured CAs on every connection.
type Peer [sha256.Size]byte

func Identity(cert *x509.Certificate) Peer { return sha256.Sum256(cert.Raw) }

// Route opens an unshared byte stream, for example through a local
// S5Core SOCKS5 client. Cancellation must stop an in-progress dial.
type Route func(context.Context) (net.Conn, error)

// Handler receives only explicitly authorized streams. Returning closes
// the stream. Honor cancellation when a service is revoked.
type Handler func(context.Context, net.Conn)

type service struct {
	ctx context.Context
	run Handler
}

// Session never opens a listener. Connect and Accept take ownership of
// each path, including a failed authentication attempt.
type Session struct {
	client bool
	ready  chan struct{}
	config *tls.Config
	peer   Peer
	ctx    context.Context
	cancel context.CancelFunc

	mu, commit     sync.Mutex
	err            error
	id             [16]byte
	started        bool
	offline        time.Time
	paths          [maxPaths]*Path
	epochs         [maxPaths]uint64
	streams        [slots]*Stream
	last, finished [slots]uint64
	services       map[string]*service
	handlers       int
}

// NewClient prepares the initiator. Call Connect to establish the first path.
func NewClient(ctx context.Context, cfg *tls.Config, peer Peer) (*Session, error) {
	return newSession(ctx, cfg, peer, true)
}

// NewServer prepares one inbound peer. Pass its initial connection and
// later connections to Accept on the same instance.
func NewServer(ctx context.Context, cfg *tls.Config, peer Peer) (*Session, error) {
	return newSession(ctx, cfg, peer, false)
}

func newSession(ctx context.Context, cfg *tls.Config, peer Peer, client bool) (*Session, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if cfg == nil || cfg.InsecureSkipVerify || peer == (Peer{}) || cfg.GetConfigForClient != nil ||
		(cfg.MaxVersion != 0 && cfg.MaxVersion < tls.VersionTLS13) || cfg.MinVersion > tls.VersionTLS13 ||
		(client && cfg.ServerName == "") || (!client && cfg.ClientCAs == nil) {
		return nil, ErrIdentity
	}
	tc := cfg.Clone()
	tc.MinVersion, tc.MaxVersion = tls.VersionTLS13, tls.VersionTLS13
	tc.NextProtos = []string{alpn}
	tc.ClientSessionCache = nil
	tc.SessionTicketsDisabled = true
	if !client {
		tc.ClientAuth = tls.RequireAndVerifyClientCert
	}
	life, cancel := context.WithCancel(ctx)
	s := &Session{ready: make(chan struct{}), ctx: life, cancel: cancel, client: client, peer: peer, config: tc, services: make(map[string]*service)}
	if client {
		rand.Read(s.id[:])
	}
	go s.maintain()
	return s, nil
}

func (s *Session) Done() <-chan struct{} { return s.ctx.Done() }

// Err reports a terminal error. A path can disconnect and return while
// this remains nil.
func (s *Session) Err() error { s.mu.Lock(); defer s.mu.Unlock(); return s.err }

func (s *Session) Close() error { s.shutdown(net.ErrClosed); return nil }

func (s *Session) shutdown(err error) {
	s.mu.Lock()
	if s.err != nil {
		s.mu.Unlock()
		return
	}
	s.err = err
	s.cancel()
	var old []*wire
	for _, p := range s.paths {
		if p != nil && p.live != nil {
			old = append(old, p.live)
			p.live = nil
		}
	}
	for _, st := range s.streams {
		if st != nil {
			st.finish(err)
		}
	}
	clear(s.services)
	s.mu.Unlock()
	for _, w := range old {
		w.close()
	}
}

// Endpoint errors can include private addresses. Keep cleanup diagnostics
// local and avoid copying those errors into the application log.
func closeEndpoint(c io.Closer) {
	if err := c.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
		slog.Debug("Session endpoint did not close cleanly")
	}
}

func validName(name string) bool {
	if len(name) == 0 || len(name) > 255 {
		return false
	}
	for i := range len(name) {
		if name[i] < 33 || name[i] > 126 {
			return false
		}
	}
	return true
}

// Publish permits this peer to open one exact service. The returned
// revocation function rejects future opens and aborts ongoing calls.
func (s *Session) Publish(name string, handler Handler) (revoke func(), err error) {
	if strings.HasPrefix(name, "tcp/") || strings.HasPrefix(name, "udp/") {
		return nil, ErrDenied
	}
	return s.publish(name, handler)
}

func (s *Session) publish(name string, handler Handler) (revoke func(), err error) {
	if !validName(name) || handler == nil {
		return nil, ErrDenied
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.err != nil {
		return nil, s.err
	}
	if s.services[name] != nil {
		return nil, ErrDenied
	}
	// A handler may still be draining bytes to its local service after both
	// protocol directions finished and the stream slot was reused.
	ctx, cancel := context.WithCancel(s.ctx)
	entry := &service{ctx: ctx, run: handler}
	s.services[name] = entry
	return func() {
		cancel()
		s.mu.Lock()
		defer s.mu.Unlock()
		if s.services[name] != entry {
			return
		}
		delete(s.services, name)
		for _, st := range s.streams {
			if st != nil && st.handler == entry {
				st.abort(ErrDenied)
			}
		}
	}, nil
}

func (s *Session) owns(id uint64) bool { return (id&1 == 1) == s.client }

// Open requests a shared stream. The peer must publish its name first.
func (s *Session) Open(ctx context.Context, name string) (*Stream, error) {
	return s.open(ctx, name, nil)
}

// OpenIsolated opens a separate path for one stream, keeping its writes
// and retransmissions independent of the shared queues.
func (s *Session) OpenIsolated(ctx context.Context, name string) (*Stream, error) {
	if !validName(name) {
		return nil, ErrDenied
	}
	s.mu.Lock()
	w := s.choose()
	if w == nil || !s.client {
		s.mu.Unlock()
		return nil, ErrPath
	}
	dial := w.path.dial
	s.mu.Unlock()
	p, err := s.connect(ctx, dial, true)
	if err != nil {
		return nil, err
	}
	st, err := s.open(ctx, name, p)
	if err != nil {
		closeEndpoint(p)
	}
	return st, err
}

func (s *Session) open(ctx context.Context, name string, exclusive *Path) (*Stream, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if !validName(name) {
		return nil, ErrDenied
	}
	if !s.client {
		// A reverse OPEN can arrive as soon as the initiator reads the final
		// acknowledgement, before Accept schedules its reader.
		select {
		case <-s.ready:
		case <-s.ctx.Done():
			return nil, net.ErrClosed
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.err != nil {
		return nil, s.err
	}
	w := s.choose()
	if exclusive != nil {
		w = exclusive.live
	}
	if w == nil {
		return nil, ErrPath
	}
	for i, st := range s.streams {
		if st != nil || !s.owns(uint64(i)) {
			continue
		}
		id := s.last[i] + slots
		if s.last[i] == 0 {
			id += uint64(i)
		}
		st = s.newStream(id, name, nil, w)
		for !st.accepted && st.err == nil {
			if err := st.wait(ctx, time.Time{}); err != nil {
				st.abort(err)
				return nil, err
			}
		}
		if st.err != nil {
			return nil, st.err
		}
		return st, nil
	}
	return nil, ErrLimit
}
