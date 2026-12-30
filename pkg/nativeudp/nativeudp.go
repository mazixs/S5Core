// Package nativeudp carries independent, authenticated datagrams for one
// SOCKS5 UDP association. A lost datagram never blocks a later one.
package nativeudp

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"log/slog"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/mazixs/S5Core/internal/udpbuf"
	"github.com/mazixs/S5Core/pkg/veil"
)

// Sizes on the wire (docs/veil-spec.md, 10.7). MaxWire is the longest
// datagram either side sends. BaseWire is the size every path is taken to
// carry, BASE_PLPMTU of RFC 8899. Below FloorWire the smallest QUIC packet
// with the SOCKS5 header of an IPv6 address does not fit, which the client
// reports.
const (
	MaxWire   = 1400
	BaseWire  = 1200
	FloorWire = 1200 + 22 + 8 + 2 + 16
)

const (
	KindData     byte = 1
	KindProbe    byte = 2
	KindProbeAck byte = 3
)

// ProbeHeard is the flag of a probe from a client that hears the server
// natively; a probe without it asks only whether the path works. A client of
// 2.3.0-rc1 sends it as the whole payload.
const ProbeHeard byte = 1

const (
	lookAhead  = 512
	lookBehind = 64
	// window is every counter a session can still accept.
	window = lookAhead + lookBehind
)

// A 128-packet wave can arrive in a millisecond. Allow up to 64 admissions
// above the steady backlog per wave. Buffers are borrowed on demand.
const (
	dataQueueSteady = 64
	dataQueueBurst  = 128
	dataQueueRearm  = dataQueueSteady / 2
)

var ErrPacket = errors.New("nativeudp: invalid or replayed datagram")

// ErrPayloadTooLarge leaves the association usable. A concurrent limit
// change can make a previously checked payload too large; use TCP fallback.
var ErrPayloadTooLarge = errors.New("nativeudp: payload exceeds current limit")

// Packet is a verified application datagram. A packet from a hub holds a
// pooled buffer, and Data is valid until Release. Counter is the sender's
// counter of it, which orders what the client says by UDP against what it
// says by the control connection (docs/veil-spec.md, 10.6).
type Packet struct {
	Kind    byte
	Data    []byte
	Counter uint64
	buf     *[MaxWire]byte
}

// Release returns the packet's buffer. A packet from Open has none.
func (p Packet) Release() {
	if p.buf != nil {
		wirePool.Put(p.buf)
	}
}

var wirePool = sync.Pool{New: func() any { return new([MaxWire]byte) }}

// Session uses one counter space per direction and a keyed, changing tag to
// hide both the session identifier and the packet number on the wire.
type Session struct {
	keys      veil.DatagramKeys
	sendTag   tagger
	recvTag   tagger
	sendMu    sync.Mutex
	send      uint64
	sendNonce [12]byte
	sendAAD   [8]byte
	recvMu    sync.Mutex
	recvNonce [12]byte
	recvAAD   [8]byte
	recvHigh  uint64
	recvAny   bool
	recvTop   uint64
	recvTags  map[[8]byte]uint64
	// recvRing holds the tag of every counter in the window, received or
	// not, at counter % window: the window moves without computing a tag
	// twice or walking the map.
	recvRing [window][8]byte
	// loss is what the window made of the peer's counters. gotTop is the
	// highest counter received plus one, not recvHigh: a resync moves
	// recvHigh past counters that never came, and one of them coming is not
	// late.
	loss    Loss
	gotTop  uint64
	answers atomic.Pointer[route]
	// Data packets discarded after reception, protected by recvMu.
	dataQueueDrops uint64
	// Only the hub reader changes this bounded return-path proof state.
	candidate        route
	routeToken       [16]byte
	routeExpires     time.Time
	routeChallengeAt time.Time
	legacyPeer       netip.Addr
	packets          chan Packet
	burstUsed        int // admissions above the steady backlog, hub reader only
	heard            chan struct{}
	// heardTop is the highest counter of a heard probe plus one: probes that
	// come while one is pending share one wake, and the newest must survive.
	heardTop atomic.Uint64
	closed   atomic.Bool
	// resynced is the last resync the hub made, under recvMu.
	resynced time.Time
	// limit is the longest datagram this side puts on the wire, 0 for
	// MaxWire until SetLimit.
	limit      atomic.Int32
	negotiated atomic.Uint64
}

func NewSession(keys veil.DatagramKeys) *Session {
	return newSession(keys, dataQueueSteady)
}

func newSession(keys veil.DatagramKeys, queue int) *Session {
	s := &Session{keys: keys, recvTop: lookAhead, recvTags: make(map[[8]byte]uint64, window), packets: make(chan Packet, queue), heard: make(chan struct{}, 1)}
	s.sendTag = newTagger(keys.SendTag)
	s.recvTag = newTagger(keys.RecvTag)
	for i := uint64(0); i < lookAhead; i++ {
		t := s.recvTag.tag(i)
		s.recvTags[t] = i
		s.recvRing[i%window] = t
	}
	return s
}

// low is the lowest counter still accepted once high has been received.
func low(high uint64) uint64 {
	if high < lookBehind {
		return 0
	}
	return high - lookBehind
}

// tagger is HMAC-SHA256 for exactly eight bytes. Fixed-size blocks avoid
// constructing a hash.Hash and allocating on every game datagram.
type tagger struct{ inner, outer [64]byte }

func newTagger(key [32]byte) tagger {
	var t tagger
	for i := range t.inner {
		var b byte
		if i < len(key) {
			b = key[i]
		}
		t.inner[i] = b ^ 0x36
		t.outer[i] = b ^ 0x5c
	}
	return t
}

func (t *tagger) tag(counter uint64) [8]byte {
	var inner [72]byte
	copy(inner[:64], t.inner[:])
	binary.BigEndian.PutUint64(inner[64:], counter)
	sum := sha256.Sum256(inner[:])
	var outer [96]byte
	copy(outer[:64], t.outer[:])
	copy(outer[64:], sum[:])
	sum = sha256.Sum256(outer[:])
	var result [8]byte
	copy(result[:], sum[:8])
	return result
}

// Limit is the longest datagram this side puts on the wire.
func (s *Session) Limit() int {
	if v := s.negotiated.Load(); v != 0 {
		return int(v & 0xffff)
	}
	if l := s.limit.Load(); l != 0 {
		return int(l)
	}
	return MaxWire
}

// SetLimit bounds what this side puts on the wire to the limit the probes
// found, brought within BaseWire and MaxWire. The limit is set once: it
// reports whether this call set it.
func (s *Session) SetLimit(wire int) bool {
	return s.limit.CompareAndSwap(0, int32(min(max(wire, BaseWire), MaxWire)))
}

// NegotiatedLimit returns the last accepted recovery generation and limit.
func (s *Session) NegotiatedLimit() (uint32, int) {
	v := s.negotiated.Load()
	return uint32(v >> 16), int(v & 0xffff)
}

// ApplyProbeLimit accepts authenticated proposals monotonically. A repeated
// generation can only repeat its original value; delayed proposals cannot
// overwrite a newer generation. Legacy peers keep the one-shot contract.
func (s *Session) ApplyProbeLimit(p ExtendedProbe) bool {
	if p.Limit == 0 {
		return false
	}
	if p.Generation == 0 {
		return s.SetLimit(p.Limit)
	}
	if p.Limit < BaseWire || p.Limit > MaxWire {
		return false
	}
	value := uint64(p.Generation)<<16 | uint64(p.Limit)
	for {
		old := s.negotiated.Load()
		if uint32(old>>16) >= p.Generation {
			return old == value
		}
		if s.negotiated.CompareAndSwap(old, value) {
			return true
		}
	}
}

// overhead is what the wire adds to a payload: the tag, the kind, the pad
// length and the AEAD tag.
func (s *Session) overhead() int { return 8 + 2 + s.keys.Send.Overhead() }

// MaxPayload is the longest payload Seal takes.
func (s *Session) MaxPayload() int { return s.Limit() - s.overhead() }

// Seal appends a whole wire datagram to dst. The caller must not reuse dst
// while sending it. An oversized payload returns ErrPacket.
func (s *Session) Seal(dst []byte, kind byte, payload []byte) ([]byte, error) {
	return s.sealDatagram(dst, kind, payload, ErrPacket)
}

// SealWithLimitError is like Seal but returns ErrPayloadTooLarge for a
// payload that must use the TCP fallback.
func (s *Session) SealWithLimitError(dst []byte, kind byte, payload []byte) ([]byte, error) {
	return s.sealDatagram(dst, kind, payload, ErrPayloadTooLarge)
}

func (s *Session) sealDatagram(dst []byte, kind byte, payload []byte, limitError error) ([]byte, error) {
	if kind != KindData && kind != KindProbe && kind != KindProbeAck {
		return nil, ErrPacket
	}
	limit := s.MaxPayload()
	if len(payload) > limit {
		return nil, limitError
	}
	return s.seal(dst, kind, payload, 0, min(32, limit-len(payload)))
}

// seal appends the datagram of kind that carries data, then fill zero bytes,
// then 1 to space bytes of random padding, or none when space is 0.
func (s *Session) seal(dst []byte, kind byte, data []byte, fill, space int) ([]byte, error) {
	s.sendMu.Lock()
	defer s.sendMu.Unlock()
	if s.send == ^uint64(0) {
		return nil, ErrPacket
	}
	counter := s.send
	s.send++
	t := s.sendTag.tag(counter)
	s.sendAAD = t
	binary.BigEndian.PutUint64(s.sendNonce[4:], counter)
	pad := 0
	if space > 0 {
		var draw [1]byte
		if _, err := rand.Read(draw[:]); err != nil {
			return nil, err
		}
		pad = 1 + int(draw[0])%space
	}
	var padding [32]byte
	if _, err := rand.Read(padding[:pad]); err != nil {
		return nil, err
	}
	dst = append(dst, t[:]...)
	dst = append(dst, kind)
	dst = append(dst, data...)
	dst = append(dst, make([]byte, fill)...)
	dst = append(dst, padding[:pad]...)
	dst = append(dst, byte(pad))
	// Seal in place: plaintext begins immediately after the tag.
	plain := dst[len(dst)-len(data)-fill-pad-2:]
	return s.keys.Send.Seal(dst[:len(dst)-len(plain)], s.sendNonce[:], plain, s.sendAAD[:]), nil
}

// SealWrite seals one datagram into a pooled buffer and hands it to write,
// which must be done with it when it returns.
func (s *Session) SealWrite(kind byte, payload []byte, write func([]byte) error) error {
	return s.sealWriteDatagram(kind, payload, ErrPacket, write)
}

// SealWriteWithLimitError is like SealWrite but distinguishes ErrPayloadTooLarge.
func (s *Session) SealWriteWithLimitError(kind byte, payload []byte, write func([]byte) error) error {
	return s.sealWriteDatagram(kind, payload, ErrPayloadTooLarge, write)
}

func (s *Session) sealWriteDatagram(kind byte, payload []byte, limitError error, write func([]byte) error) error {
	b := wirePool.Get().(*[MaxWire]byte)
	defer wirePool.Put(b)
	wire, err := s.sealDatagram(b[:0], kind, payload, limitError)
	if err != nil {
		return err
	}
	return write(wire)
}

// Open authenticates before moving the replay window. Failed packets cannot
// claim a counter or move a client to a different source address. It decrypts
// in place, so wire is overwritten whenever its tag is known, even when the
// packet then fails authentication.
func (s *Session) Open(wire []byte) (Packet, error) {
	p, counter, err := s.claim(wire)
	if err == nil {
		s.settle(counter, nil)
		p.Counter = counter
	}
	return p, err
}

// claim authenticates a datagram and takes its counter, so that a replay is
// refused, without moving the window. Both authentication and tag generation
// run outside the shared hub lock; only publishing index changes holds it.
func (s *Session) claim(wire []byte) (Packet, uint64, error) {
	var p Packet
	if len(wire) < 8+2+s.keys.Recv.Overhead() || len(wire) > MaxWire {
		return p, 0, ErrPacket
	}
	var t [8]byte
	copy(t[:], wire[:8])
	s.recvMu.Lock()
	defer s.recvMu.Unlock()
	counter, ok := s.recvTags[t]
	if !ok {
		return p, 0, ErrPacket
	}
	s.recvAAD = t
	binary.BigEndian.PutUint64(s.recvNonce[4:], counter)
	plain, err := s.keys.Recv.Open(wire[8:8], s.recvNonce[:], wire[8:], s.recvAAD[:])
	if err != nil || len(plain) < 2 {
		return p, 0, ErrPacket
	}
	pad := int(plain[len(plain)-1])
	if pad > 32 || pad > len(plain)-2 {
		return p, 0, ErrPacket
	}
	if plain[0] != KindData && plain[0] != KindProbe && plain[0] != KindProbeAck {
		return p, 0, ErrPacket
	}
	delete(s.recvTags, t)
	return Packet{Kind: plain[0], Data: plain[1 : len(plain)-1-pad]}, counter, nil
}

// settle moves the window past a claimed counter and reports whether it is
// the newest received, and whether it is still in the window: a resync
// between claim and settle may have moved the window past it. moved hears of
// every tag retired below the window or added above it.
func (s *Session) settle(counter uint64, moved func(tag [8]byte, added bool)) (newest, kept bool) {
	s.recvMu.Lock()
	defer s.recvMu.Unlock()
	return s.settleLocked(counter, moved)
}

func (s *Session) settleLocked(counter uint64, moved func(tag [8]byte, added bool)) (newest, kept bool) {
	newest = !s.recvAny || counter > s.recvHigh
	s.recvAny = true
	if counter < s.gotTop {
		s.loss.Late++
	} else {
		s.gotTop = counter + 1
	}
	s.advance(counter, moved)
	return newest, counter >= low(s.recvHigh)
}

// advance makes high the highest counter received, when it is higher:
// the tags below the new low are retired and the look-ahead is filled up to
// high+lookAhead. A resync can move high past the whole window, and then
// every old tag goes and no tag is computed twice.
func (s *Session) advance(high uint64, moved func(tag [8]byte, added bool)) {
	if high > s.recvHigh {
		from := low(s.recvHigh)
		s.recvHigh = high
		for c := from; c < min(low(high), s.recvTop); c++ {
			retired := s.recvRing[c%window]
			// A received counter's tag went with its claim, so a tag still
			// here is a counter lost. The length tells without a lookup.
			n := len(s.recvTags)
			delete(s.recvTags, retired)
			s.loss.Lost += uint64(n - len(s.recvTags))
			if moved != nil {
				moved(retired, false)
			}
		}
		// The counters a resync jumped over never had a tag.
		if l := low(high); l > s.recvTop {
			s.loss.Lost += l - s.recvTop
		}
	}
	for c := max(s.recvTop, low(s.recvHigh)); c < s.recvHigh+lookAhead; c++ {
		added := s.recvTag.tag(c)
		s.recvTags[added] = c
		s.recvRing[c%window] = added
		if moved != nil {
			moved(added, true)
		}
	}
	s.recvTop = s.recvHigh + lookAhead
}

// Next is the counter the next sealed datagram gets.
func (s *Session) Next() uint64 {
	s.sendMu.Lock()
	defer s.sendMu.Unlock()
	return s.send
}

// Resync takes the peer's word for the counter it sends next, which it gives
// by the control connection when the path failed: past lookAhead datagrams
// lost in a row no tag would match again. The window moves only forward, so
// a stale or repeated resync changes nothing, and the counters below next
// that are still in the window stay acceptable once.
func (s *Session) Resync(next uint64) { s.resync(next, nil) }

func (s *Session) resync(next uint64, moved func(tag [8]byte, added bool)) {
	if next == 0 || next > ^uint64(0)-lookAhead {
		return
	}
	s.recvMu.Lock()
	defer s.recvMu.Unlock()
	s.resyncLocked(next, moved)
}

func (s *Session) resyncLocked(next uint64, moved func(tag [8]byte, added bool)) {
	if next == 0 || next > ^uint64(0)-lookAhead {
		return
	}
	if s.recvAny && next-1 <= s.recvHigh {
		return
	}
	s.recvAny = true
	s.advance(next-1, moved)
}

// Loss is what the receive window made of the peer's datagrams, probes
// included (docs/veil-spec.md, 10.6). Replays, foreign tags and datagrams
// that fail authentication count in neither field.
type Loss struct {
	// Lost are the counters that left the window without coming, the ones a
	// resync jumped over among them.
	Lost uint64
	// Late are the datagrams that came after one with a higher counter.
	Late uint64
}

// Loss is what the window has counted so far. A counter still in the window
// is not lost: it may yet come.
func (s *Session) Loss() Loss {
	s.recvMu.Lock()
	defer s.recvMu.Unlock()
	return s.loss
}

// FinalLoss is Loss for an association that has ended: a counter still in the
// window is lost as well when it has not come and a later one came or a
// resync passed it. Hub.Remove takes those into Loss, and from then on
// neither changes.
func (s *Session) FinalLoss() Loss {
	s.recvMu.Lock()
	defer s.recvMu.Unlock()
	l := s.loss
	if !s.closed.Load() {
		l.Lost += s.missing()
	}
	return l
}

// missing counts the counters from the bottom of the window to recvHigh that
// have not come. The peer sealed every one: recvHigh came, or is below the
// counter a resync gave.
func (s *Session) missing() uint64 {
	if !s.recvAny {
		return 0
	}
	var n uint64
	for c := low(s.recvHigh); c <= s.recvHigh; c++ {
		if _, ok := s.recvTags[s.recvRing[c%window]]; ok {
			n++
		}
	}
	return n
}

func (s *Session) Packets() <-chan Packet { return s.packets }

// DataQueueDrops counts verified data packets refused by this session's
// input queue, including when its burst allowance runs out. Each part of a
// split datagram counts separately, before reassembly. The packets arrived,
// so they are not part of Loss. Hub.Remove freezes the count.
func (s *Session) DataQueueDrops() uint64 {
	s.recvMu.Lock()
	defer s.recvMu.Unlock()
	return s.dataQueueDrops
}

// Heard receives when a probe says the client hears the server natively.
// Probes that come while one is pending add nothing to it but their counter:
// HeardCounter is the highest of them.
func (s *Session) Heard() <-chan struct{} { return s.heard }

// HeardCounter is the highest counter of a probe that said the client hears
// the server, once Heard has received.
func (s *Session) HeardCounter() uint64 { return s.heardTop.Load() - 1 }

func (s *Session) hear(counter uint64) {
	for top := s.heardTop.Load(); counter+1 > top; top = s.heardTop.Load() {
		if s.heardTop.CompareAndSwap(top, counter+1) {
			break
		}
	}
	select {
	case s.heard <- struct{}{}:
	default:
	}
}

func (s *Session) Peer() (netip.AddrPort, bool) {
	r := s.answers.Load()
	if r == nil {
		return netip.AddrPort{}, false
	}
	return r.peer, true
}

// route is where the answers go: the client's address, and the hub's address
// it wrote to with the control message that answers from it. The two move
// together: a client that moved wrote from a new address and, on a host with
// several, possibly to another one of the hub's.
type route struct {
	peer netip.AddrPort
	from netip.Addr // zero where the kernel picks the source
	oob  []byte
}

// Hub is the single UDP socket shared by all native associations on a node.
// Unknown tags, failed AEAD and replays are silently discarded.
type Hub struct {
	monitor             udpbuf.Monitor
	conn                *net.UDPConn
	source              sourceFamily
	mu                  sync.Mutex
	sessions            map[*Session]struct{}
	index               map[[8]byte]*Session
	spent               map[[8]byte]*Session
	accepted            atomic.Uint64
	tagDrops            atomic.Uint64
	replayDrops         atomic.Uint64
	authDrops           atomic.Uint64
	readErrors          atomic.Uint64
	dataEnqueued        atomic.Uint64
	dataQueueDrops      atomic.Uint64
	probeACKQueueDrops  atomic.Uint64
	probeACKWriteErrors atomic.Uint64
	logger              *slog.Logger
	// write is writeTo on the hub's socket; a test stalls it.
	write func(wire, oob []byte, to netip.AddrPort) error
	// acks are the probes that wait for their answers. The reader does not
	// write them itself: a write that waits for the socket would stop the
	// reception of every session.
	acks chan ackRequest
	// loss is the sessions' Loss summed, under mu, which every move of a
	// session's window already takes; a removed session leaves its final one.
	loss Loss
}

// ackRequest is a probe to answer, and how long it was on the wire.
type ackRequest struct {
	s         *Session
	probe     ExtendedProbe
	extended  bool
	wire      int
	route     *route
	challenge bool
	token     [16]byte
}

// Stats is a cumulative, bounded-label view of the native UDP endpoint.
type Stats struct {
	Accepted, TagDrops, ReplayDrops, AuthDrops, ReadErrors uint64
	Active                                                 int
}

// ExtendedStats adds queue, write and loss counters to Stats.
type ExtendedStats struct {
	Stats
	DataEnqueued, DataQueueDrops, ProbeACKQueueDrops uint64
	ProbeACKWriteErrors                              uint64
	// Lost and Late are the Loss of every session summed, with the final
	// one of a removed session.
	Lost, Late uint64
}

// Stats returns the original counters of the endpoint.
func (h *Hub) Stats() Stats {
	h.mu.Lock()
	active := len(h.sessions)
	h.mu.Unlock()
	return h.stats(active)
}

func (h *Hub) stats(active int) Stats {
	return Stats{
		Accepted: h.accepted.Load(), TagDrops: h.tagDrops.Load(), ReplayDrops: h.replayDrops.Load(),
		AuthDrops: h.authDrops.Load(), ReadErrors: h.readErrors.Load(), Active: active,
	}
}

// ExtendedStats returns all current endpoint counters.
func (h *Hub) ExtendedStats() ExtendedStats {
	h.mu.Lock()
	active, loss := len(h.sessions), h.loss
	h.mu.Unlock()
	return ExtendedStats{
		Stats:        h.stats(active),
		DataEnqueued: h.dataEnqueued.Load(), DataQueueDrops: h.dataQueueDrops.Load(),
		ProbeACKQueueDrops:  h.probeACKQueueDrops.Load(),
		ProbeACKWriteErrors: h.probeACKWriteErrors.Load(),
		Lost:                loss.Lost, Late: loss.Late,
	}
}

// Listen opens the hub. logger gets the socket's read errors; nil discards
// them, and Stats counts them either way.
func Listen(addr string, logger *slog.Logger) (*Hub, error) {
	a, err := net.ResolveUDPAddr("udp", addr)
	if err != nil {
		return nil, err
	}
	c, err := udpbuf.ListenServerUDP("udp", a)
	if err != nil {
		return nil, err
	}
	if err := DontFragment(c); err != nil && logger != nil {
		logger.Warn("Native UDP socket may fragment datagrams longer than the path", "error", err)
	}
	return serve(c, a.IP == nil || a.IP.IsUnspecified(), logger), nil
}

// serve reads c. On a wildcard address the kernel picks the source of an
// answer by the route back to the client, which on a host with a second
// address is not always the one the client wrote to; the client's connected
// socket drops such an answer, and so does a NAT in front of it (finding 4 of
// the 2.3 review). The hub then answers from the address each datagram came
// to.
func serve(c *net.UDPConn, wildcard bool, logger *slog.Logger) *Hub {
	if logger == nil {
		logger = slog.New(slog.DiscardHandler)
	}
	h := &Hub{monitor: udpbuf.NewMonitor(logger, "native_ingress"), conn: c, sessions: make(map[*Session]struct{}), index: make(map[[8]byte]*Session), spent: make(map[[8]byte]*Session), logger: logger}
	h.write = func(wire, oob []byte, to netip.AddrPort) error { return writeTo(c, wire, oob, to) }
	h.acks = make(chan ackRequest, ackQueue)
	if wildcard {
		var err error
		h.source, err = askForDestination(c)
		if err != nil {
			logger.Warn("Native UDP cannot read destination addresses, the kernel will choose the reply source", "error", err)
		}
	}
	go h.read()
	go h.answer()
	return h
}

// ackQueue is how many probes may wait for their answers. A probe past it
// goes unanswered, as a lost one would: the client counts three in a row
// before it gives up on the path.
const ackQueue = 256

func (h *Hub) answer() {
	for a := range h.acks {
		r := a.route
		if r == nil {
			r = a.s.answers.Load()
		}
		if r == nil || a.s.closed.Load() {
			continue
		}
		write := func(wire []byte) error { return h.write(wire, r.oob, r.peer) }
		var err error
		if a.challenge {
			err = a.s.SealWriteChallenge(a.token, a.wire, write)
		} else {
			err = a.s.SealWriteExtendedAnswer(a.probe, a.extended, a.wire, write)
		}
		if err != nil {
			h.probeACKWriteErrors.Add(1)
		}
	}
}

func (h *Hub) Port() int { return h.conn.LocalAddr().(*net.UDPAddr).Port }
func (h *Hub) Close() error {
	h.monitor.Finish(h.conn)
	return h.conn.Close()
}

// Register registers keys without a trusted peer address. The initial UDP
// route requires return-path proof; legacy clients without proof cannot use
// it. To admit a legacy client's initial route, use RegisterPeer with its
// authenticated TCP peer address.
func (h *Hub) Register(keys veil.DatagramKeys) *Session {
	return h.RegisterPeer(keys, netip.Addr{})
}

// RegisterPeer permits the initial legacy route only from the authenticated
// TCP peer's IP. An unknown peer requires proof. A legacy client reconnects
// or uses TCP fallback after its mapping changes; it cannot migrate a route.
func (h *Hub) RegisterPeer(keys veil.DatagramKeys, peer netip.Addr) *Session {
	s := newSession(keys, dataQueueBurst)
	s.legacyPeer = peer.Unmap()
	h.mu.Lock()
	h.sessions[s] = struct{}{}
	for t := range s.recvTags {
		h.index[t] = s
	}
	h.mu.Unlock()
	return s
}

// Remove drops every tag of the session, all of which are in its window.
// What has not come by then is lost: FinalLoss holds from here.
func (h *Hub) Remove(s *Session) {
	// Every operation that needs both locks takes the session lock first.
	s.recvMu.Lock()
	defer s.recvMu.Unlock()
	if s.closed.Load() {
		return
	}
	missing := s.missing()
	s.loss.Lost += missing
	h.mu.Lock()
	defer h.mu.Unlock()
	h.loss.Lost += missing
	s.closed.Store(true)
	delete(h.sessions, s)
	for c := low(s.recvHigh); c < s.recvTop; c++ {
		h.forget(s, s.recvRing[c%window])
	}
}

// resyncEvery bounds the work a client can ask of the hub: a resync computes
// up to a window of tags outside the hub's lock.
const resyncEvery = 100 * time.Millisecond

// Resync is Session.Resync for a session of the hub, with the hub's index
// kept in step. A resync within resyncEvery of the last is ignored; the
// client's next one carries a later counter.
func (h *Hub) Resync(s *Session, next uint64) {
	s.recvMu.Lock()
	defer s.recvMu.Unlock()
	now := time.Now()
	if s.closed.Load() || (!s.resynced.IsZero() && now.Sub(s.resynced) < resyncEvery) {
		return
	}
	s.resynced = now
	var changes tagChanges
	was := s.loss
	s.resyncLocked(next, changes.record)
	h.mu.Lock()
	h.publish(s, &changes)
	h.count(was, s.loss)
	h.mu.Unlock()
}

// A jump retires at most one window and generates at most one window.
// The fixed buffer keeps both memory and the index publication bounded.
type tagChange struct {
	tag   [8]byte
	added bool
}
type tagChanges struct {
	entries [2 * window]tagChange
	n       int
}

func (c *tagChanges) record(tag [8]byte, added bool) {
	c.entries[c.n] = tagChange{tag, added}
	c.n++
}

// publish is called with h.mu held and the session receive lock held.
// All HMAC work has already finished before the shared index is locked.
func (h *Hub) publish(s *Session, changes *tagChanges) {
	for _, change := range changes.entries[:changes.n] {
		if change.added {
			h.index[change.tag] = s
		} else {
			h.forget(s, change.tag)
		}
	}
}

func (h *Hub) settle(s *Session, tag [8]byte, counter uint64) (newest, accepted bool) {
	s.recvMu.Lock()
	defer s.recvMu.Unlock()
	if s.closed.Load() {
		return false, false
	}
	var changes tagChanges
	was := s.loss
	newest, kept := s.settleLocked(counter, changes.record)
	h.mu.Lock()
	h.publish(s, &changes)
	h.count(was, s.loss)
	if h.index[tag] == s {
		delete(h.index, tag)
	}
	if kept {
		h.spent[tag] = s
	}
	h.mu.Unlock()
	return newest, true
}

// count adds what a session's window counted since was, with h.mu held.
func (h *Hub) count(was, now Loss) {
	h.loss.Lost += now.Lost - was.Lost
	h.loss.Late += now.Late - was.Late
}

// forget drops a tag of s from both indexes. Tags of two sessions can
// collide, so each is removed only where it still points at s.
func (h *Hub) forget(s *Session, t [8]byte) {
	if h.index[t] == s {
		delete(h.index, t)
	}
	if h.spent[t] == s {
		delete(h.spent, t)
	}
}

// Send writes a datagram to the established route. An oversized payload
// returns ErrPacket, as does a missing route.
func (h *Hub) Send(s *Session, kind byte, payload []byte) error {
	return h.send(s, kind, payload, ErrPacket)
}

// SendWithLimitError is like Send but distinguishes ErrPayloadTooLarge.
func (h *Hub) SendWithLimitError(s *Session, kind byte, payload []byte) error {
	return h.send(s, kind, payload, ErrPayloadTooLarge)
}

func (h *Hub) send(s *Session, kind byte, payload []byte, limitError error) error {
	r := s.answers.Load()
	if r == nil || s.closed.Load() {
		return ErrPacket
	}
	return s.sealWriteDatagram(kind, payload, limitError, func(wire []byte) error { return h.write(wire, r.oob, r.peer) })
}

// follow requires reception at the candidate before moving application
// replies. A member can authenticate datagrams with a spoofed source, so
// authentication alone is insufficient. Proofs expire after five seconds;
// at most one bounded challenge per second is reflected per association.
func (s *Session) follow(h *Hub, peer netip.AddrPort, from netip.Addr, probe ExtendedProbe, isProbe bool, wire int) bool {
	cur := s.answers.Load()
	if cur != nil && cur.peer == peer && cur.from == from {
		return true
	}
	moved := &route{peer: peer, from: from}
	if from.IsValid() {
		moved.oob = sourceControl(h.source, from)
	}
	if cur == nil && !probe.RouteProof && s.legacyPeer.IsValid() && peer.Addr().Unmap() == s.legacyPeer {
		s.answers.Store(moved)
		return true
	}
	if !isProbe || !probe.RouteProof {
		return false
	}
	now := time.Now()
	if probe.RouteEcho && now.Before(s.routeExpires) && s.candidate.peer == peer && s.candidate.from == from && subtle.ConstantTimeCompare(probe.RouteToken[:], s.routeToken[:]) == 1 {
		s.answers.Store(moved)
		s.candidate, s.routeExpires = route{}, time.Time{}
		return true
	}
	if probe.RouteEcho || (!s.routeChallengeAt.IsZero() && now.Sub(s.routeChallengeAt) < time.Second) {
		return false
	}
	if _, err := rand.Read(s.routeToken[:]); err != nil {
		return false
	}
	s.candidate, s.routeExpires, s.routeChallengeAt = *moved, now.Add(5*time.Second), now
	select {
	case h.acks <- ackRequest{s: s, wire: wire, route: moved, challenge: true, token: s.routeToken}:
	default:
		h.probeACKQueueDrops.Add(1)
	}
	return false
}

// Remove can run between settle and the nonblocking send. Serialize just
// the overflow case with Remove so both counters stop at the same boundary.
func (h *Hub) recordDataQueueDrop(s *Session) {
	s.recvMu.Lock()
	defer s.recvMu.Unlock()
	if !s.closed.Load() {
		s.dataQueueDrops++
		h.dataQueueDrops.Add(1)
	}
}

// read ends only when the socket is closed. Any other error is about one
// datagram or a passing shortage, and stopping would leave every client of
// the node without native while the port is still announced.
func (h *Hub) read() {
	defer close(h.acks)
	var b [MaxWire + 1]byte
	var oob [sourceSpace]byte
	var s *Session
	var failed int
	var logged time.Time
	var missingDestination bool
	for {
		n, oobn, peer, err := readFrom(h.conn, b[:], oob[:])
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			h.readErrors.Add(1)
			if time.Since(logged) >= time.Minute {
				h.logger.Warn("Native UDP read failed; still reading", "error", err)
				logged = time.Now()
			}
			// A repeating error must not spin the loop.
			if failed++; failed > 1 {
				time.Sleep(10 * time.Millisecond)
			}
			continue
		}
		h.monitor.Read(h.conn)
		failed = 0
		if n < 8 || n > MaxWire {
			h.tagDrops.Add(1)
			continue
		}
		var t [8]byte
		copy(t[:], b[:8])
		h.mu.Lock()
		s = h.index[t]
		if s == nil || s.closed.Load() {
			if h.spent[t] != nil {
				h.replayDrops.Add(1)
			} else {
				h.tagDrops.Add(1)
			}
			h.mu.Unlock()
			continue
		}
		h.mu.Unlock()
		// Authentication and receive-window HMAC work use the session lock.
		// They never run while holding the shared hub index.
		p, counter, err := s.claim(b[:n])
		if err != nil {
			h.authDrops.Add(1)
			continue
		}
		newest, accepted := h.settle(s, t, counter)
		if !accepted {
			h.tagDrops.Add(1)
			continue
		}
		h.accepted.Add(1)
		var from netip.Addr
		if h.source != sourceOff {
			var ok bool
			from, ok = destinationOf(oob[:oobn])
			if !ok && !missingDestination {
				missingDestination = true
				h.logger.Warn("Native UDP destination address missing, replies may use another source")
			}
		}
		var probe ExtendedProbe
		var extended bool
		if p.Kind == KindProbe {
			probe, extended = ParseExtendedProbe(p.Data)
		}
		cur := s.answers.Load()
		if cur == nil || cur.peer != peer || cur.from != from {
			if !newest || !s.follow(h, peer, from, probe, p.Kind == KindProbe, n) {
				continue
			}
		}
		if p.Kind == KindProbe {
			s.ApplyProbeLimit(probe)
			select {
			case h.acks <- ackRequest{s: s, probe: probe, extended: extended, wire: n, route: s.answers.Load()}:
			default:
				h.probeACKQueueDrops.Add(1)
			}
			if probe.Heard {
				s.hear(counter)
			}
			continue
		}
		if p.Kind != KindData {
			continue
		}
		// Only this goroutine enqueues. A read during a wave neither
		// cancels the remaining allowance nor earns another slot. Wait
		// for a deep drain before rearming so sustained overload settles
		// at the steady backlog even if the channel never empties.
		pending := len(s.packets)
		if pending <= dataQueueRearm {
			s.burstUsed = 0
		} else if pending >= dataQueueSteady && s.burstUsed >= dataQueueBurst-dataQueueSteady {
			h.recordDataQueueDrop(s)
			continue
		}
		buf := wirePool.Get().(*[MaxWire]byte)
		packet := Packet{Kind: KindData, Data: buf[:copy(buf[:], p.Data)], Counter: counter, buf: buf}
		select {
		case s.packets <- packet:
			if pending >= dataQueueSteady {
				s.burstUsed++
			}
			h.dataEnqueued.Add(1)
		default:
			h.recordDataQueueDrop(s)
			packet.Release()
		}
	}
}
