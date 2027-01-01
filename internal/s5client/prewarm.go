package s5client

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/rand/v2"
	"net"
	"sync"
	"time"

	"github.com/mazixs/S5Core/internal/tcptune"
)

// Prewarm (plan task R4-8) keeps at most one spare transport to the server
// open while the client is busy: a TCP connection for obfs, TCP, TLS and the
// upgrade for wss, and nothing of the obfuscation on it. A new tunnel that
// takes it skips the transport's round trips. Every spare the client does not
// use is an empty connection on the wire, so the rules keep them rare and
// bound their lifetime:
//   - a new tunnel can order a spare when it comes within
//     prewarmActivity of the one before it. At the midpoint of the age
//     range half of the spares would expire before a similar next gap;
//   - a regular replacement of an active UDP association can order the same
//     spare. A confirmed native handoff instead reserves one accepted 0x84
//     separately, so a CONNECT cannot consume it (udp_handoff.go);
//   - a spare that reaches its age is closed and not replaced; the age is
//     drawn from [prewarmAgeMin, prewarmAgeMax) and stays well inside the
//     server's 15 s handshake budget, which starts at the server's accept;
//   - a spare is taken only by a tunnel to the same transport, address and
//     WebSocket frame shape it was dialed for (spareKey).
const (
	prewarmAgeMin   = 6 * time.Second
	prewarmAgeMax   = 10 * time.Second
	prewarmActivity = (prewarmAgeMin + prewarmAgeMax) / 2
)

type prewarmPool struct {
	mu        sync.Mutex
	ctx       context.Context
	counts    *minuteCounts
	on        bool
	gen       uint64 // bumped by stop, so a fill that outlives it closes its conn
	dialing   bool
	spare     *spareConn
	lastKey   string // the key of the last new tunnel
	lastAt    stamp
	udp       udpCadence
	activeUDP [4]udpCadence
	handoff   *udpHandoff
	now       func() time.Time // the wall clock: time.Now unless a test sets it
}

// stamp is a moment by both clocks: the monotonic one stands still while a
// laptop sleeps, and a spare that crossed a sleep is as dead as its age by
// the wall clock says.
type stamp struct{ mono, wall time.Time }

func (p *prewarmPool) stamp() stamp {
	wall := time.Now()
	if p.now != nil {
		wall = p.now()
	}
	return stamp{mono: time.Now(), wall: wall.Round(0)}
}

// since is the time from s to now by the larger of the two clocks.
func (s stamp) since(now stamp) time.Duration {
	return max(now.mono.Sub(s.mono), now.wall.Sub(s.wall))
}

type spareConn struct {
	conn   net.Conn
	key    string
	born   stamp // when its dial started
	maxAge time.Duration
	expire *time.Timer
}

// spareKey is what a spare must share with the tunnel that takes it. The
// WebSocket frame shape is fixed when the transport is dialed and the server
// may advise another one.
func spareKey(cfg clientParams) string {
	if cfg.usesWS() {
		return fmt.Sprintf("%s %d-%d %dms", nativeKey(cfg), cfg.WSMinFrame, cfg.WSMaxFrame, cfg.WSMaxJitterMs)
	}
	return nativeKey(cfg)
}

// start turns the pool on until ctx ends.
func (p *prewarmPool) start(ctx context.Context, cfg clientParams) {
	if !cfg.Prewarm {
		return
	}
	p.mu.Lock()
	p.on = true
	p.ctx = ctx
	p.counts = &cfg.state().minutes
	p.mu.Unlock()
	context.AfterFunc(ctx, p.stop)
}

// stop turns the pool off and closes the spare.
func (p *prewarmPool) stop() {
	p.mu.Lock()
	p.on = false
	p.gen++
	p.lastKey, p.lastAt, p.udp = "", stamp{}, udpCadence{}
	clear(p.activeUDP[:])
	s := p.spare
	p.spare = nil
	h := p.handoff
	p.handoff = nil
	p.mu.Unlock()
	p.discard(s)
	h.discard()
}

// take is dialServer for a new tunnel: the spare when there is a fitting one,
// a fresh dial otherwise. spare says which of the two it is.
func (p *prewarmPool) take(cfg clientParams) (conn net.Conn, spare bool, err error) {
	p.mu.Lock()
	if !p.on {
		p.mu.Unlock()
		conn, err = dialServer(cfg)
		return conn, false, err
	}
	now := p.stamp()
	busy := !p.lastAt.mono.IsZero() && p.lastAt.since(now) < prewarmActivity
	key := spareKey(cfg)
	p.lastKey, p.lastAt = key, now
	s := p.spare
	p.spare = nil
	if s != nil {
		s.expire.Stop()
	}
	if busy && !p.dialing {
		p.dialing = true
		go p.fill(forSpare(p.ctx, cfg), key, p.gen)
	}
	p.mu.Unlock()

	if s != nil {
		if s.key == key && s.born.since(now) < s.maxAge && !hungUp(s.conn) {
			return s.conn, true, nil
		}
		p.discard(s)
	}
	conn, err = dialServer(cfg)
	return conn, false, err
}

// A spare belongs to the pool. Release references to any setup buffer
// and the short-lived retry deadline of the request that ordered it.
func forSpare(ctx context.Context, cfg clientParams) clientParams {
	cfg.sessionCtx, cfg.retryDialCtx = ctx, nil
	cfg.setup, cfg.requestSent, cfg.probeOffer = nil, nil, nil
	cfg.localUDPPort = 0
	return cfg
}

type udpCadence struct {
	voice     bool
	key       string
	at        stamp
	gap       time.Duration
	estimated bool // first minute, before observing an interval
}

const (
	udpGapTolerance  = time.Second
	udpSampleWindow  = 2 * time.Second
	udpSampleMinimum = 20
)

// Observe successful opens only. A short UDP lookup must not reset an
// active stream's history.
func (p *prewarmPool) observeUDP(cfg clientParams, stats *assocStats, native bool) func() {
	if !cfg.Prewarm || cfg.sessionCtx == nil || cfg.via != nil || cfg.IngressRotation {
		return func() {}
	}
	now := p.stamp()
	if native {
		ctx := cfg.sessionCtx
		cfg = forSpare(ctx, cfg)
		t := time.AfterFunc(udpSampleWindow, func() {
			if ctx.Err() == nil {
				p.recordUDP(cfg, stats, now, nil)
			}
		})
		return func() { t.Stop() }
	}
	p.recordUDP(cfg, stats, now, &p.udp)
	return func() {}
}

// Select under p.mu. Opens closer than the shortest supported rotation
// belong to different streams. Prefer a predicted boundary over learning
// a new period. Bound the history independently of the number of sockets.
func (p *prewarmPool) cadence(key string, now stamp, voice bool) *udpCadence {
	var learn, oldest *udpCadence
	for i := range p.activeUDP {
		h := &p.activeUDP[i]
		if oldest == nil || h.at.mono.Before(oldest.at.mono) {
			oldest = h
		}
		if h.key != key || h.voice != voice {
			continue
		}
		gap := h.at.since(now)
		if h.gap > 0 && gap >= h.gap-udpGapTolerance && gap <= h.gap+udpGapTolerance {
			return h
		}
		if gap >= 30*time.Second && gap <= 2*time.Minute && (learn == nil || h.at.mono.After(learn.at.mono)) {
			learn = h
		}
	}
	if learn != nil {
		return learn
	}
	return oldest
}

func (p *prewarmPool) recordUDP(cfg clientParams, stats *assocStats, now stamp, history *udpCadence) {
	native := history == nil
	opening := stats.totals()
	sparse := native && !busyBothWays(opening)
	if sparse && !voiceTraffic(opening, udpSampleWindow) {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if !p.on {
		return
	}
	key := spareKey(cfg)
	voice := native && voiceTraffic(opening, udpSampleWindow)
	if native {
		history = p.cadence(key, now, voice)
	}
	prev := *history
	gap := prev.at.since(now)
	fresh := prev.key != key || gap > 2*time.Minute || prev.voice != voice
	matches := prev.gap != 0 && gap-prev.gap <= udpGapTolerance && prev.gap-gap <= udpGapTolerance
	// Sparse traffic can start a series or follow its rhythm. An unrelated
	// short exchange must not displace a pending or learned handoff.
	if sparse && !fresh && !matches {
		return
	}
	*history = udpCadence{key: key, at: now, voice: voice}
	if fresh {
		if !native {
			return
		}
		// The voice client in docs/plan/draft.md (Ч-39) rotates each minute.
		// Try this once on a new stream. The next open must confirm the
		// interval, and from then on only measured intervals matter.
		history.gap, history.estimated = time.Minute, true
	} else {
		if gap < 30*time.Second {
			return
		}
		history.gap = gap
		if !matches {
			return
		}
	}
	early := history.estimated || prev.estimated
	if early && !voiceTraffic(opening, udpSampleWindow) {
		return
	}
	go p.beforeUDP(cfg.sessionCtx, forSpare(p.ctx, cfg), stats, history, *history, early)
}

func busyBothWays(t assocTotals) bool {
	return t.sent >= udpSampleMinimum && t.received >= udpSampleMinimum
}

// The quieter end of a call may send only occasional keepalives. Require
// at least one datagram per second there and 10–100 Hz on the busier side.
// Check both sample windows and the average since opening. A game with
// similar traffic can match too, at the cost of one unused reservation.
func voiceTraffic(t assocTotals, span time.Duration) bool {
	busy := max(t.sent, t.received)
	return min(t.sent, t.received) >= uint64(span/time.Second) &&
		busy >= uint64(span/(100*time.Millisecond)) && busy <= uint64(span/(10*time.Millisecond)) &&
		t.sentBytes <= 512*t.sent && t.receivedBytes <= 512*t.received
}

func (p *prewarmPool) beforeUDP(ctx context.Context, cfg clientParams, stats *assocStats, history *udpCadence, next udpCadence, early bool) {
	// Sample the previous two seconds just before the expected handoff.
	// No timers or extra counters run on the packet path.
	t := time.NewTimer(next.gap - 2*udpSampleWindow - next.at.since(p.stamp()))
	defer t.Stop()
	wait := func() bool {
		select {
		case <-ctx.Done():
			return false
		case <-cfg.sessionCtx.Done():
			return false
		case <-t.C:
			return true
		}
	}
	if !wait() {
		return
	}
	start := stats.totals()
	t.Reset(udpSampleWindow)
	if !wait() {
		return
	}
	total := stats.totals()
	recent := total.minus(start)
	if early {
		if !voiceTraffic(recent, udpSampleWindow) || !voiceTraffic(total, next.gap-udpSampleWindow) {
			return
		}
	} else if !busyBothWays(recent) && (history == &p.udp || !voiceTraffic(recent, udpSampleWindow)) {
		return
	}
	cfg = cfg.attempt()
	if spareKey(cfg) != next.key {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if !p.on || *history != next || p.lastKey != next.key ||
		ctx.Err() != nil || next.at.since(p.stamp()) >= next.gap {
		return
	}
	if history != &p.udp {
		p.prepareUDP(ctx, cfg, next)
		return
	}
	if p.spare != nil || p.dialing {
		return
	}
	p.dialing = true
	go p.fill(cfg, next.key, p.gen)
}

func (p *prewarmPool) fill(cfg clientParams, key string, gen uint64) {
	born := p.stamp()
	maxAge := prewarmAgeMin + rand.N(prewarmAgeMax-prewarmAgeMin)
	cfg.noFastOpen = true
	conn, err := dialServer(waitingForUpgrade(cfg))

	p.mu.Lock()
	p.dialing = false
	if err != nil {
		p.mu.Unlock()
		slog.Debug("Spare connection was not opened", "transport", cfg.effectiveTransport(), "error", err)
		return
	}
	s := &spareConn{conn: conn, key: key, born: born, maxAge: maxAge}
	left := maxAge - born.since(p.stamp())
	if gen != p.gen || !p.on || key != p.lastKey || p.spare != nil || left <= 0 {
		p.mu.Unlock()
		p.discard(s)
		return
	}
	s.expire = time.AfterFunc(left, func() { p.expire(s) })
	p.spare = s
	p.mu.Unlock()
}

// expire closes an unused spare without requesting another.
func (p *prewarmPool) expire(s *spareConn) {
	p.mu.Lock()
	if p.spare != s {
		p.mu.Unlock()
		return
	}
	p.spare = nil
	p.mu.Unlock()
	p.discard(s)
}

func (p *prewarmPool) discard(s *spareConn) {
	if s == nil {
		return
	}
	if s.expire != nil {
		s.expire.Stop()
	}
	_ = s.conn.Close()
	p.mu.Lock()
	counts := p.counts
	p.mu.Unlock()
	if counts == nil {
		counts = &defaultState.minutes
	}
	counts.prewarmWasted.Add(1)
}

// takenSpare is a spare as a tunnel takes it, with what the kernel had
// acknowledged of it by then: for wss that is after TLS and the upgrade, for
// obfs nothing. A setup that fails with nothing acknowledged since did not
// reach the server (sentNothing).
type takenSpare struct {
	net.Conn
	acked         uint64
	known         bool
	setupDeadline time.Time // restore after the shorter ordered-ingress greeting

	mu           sync.Mutex
	closed       bool
	ackedAtClose uint64
	knownAtClose bool
}

func newTakenSpare(c net.Conn) *takenSpare {
	s := &takenSpare{Conn: c}
	s.acked, s.known = bytesAcked(c)
	return s
}

// The first reply on an idle socket proves it still reaches this ingress.
// Restore the original absolute deadline before waiting for a destination.
func (s *takenSpare) readGreeting(c net.Conn) (byte, error) {
	method, err := readServerGreeting(c)
	if err == nil && s != nil && !s.setupDeadline.IsZero() {
		if err := c.SetDeadline(s.setupDeadline); err != nil {
			return 0, tunnelFail(phaseConnect, "restore setup deadline: %w", err)
		}
	}
	return method, err
}

// tcpInfoOf is tcptune.InfoOf; a test stands in a kernel without the count.
var tcpInfoOf = tcptune.InfoOf

// bytesAcked is the count the kernel gives, and false where it gives none: a
// kernel too old to count reports a zero, which proves nothing about the peer.
func bytesAcked(c net.Conn) (uint64, bool) {
	info, ok := tcpInfoOf(c)
	return info.BytesAcked, ok && info.BytesAckedKnown
}

func (s *takenSpare) NetConn() net.Conn { return s.Conn }

// takenFromSpare says whether a spare is under c's wrappers, walked as
// tcptune.Socket walks them.
func takenFromSpare(c net.Conn) bool {
	for range 10 {
		switch v := c.(type) {
		case *takenSpare:
			return true
		case interface{ NetConn() net.Conn }:
			c = v.NetConn()
		case interface{ Unwrap() net.Conn }:
			c = v.Unwrap()
		default:
			return false
		}
	}
	return false
}

// Close keeps the count a closed socket no longer gives.
func (s *takenSpare) Close() error {
	s.mu.Lock()
	if !s.closed {
		s.closed = true
		s.ackedAtClose, s.knownAtClose = bytesAcked(s.Conn)
	}
	s.mu.Unlock()
	return s.Conn.Close()
}

// sentNothing says the peer acknowledged nothing since the spare was taken.
// Where the kernel does not say (not Linux, no socket, no count), it is false.
func (s *takenSpare) sentNothing() bool {
	if s == nil {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	now, ok := s.ackedAtClose, s.knownAtClose
	if !s.closed {
		now, ok = bytesAcked(s.Conn)
	}
	return s.known && ok && now == s.acked
}

// retryFailure is the failure of a setup that may be set up again, marked by
// markRetry.
func retryFailure(cfg clientParams, err error, spare *takenSpare) error {
	if err == nil {
		return nil
	}
	unanswered := endedUnanswered(err)
	if cfg.setup != nil {
		// A refusal that came in just before the application left is not repeated.
		if cfg.setup.abandoned() {
			return err
		}
		err = cfg.setup.failure(err)
	}
	markRetry(err, unanswered, spare)
	return err
}

// endedUnanswered says the server ended the stream without answering the
// greeting. It answers the greeting before it reads the request
// (internal/socks5/auth.go), so the request was not served.
func endedUnanswered(err error) bool {
	return tunnelPhaseOf(err) == phaseGreeting && (errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF))
}

// markRetry marks the failure of a setup that may be set up again: one on a
// spare by markSpareFailure, one on an early upgrade only where the server
// refused the upgrade (earlyRefused). An early upgrade answered with 101 is
// not repeated: behind a front the 101 and the acknowledgements are the
// front's, so silence or an end after it proves nothing (earlyPhaseOf keeps
// it off the policy instead).
func markRetry(err error, unanswered bool, spare *takenSpare) {
	if spare != nil {
		markSpareFailure(err, unanswered, spare)
		return
	}
	var te *tunnelError
	if errors.As(err, &te) && earlyRefused(err) {
		te.retryable = true
	}
}

// markSpareFailure marks the failure of a setup on a spare that was dead -
// the server closed it, the laptop slept, the network changed. A setup is
// repeated only where the server is proven not to have got the request: a
// failure before it was written, an end of stream without an answer to the
// greeting (unanswered), or any other failure before that answer with nothing
// of the spare acknowledged since it was taken. Any other failure before the
// answer is not repeated and does not count against the path either. A
// timeout is neither: the spare was alive, the server is slow or silent, and
// a fresh dial would wait the same. A close of our own is not a failure.
func markSpareFailure(err error, unanswered bool, spare *takenSpare) {
	var te *tunnelError
	if !errors.As(err, &te) || isTimeout(err) || errors.Is(err, net.ErrClosed) {
		return
	}
	switch {
	case te.phase == phaseDial, unanswered, te.phase == phaseGreeting && spare.sentNothing():
		te.retryable = true
	case te.phase == phaseGreeting:
		te.deadSpare = true
	}
}

// mayRetry says whether a failed setup may be repeated on a fresh transport
// without the application or the transport policy hearing of it. This is the
// one rule of a retry; what marks a failure retryable is markRetry.
func mayRetry(err error) bool {
	var te *tunnelError
	return errors.As(err, &te) && te.retryable
}

// countsAgainstThePath reports whether a failed tunnel says something about
// its transport. A failure of a dead spare does not, retried or not: it was
// the spare that was dead, not the path.
func countsAgainstThePath(err error) bool {
	var te *tunnelError
	return !errors.As(err, &te) || !te.retryable && !te.deadSpare
}
