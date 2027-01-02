package s5client

import (
	"log/slog"
	"math"
	"slices"
	"time"

	"github.com/mazixs/S5Core/pkg/nativeudp"
)

// nativeWatch belongs to the single watch goroutine. Only nativeClient
// carries data shared with the packet reader and the tunnel writer.
type nativeWatch struct {
	client     *nativeClient
	unanswered int
	firstSent  time.Time
	lastProbe  time.Time
	draw       float64 // drawn per probe, so recomputing the wait does not redraw it
	retry      time.Duration
	verified   bool
	reported   bool          // a path never heard was logged
	srtt       time.Duration // see onACK, 0 before the first round trip
	strayUntil time.Time     // see nativeStrayFor
	lastACK    time.Time
	received   uint64 // application datagrams at lastACK
	stream     bool   // a sustained incoming flow on a measured, low RTT route
	gapSent    bool   // wait for an ordinary interval before rearming
	// The search for the limit of the path (docs/veil-spec.md, 10.7).
	search             *nativeudp.Search
	roundAt            time.Time // when the round in flight went out, zero when none is
	roundEnd           time.Time
	roundWait          bool // a round waits for the next answer
	announce           int  // the limit found, 0 until then
	generation         uint32
	announceGeneration uint32
	recovering         bool
	recoveries         int
	recoveryAt         time.Time
	pendingLimit       int
	announcements      int
	probeErrorBaseline uint64
	// The search for a faster route (docs/veil-spec.md, 10.6.1).
	started       time.Time
	recent        [nativeRouteSamples]time.Duration // the round trips srtt takes, the last ones
	samples       int
	lastCandidate time.Time
	candidate     *nativeSocket // the one whose challenge is awaited
	candidateAt   int64         // when its probe went, by n.clock
	need          time.Duration // the round trip it must not exceed to win
	before, after time.Duration // the round trips of the routes a move left and took
	token         [16]byte
	echoDue       time.Time     // when the winner echoes, zero when none waits to
	retired       *nativeSocket // the socket a move replaced, still read
	drainAt       time.Time     // when retired is closed, zero until the move is answered
	awaiting      bool          // the move waits for the server's answer on the new socket
	rerouted      bool          // the search of the limit follows a move, and may lower it
}

// watch owns the probe schedule, path size discovery and route changes.
func (n *nativeClient) watch() {
	w := nativeWatch{client: n, started: time.Now(), generation: 1, announceGeneration: 1, retry: nativeRetryFirst}
	w.probe(time.Now())
	delay, event := w.wait(time.Now())
	t := time.NewTimer(delay)
	defer t.Stop()
	for {
		select {
		case <-n.done:
			return
		case <-n.acked:
			w.onACK()
		case answer := <-n.sized:
			w.onSize(answer)
		case answer := <-n.limitACK:
			w.onLimit(answer)
		case c := <-n.challenges:
			w.onChallenge(c)
		case <-n.poked:
			if now := time.Now(); n.up.Load() && now.Sub(w.lastProbe) >= nativeActiveEvery {
				w.lost(now)
				w.probe(now)
			}
		case <-t.C:
			w.onTimer(time.Now(), event)
		}
		delay, event = w.wait(time.Now())
		t.Reset(delay)
	}
}

type nativeWake uint8

const (
	wakeProbe nativeWake = iota
	wakeGap
	wakeTell
	wakeSearch
	wakeRecovery
	wakeRoute
)

// wait selects the earliest event. A tie keeps the earlier choice so a
// probe due at the same time as a fallback notification can send it.
func (w *nativeWatch) wait(now time.Time) (time.Duration, nativeWake) {
	n := w.client
	// A winner's echo is the next probe of the path.
	if !w.echoDue.IsZero() {
		return w.echoDue.Sub(now), wakeRoute
	}
	next, event := w.nextProbe(now), wakeProbe
	if at, ok := w.gapProbe(now); ok && at.Before(next) {
		next, event = at, wakeGap
	}
	// A stalled write or another ready event can leave this deadline
	// in the past. Wake immediately and recheck hearing on the timer.
	if at, ok := w.deafening(now); ok && at.Before(next) {
		next, event = at, wakeTell
	}
	if !w.roundAt.IsZero() && w.roundEnd.Before(next) {
		next, event = w.roundEnd, wakeSearch
	}
	if !w.recoveryAt.IsZero() && w.roundAt.IsZero() && !w.roundWait && w.pendingLimit == 0 &&
		w.candidate == nil && !w.awaiting && n.up.Load() && n.recoverySupported.Load() &&
		n.session.Limit() < nativeudp.MaxWire-8 && w.recoveries < nativeRecoverySearches && w.recoveryAt.Before(next) {
		next, event = w.recoveryAt, wakeRecovery
	}
	if at, ok := w.routeAt(now); ok && at.Before(next) {
		next, event = at, wakeRoute
	}
	return next.Sub(now), event
}

func (w *nativeWatch) onTimer(now time.Time, event nativeWake) {
	n := w.client
	switch event {
	case wakeGap:
		// Data can keep arriving without waking the watcher.
		if at, ok := w.gapProbe(now); ok && !at.After(now) {
			w.gapSent = true
			w.probe(now)
		}
	case wakeRoute:
		w.routeStep(now)
	case wakeRecovery:
		w.recoveries++
		w.generation++
		w.recovering = true
		w.search = nativeudp.NewSearch(n.draw)
		w.sendRound(now)
	case wakeSearch:
		w.endRound(now)
	case wakeTell:
		if _, ok := w.deafening(now); ok && !n.hears(n.clock(now)) {
			n.tell(false)
		}
	case wakeProbe:
		if !w.lost(now) && !n.up.Load() {
			w.retry = min(2*w.retry, nativeRetryMax)
			// Behind a front on another host the probes reach nothing,
			// and nothing else would say where they went.
			if !w.verified && !w.reported && missedProbeWindow(w.unanswered, w.firstSent, now) {
				w.reported = true
				slog.Info("Native UDP not answering; association using 0x83", "conn", n.logID,
					"addr", n.current().RemoteAddr().String(), "unanswered_probes", w.unanswered)
			}
		}
		w.probe(now)
	}
}

func (w *nativeWatch) active(now time.Time) bool {
	n := w.client
	return n.clock(now)-n.lastUsed.Load() < int64(nativeActiveFor)
}

// A gap in a steady stream brings the first two probes forward. It never
// declares loss: hears still requires two overdue probes and nativeFresh
// of silence. Reuse the watch timer, without signalling on every datagram.
const nativeStreamGap = 125 * time.Millisecond

func (w *nativeWatch) gapProbe(now time.Time) (time.Time, bool) {
	n := w.client
	if !w.stream || w.unanswered >= 2 || !n.up.Load() || !w.active(now) {
		return time.Time{}, false
	}
	last := max(n.lastSeen.Load(), n.clock(w.lastProbe))
	return n.epoch.Add(time.Duration(last-1) + nativeStreamGap), true
}

// Only an ordinary interval with enough incoming data can arm gap probes.
// Otherwise regular batches 180 ms apart could trigger one on every batch.
// Allow two smoothed round trips per gap and exclude recent RTT spikes.
func (w *nativeWatch) observeStream(now time.Time, lone bool) {
	received := w.client.stats.received.Load()
	w.stream = lone && !w.gapSent && !w.awaiting && !now.Before(w.strayUntil) && w.samples >= 3 &&
		w.srtt > 0 && w.srtt <= nativeStreamGap/2 && slices.Max(w.recent[:]) <= 80*time.Millisecond &&
		now.Sub(w.lastACK) <= time.Second && received-w.received >= 8
	w.received, w.lastACK, w.gapSent = received, now, false
}

// A gap probe can leave before the first probe expires. Account for the
// first timeout once, on the next answer or the next probe, whichever wins.
func (w *nativeWatch) waiting(now time.Time) {
	elapsed := now.Sub(w.firstSent)
	w.client.probes.Waiting(elapsed)
	if w.gapSent && w.unanswered == 2 && w.lastProbe.Sub(w.firstSent) < nativeAnswerWait && elapsed >= nativeAnswerWait {
		w.client.overdue.Add(1)
	}
}

func (w *nativeWatch) probe(now time.Time) {
	n := w.client
	heard := n.hears(n.clock(now))
	switch {
	case !n.up.Load() && (w.verified || missedProbeWindow(w.unanswered, w.firstSent, now)):
		// Synchronize even before the first native answer. Long initial
		// blocking spends counters just like a previously working path.
		n.tell(true)
	case !heard && w.active(now):
		// An active association that stopped hearing the server: the
		// answers go by TCP now, not once the path is found lost.
		n.tell(false)
	}
	if heard {
		n.told.Store(false)
	}
	if w.pendingLimit != 0 {
		if w.announcements >= nativeLimitAnnouncements {
			// The server may have received the proposal even though every
			// acknowledgement was lost. Cancel with a newer generation of
			// the still-committed limit; keep announcing that generation on
			// ordinary probes so losing the first cancellation is harmless.
			// No extra probes or size searches are added by the rollback.
			w.generation++
			w.announceGeneration = w.generation
			w.announce = n.session.Limit()
			n.session.ApplyProbeLimit(nativeudp.ExtendedProbe{Generation: w.generation, Limit: w.announce})
			w.pendingLimit = 0
			w.recoveryAt = now.Add(nativeRecoveryEvery)
			slog.Info("Native UDP limit proposal unconfirmed; retaining committed limit", "conn", n.logID,
				"limit", w.announce, "generation", w.generation)
		} else {
			w.announcements++
		}
	}
	if w.unanswered == 0 {
		w.firstSent = now
		w.probeErrorBaseline = n.stats.probeWriteErrors.Load()
	} else if w.active(now) && now.Sub(w.lastProbe) >= max(nativeAnswerWait, 2*w.srtt) {
		w.waiting(now)
		n.overdue.Add(1)
	}
	_ = n.sendProbe(nativeudp.ExtendedProbe{Heard: heard, Limit: w.announce, Generation: w.announceGeneration})
	w.unanswered++
	if w.unanswered == 2 {
		n.deafAt.Store(n.clock(now.Add(max(nativeAnswerWait, 2*w.srtt))))
	}
	w.lastProbe = now
	w.draw = n.jitter()
}

func (w *nativeWatch) nextProbe(now time.Time) time.Time {
	n := w.client
	var every time.Duration
	switch {
	case !n.up.Load():
		every = w.retry
		if w.active(now) {
			every = min(every, 2*time.Second)
		}
	case w.stream && n.told.Load() && w.active(now):
		// Try to restore native promptly while TCP carries the stream.
		every = nativeAnswerWait
	case w.unanswered > 0 || w.active(now):
		every = nativeActiveEvery + time.Duration(w.draw*float64(nativeActiveJitter))
		// Retry the first missed probe sooner only on a measured, stable
		// path. Keep a window for a sudden RTT increase and never take
		// ambiguous samples or an unconfirmed move as evidence of loss.
		if w.unanswered == 1 && w.active(now) && !w.awaiting && w.samples >= 2 &&
			w.srtt > 0 && w.srtt <= nativeAnswerWait/2 && !w.lastProbe.Before(w.strayUntil) {
			fast := 325*time.Millisecond + time.Duration(w.draw*float64(50*time.Millisecond))
			every = min(every, fast)
		}
	default:
		every = nativeIdleEvery + time.Duration(w.draw*float64(nativeIdleJitter))
	}
	return w.lastProbe.Add(every)
}

// deafening is when an active association that has not told the server
// stops hearing it before the next probe: the watcher wakes then to tell,
// since an application that only listens sends nothing that would.
func (w *nativeWatch) deafening(now time.Time) (time.Time, bool) {
	n := w.client
	at, ok := n.deafFrom()
	if !ok || !n.up.Load() || n.told.Load() || !w.active(now) {
		return time.Time{}, false
	}
	return n.epoch.Add(time.Duration(at - 1)), true
}

// lost runs before every probe, not only on the timer: under traffic a
// poke probes first and the timer never fires. The probe that follows
// tells the server.
func (w *nativeWatch) lost(now time.Time) bool {
	n := w.client
	if !n.up.Load() || !missedProbeWindow(w.unanswered, w.firstSent, now) {
		return false
	}
	n.up.Store(false)
	if w.active(now) {
		n.probes.Waiting(now.Sub(w.firstSent))
	}
	slog.Warn("Native UDP path lost; association using 0x83", "conn", n.logID, "unanswered_probes", w.unanswered,
		"probe_write_errors", n.stats.probeWriteErrors.Load()-w.probeErrorBaseline)
	n.flow.NativeLost(w.unanswered)
	w.strayUntil = w.lastProbe.Add(nativeStrayFor)
	w.unanswered, w.retry = 0, nativeRetryFirst
	if w.stream && w.active(now) && n.told.Load() {
		w.retry = nativeAnswerWait // then double as usual
	}
	if w.awaiting && w.retired != nil {
		// The new route went silent before the server answered there. The
		// path stays on it, and the answers go by TCP once told.
		n.retire(w.retired)
		w.retired = nil
	}
	return true
}

func (w *nativeWatch) onACK() {
	n := w.client
	now := time.Now()
	// The echo's answer is a round trip, and so is a lone probe's once
	// no late answer to a probe the count dropped could pass for it,
	// or when it is the first: the rounds of the search wait on it.
	// Until then a lone answer may only lengthen srtt, since a late
	// answer passes for a shorter round trip, never a longer one.
	sample, lone := now.Sub(w.lastProbe), w.unanswered == 1
	echo := false
	if rtt := n.echoRTT.Swap(0); rtt != 0 {
		sample, echo = time.Duration(rtt), true
	}
	switch {
	case echo || (lone && (w.srtt == 0 || !now.Before(w.strayUntil))):
		if w.srtt == 0 {
			w.srtt = sample
		} else {
			w.srtt += (sample - w.srtt) / 8
		}
		w.recent[w.samples%nativeRouteSamples] = sample
		w.samples++
		n.flow.NativeProbe(sample)
		n.probes.Record(now, sample)
	case lone && sample > w.srtt:
		w.srtt += (sample - w.srtt) / 8
	}
	if w.unanswered > 1 {
		if w.active(now) {
			w.waiting(now)
		}
		w.strayUntil = w.lastProbe.Add(nativeStrayFor)
	}
	w.observeStream(now, lone)
	w.unanswered = 0
	n.deafAt.Store(math.MaxInt64)
	w.retry = nativeRetryFirst
	if !n.up.Swap(true) {
		if w.verified {
			slog.Info("Native UDP path restored", "conn", n.logID)
			n.flow.NativeRestored()
		} else {
			slog.Info("Native UDP verified for association", "conn", n.logID)
			n.flow.NativeVerified(n.current().LocalAddr(), n.current().RemoteAddr())
		}
		w.verified = true
	}
	// The server answers by TCP until a probe says the client hears
	// it, and an application that only listens sends nothing else
	// that would say so.
	if n.told.Load() {
		w.probe(time.Now())
	}
	if n.server.Load() == serverSizes && (w.search == nil || w.roundWait) {
		if w.search == nil {
			w.search = nativeudp.NewSearch(n.draw)
		}
		w.sendRound(time.Now())
	}
	if w.awaiting && w.echoDue.IsZero() && !n.moving.Load() {
		// The server answered on the new socket, so it moved there.
		// The limit of the new route is searched with a generation of
		// its own; the one before holds until the server confirms.
		w.awaiting = false
		n.stats.routeMoved.Store(true)
		if w.retired != nil {
			w.drainAt = now.Add(nativeRouteDrain)
		}
		k := n.stats.routeCandidates.Load()
		slog.Info("Native UDP moved to a faster route", "conn", n.logID,
			"rtt_before", w.before.Round(100*time.Microsecond).String(), "rtt_after", w.after.Round(100*time.Microsecond).String(), "candidate", k)
		n.flow.NativeMoved(w.before, w.after, int(k))
		if n.recoverySupported.Load() && w.roundAt.IsZero() && w.pendingLimit == 0 {
			w.generation++
			w.recovering, w.rerouted = true, true
			w.search = nativeudp.NewSearch(n.draw)
			w.sendRound(time.Now())
		}
	}
}

func (w *nativeWatch) sendRound(now time.Time) {
	n := w.client
	for _, size := range w.search.Round() {
		_ = n.sendProbe(nativeudp.ExtendedProbe{Size: size, Generation: w.generation})
		n.stats.sizeProbes.Add(1)
	}
	w.roundAt, w.roundEnd, w.roundWait = now, now.Add(max(2*w.srtt, nativeAnswerWait)), false
}

// endRound runs when every probe of the round is answered or the round
// is due. The limit found is announced by a probe at once.
func (w *nativeWatch) endRound(now time.Time) {
	n := w.client
	w.roundAt = time.Time{}
	if !w.search.End() {
		if n.up.Load() {
			w.sendRound(now)
		} else {
			w.roundWait = true
		}
		return
	}
	found := w.search.Limit()
	if w.recovering {
		// After a move the route is another, and its limit may be lower.
		lower := w.rerouted
		w.recovering, w.rerouted = false, false
		if found > n.session.Limit() || lower && found < n.session.Limit() {
			w.announce, w.pendingLimit = found, found
			w.announceGeneration, w.announcements = w.generation, 0
			w.probe(now)
		} else {
			w.recoveryAt = now.Add(nativeRecoveryEvery)
		}
		return
	}
	w.announce = found
	n.session.SetLimit(w.announce)
	w.recoveryAt = now.Add(nativeRecoveryEvery)
	if w.announce < nativeudp.FloorWire {
		slog.Info("Native UDP path is narrower than the smallest QUIC packet to an IPv6 address",
			"limit", w.announce, "size_probes", w.search.Sent())
	} else {
		slog.Debug("Native UDP limit found", "limit", w.announce, "size_probes", w.search.Sent())
	}
	w.probe(now)
}

func (w *nativeWatch) onSize(answer nativeudp.Answer) {

	if w.recovering && answer.Generation != w.generation {
		return
	}
	size := answer.Size
	if w.roundAt.IsZero() {
		return
	}
	now := time.Now()
	control, all := w.search.Answered(size)
	if control {
		r := now.Sub(w.roundAt)
		w.roundEnd = w.roundAt.Add(max(2*r, r+nativeSearchSlack))
	}
	if all {
		w.endRound(now)
	}
}

func (w *nativeWatch) onLimit(answer nativeudp.Answer) {
	n := w.client
	if w.pendingLimit != 0 && answer.Generation == w.announceGeneration && answer.Limit == w.pendingLimit {
		if n.session.ApplyProbeLimit(nativeudp.ExtendedProbe{Generation: answer.Generation, Limit: answer.Limit}) {
			slog.Info("Native UDP limit agreed", "conn", n.logID, "limit", answer.Limit, "generation", answer.Generation)
		}
		w.pendingLimit = 0
		w.recoveryAt = time.Now().Add(nativeRecoveryEvery)
	}
}

// best is the shortest of the recent round trips of the current route.
func (w *nativeWatch) best() time.Duration {
	var b time.Duration
	for _, s := range w.recent[:min(w.samples, nativeRouteSamples)] {
		if b == 0 || s < b {
			b = s
		}
	}
	return b
}

// seeking reports whether a candidate may go once its time comes: the
// search is not over, the path and its limit are settled, the server
// proves routes, and a candidate could beat the route at all.
func (w *nativeWatch) seeking(now time.Time) bool {
	n := w.client
	return w.candidate == nil && !w.awaiting && !n.stats.routeMoved.Load() && n.stats.routeCandidates.Load() < uint64(n.candidates) &&
		n.proves.Load() && n.server.Load() == serverSizes && n.up.Load() && n.hears(n.clock(now)) && w.active(now) &&
		w.unanswered == 0 && w.announce != 0 && w.roundAt.IsZero() && !w.roundWait && w.pendingLimit == 0 && !w.recovering &&
		w.best() > nativeRouteGain
}

// routeAt is when the search or the move takes its next step, if it has
// one; the echo is wait's.
func (w *nativeWatch) routeAt(now time.Time) (time.Time, bool) {
	n := w.client
	switch {
	case !w.drainAt.IsZero():
		return w.drainAt, true
	case w.candidate != nil:
		// onChallenge applies the winning RTT cutoff. Closing at that
		// cutoff also discards normal replies from slower routes and
		// leaves a false gap in the shared receive window. Allow the
		// same drain time as a replaced socket, within the probe cadence.
		wait := max(w.need, nativeRouteDrain)
		return n.epoch.Add(time.Duration(w.candidateAt-1) + wait), true
	case !w.seeking(now):
		return time.Time{}, false
	}
	at := w.started.Add(nativeRouteAfter)
	if next := w.lastCandidate.Add(nativeRouteEvery); !w.lastCandidate.IsZero() && next.After(at) {
		at = next
	}
	if c := n.challengeAt.Load(); c != 0 {
		if next := n.epoch.Add(time.Duration(c-1) + nativeChallengeEvery); next.After(at) {
			at = next
		}
	}
	return at, true
}

func (w *nativeWatch) routeStep(now time.Time) {
	n := w.client
	switch {
	case !w.echoDue.IsZero():
		// The native datagrams sent by the old socket have reached the
		// server by now. From here the new socket is the path's.
		w.echoDue, w.lastProbe = time.Time{}, now
		n.echoAt.Store(n.clock(now))
		_ = n.sendProbe(nativeudp.ExtendedProbe{RouteEcho: true, RouteToken: w.token})
	case !w.drainAt.IsZero():
		n.retire(w.retired)
		w.retired, w.drainAt = nil, time.Time{}
	case w.candidate != nil:
		slog.Debug("Native UDP candidate route is no faster", "conn", n.logID, "candidate", n.stats.routeCandidates.Load())
		n.retire(w.candidate)
		w.candidate = nil
	case w.seeking(now):
		w.lastCandidate = now
		k := n.stats.routeCandidates.Add(1)
		c, err := n.dial()
		if err != nil {
			slog.Debug("Native UDP candidate route not opened", "conn", n.logID, "candidate", k, "error", err)
			return
		}
		s := &nativeSocket{datagramConn: c}
		if !n.listen(s) {
			return
		}
		w.before = w.best()
		w.need = w.before - max(nativeRouteGain, w.before*nativeRouteShare/100)
		w.candidateAt = n.clock(now)
		// An ordinary probe from an address the server does not know: its
		// challenge comes back a round trip of the new route later.
		if err := n.session.SealWriteExtendedProbe(nativeudp.ExtendedProbe{Limit: w.announce, Generation: w.announceGeneration, RouteProof: true},
			func(wire []byte) error { return writeOn(s, wire) }); err != nil {
			n.retire(s)
			return
		}
		w.candidate = s
	}
}

func (w *nativeWatch) onChallenge(c challenge) {
	n := w.client
	if c.s != w.candidate {
		return
	}
	rtt := time.Duration(c.at - w.candidateAt)
	if rtt > w.need || !n.up.Load() {
		n.retire(w.candidate)
		w.candidate = nil
		return
	}
	// The candidate won. The application's datagrams go by 0x83 until
	// the server answers on it, and nothing more leaves the old
	// socket: the echo waits a round trip of the old route, by which
	// its native datagrams have reached the server.
	n.carrying.Lock()
	w.retired = n.conn.Swap(w.candidate)
	n.moving.Store(true)
	n.carrying.Unlock()
	w.after, w.token, w.candidate, w.awaiting = rtt, c.token, nil, true
	w.echoDue = time.Now().Add(w.srtt)
	// The liveness of the new route starts afresh: the answers to the
	// probes of the old one stay on its socket.
	w.srtt, w.unanswered, w.strayUntil = 0, 0, time.Time{}
	w.stream, w.gapSent, w.samples = false, false, 0
	clear(w.recent[:])
}
