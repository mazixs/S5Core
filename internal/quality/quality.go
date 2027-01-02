// Package quality reports latency on live relays without sending extra traffic.
package quality

import (
	"log/slog"
	"time"

	"github.com/mazixs/S5Core/internal/tcptune"
)

// UDP counters are cumulative, from one association. Lost means gaps that
// have aged out of the replay window. Late packets are counted separately.
type UDP struct {
	Up, Down, Lost, Late, Drops, Fallbacks, ProbeTimeouts uint64
}

func (u UDP) delta(old UDP) UDP {
	return UDP{u.Up - old.Up, u.Down - old.Down, u.Lost - old.Lost, u.Late - old.Late,
		u.Drops - old.Drops, u.Fallbacks - old.Fallbacks, u.ProbeTimeouts - old.ProbeTimeouts}
}

// Signal is the primary reason for the event. Concurrent symptoms remain
// visible in the window counters, including when warnings are throttled.
type Signal uint8

const (
	Summary Signal = iota
	RTT
	Jitter
	RetransmitTimeout
	SendStall
	ReplyGap
	Loss
	Reordering
	Dropped
	Fallback
	ProbeTimeout
	ProbeGap
	HighRTT
	signalCount
)

var reasons = [signalCount]string{
	Summary: "summary", RTT: "rtt_spike", Jitter: "jitter_spike", RetransmitTimeout: "retransmit_timeout",
	SendStall: "send_stall", ReplyGap: "reply_gap", Loss: "native_loss", Reordering: "native_late",
	Dropped: "udp_drop", Fallback: "path_fallback", ProbeTimeout: "probe_overdue", ProbeGap: "probe_gap", HighRTT: "high_rtt",
}

type window struct {
	samples, pairs                             int
	last, low, peak, total, variation, maxStep time.Duration
	retransmits, retransBytes, timeouts        uint64
	udp                                        UDP
	longest, wait                              time.Duration
}

type detector struct {
	w                                 window
	start, previousAt, blocked, quiet time.Time
	previous, base                    time.Duration
	prior                             tcptune.Counters
	lastUDP, beginUDP                 UDP
	busy                              int
	lastEvent                         [signalCount]time.Time
}

// Check each candidate before it can displace a different warning. A gap
// can last many polls while a fallback or loss is visible in just one.
func (d *detector) due(now time.Time, s Signal) bool {
	last := d.lastEvent[s]
	return s != Summary && (last.IsZero() || now.Sub(last) >= warningCooldown)
}

// A probe's round trip and the kernel's smoothed TCP RTT are different
// series. Never compare two legs or bridge an idle period for jitter.
func (d *detector) sample(now time.Time, rtt time.Duration) Signal {
	if rtt <= 0 {
		return Summary
	}
	w := &d.w
	w.samples++
	w.last = rtt
	w.total += rtt
	w.peak = max(w.peak, rtt)
	if w.low == 0 || rtt < w.low {
		w.low = rtt
	}
	var step time.Duration
	if !d.previousAt.IsZero() && now.Sub(d.previousAt) <= 2*time.Second {
		step = max(rtt-d.previous, d.previous-rtt)
		w.pairs++
		w.variation += step
		w.maxStep = max(w.maxStep, step)
	}
	d.previous, d.previousAt = rtt, now
	if d.base == 0 {
		d.base = rtt
		if rtt >= 500*time.Millisecond {
			return HighRTT
		}
		return Summary
	}
	excess := rtt - d.base
	// Follow normal drift slowly. One bad sample must not mask the next.
	d.base += min(excess, 30*time.Millisecond) / 16
	if excess >= max(50*time.Millisecond, d.base/2) {
		return RTT
	}
	if step >= max(30*time.Millisecond, d.base/4) && rtt > d.base {
		return Jitter
	}
	return Summary
}

func (d *detector) tcp(now time.Time, c tcptune.Counters) Signal {
	p := d.prior
	d.prior = c
	known := c.Has & p.Has
	var why Signal
	if c.Known(tcptune.CounterRTT) && (p.Has == 0 ||
		c.Known(tcptune.CounterBytesSent) && c.BytesSent != p.BytesSent ||
		c.Known(tcptune.CounterBytesAcked) && c.BytesAcked != p.BytesAcked ||
		c.Known(tcptune.CounterBytesReceived) && c.BytesReceived != p.BytesReceived) {
		if r := d.sample(now, c.RTT); d.due(now, r) {
			why = r
		}
	}
	if known&tcptune.CounterTotalRetrans != 0 {
		d.w.retransmits += uint64(c.TotalRetrans - p.TotalRetrans)
	}
	if known&tcptune.CounterBytesRetrans != 0 && c.BytesRetrans >= p.BytesRetrans {
		d.w.retransBytes += c.BytesRetrans - p.BytesRetrans
	}
	if c.Known(tcptune.CounterRetransmits) && c.Retransmits > p.Retransmits ||
		known&tcptune.CounterTimeoutEpisodes != 0 && c.TimeoutEpisodes > p.TimeoutEpisodes {
		d.w.timeouts++
		if d.due(now, RetransmitTimeout) {
			why = RetransmitTimeout
		}
	}
	pending, progress := ackState(&c, &p)
	switch {
	case !pending:
		d.blocked = time.Time{}
	case progress || d.blocked.IsZero():
		d.blocked = now
	case now.Sub(d.blocked) >= time.Second:
		d.w.longest = max(d.w.longest, now.Sub(d.blocked))
		if d.due(now, SendStall) {
			why = SendStall
		}
	}
	return why
}

// Linux counts acknowledged bytes directly. Windows reports BytesOut and
// BytesInFlight: if every new byte is still outstanding, sending more has
// made no ACK progress. A queue depth alone cannot establish a stall.
func ackState(c, p *tcptune.Counters) (pending, progress bool) {
	const linux = tcptune.CounterUnacked | tcptune.CounterBytesAcked
	const windows = tcptune.CounterInFlightBytes | tcptune.CounterBytesSent
	switch {
	case c.Known(linux):
		return c.Unacked > 0, !p.Known(linux) || c.BytesAcked != p.BytesAcked
	case c.Known(windows):
		return c.InFlightBytes > 0, !p.Known(windows) || c.InFlightBytes < p.InFlightBytes ||
			c.BytesSent-p.BytesSent != uint64(c.InFlightBytes-p.InFlightBytes)
	default:
		return false, false
	}
}

func (d *detector) udp(now time.Time, u UDP) Signal {
	delta := u.delta(d.lastUDP)
	d.lastUDP = u
	d.w.udp = u.delta(d.beginUDP)
	// Only identify a pause after sustained two-way traffic. A pause is
	// evidence of a change in delivery, not proof of network loss.
	switch {
	case delta.Up == 0:
		d.busy = 0
		d.quiet = time.Time{}
	case delta.Down > 0:
		d.busy = min(3, d.busy+1)
		d.quiet = now
	case d.busy >= 3 && !d.quiet.IsZero() && now.Sub(d.quiet) >= time.Second:
		d.w.longest = max(d.w.longest, now.Sub(d.quiet))
		if d.due(now, ReplyGap) {
			return ReplyGap
		}
	}
	switch {
	case delta.Fallbacks > 0 && d.due(now, Fallback):
		return Fallback
	case delta.Drops > 0 && d.due(now, Dropped):
		return Dropped
	case delta.Lost > 0 && d.due(now, Loss):
		return Loss
	case delta.ProbeTimeouts > 0 && d.due(now, ProbeTimeout):
		return ProbeTimeout
	case delta.Late >= 3 && d.due(now, Reordering):
		return Reordering
	}
	return Summary
}

// Event is a snapshot since the beginning of the current reporting
// window. Warnings overlap the minute summary. Do not sum them.
type Event struct {
	Reason Signal
	Leg    string
	window
	elapsed, base time.Duration
	ack           *ackSnapshot
}

// Unlike the reporting window, these values describe the current TCP
// sample. The timeout is the client's configured limit, not a getsockopt.
type ackSnapshot struct {
	tcptune.Counters
	timeout time.Duration
}

// Incident selects anomalies worth saving the much larger flight recording for.
func (e Event) Incident() bool {
	return e.Reason == RTT || e.Reason == Jitter || e.Reason == SendStall || e.Reason == ReplyGap || e.Reason == RetransmitTimeout || e.Reason == ProbeGap || e.Reason == HighRTT
}

func (e Event) Level() slog.Level {
	if e.Reason == Summary {
		return slog.LevelInfo
	}
	return slog.LevelWarn
}

func (e Event) Attrs() []slog.Attr {
	a := []slog.Attr{slog.String("leg", e.Leg), slog.String("reason", reasons[e.Reason]), slog.Int64("window_ms", e.elapsed.Milliseconds()), slog.Int("samples", e.samples)}
	ms := func(k string, v time.Duration) {
		a = append(a, slog.Int64(k, v.Round(time.Millisecond).Milliseconds()))
	}
	if e.samples > 0 {
		ms("rtt_ms", e.last)
		ms("baseline_ms", e.base)
		ms("rtt_min_ms", e.low)
		ms("rtt_avg_ms", e.total/time.Duration(e.samples))
		ms("rtt_max_ms", e.peak)
	}
	if e.pairs > 0 {
		ms("jitter_ms", e.variation/time.Duration(e.pairs))
		ms("jitter_max_ms", e.maxStep)
	}
	if e.longest > 0 {
		ms("stall_ms", e.longest)
	}
	if c := e.ack; c != nil && e.Reason != Summary {
		ms("ack_timeout_ms", c.timeout)
		if c.Known(tcptune.CounterSinceAck) {
			ms("since_ack_ms", c.SinceAck)
		}
		if c.Known(tcptune.CounterRTO) {
			ms("rto_ms", c.RTO)
		}
		if c.Known(tcptune.CounterUnacked) {
			a = append(a, slog.Uint64("unacked_segments", uint64(c.Unacked)))
		}
		if c.Known(tcptune.CounterSendWindow) {
			a = append(a, slog.Uint64("send_window_bytes", uint64(c.SendWindow)))
		}
	}
	if e.wait > 0 {
		ms("probe_wait_ms", e.wait)
	}
	add := func(k string, v uint64) {
		if v != 0 {
			a = append(a, slog.Uint64(k, v))
		}
	}
	add("retransmits", e.retransmits)
	add("retrans_bytes", e.retransBytes)
	add("rto_events", e.timeouts)
	add("up_packets", e.udp.Up)
	add("down_packets", e.udp.Down)
	add("native_lost", e.udp.Lost)
	add("native_late", e.udp.Late)
	add("udp_drops", e.udp.Drops)
	add("path_fallbacks", e.udp.Fallbacks)
	add("overdue_probes", e.udp.ProbeTimeouts)
	return a
}
