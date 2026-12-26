package quality

import (
	"context"
	"log/slog"
	"net"
	"sync"
	"time"

	"github.com/mazixs/S5Core/internal/tcptune"
)

const (
	interval        = 500 * time.Millisecond
	maxTCP          = 512
	maxUDP          = 128
	warningCooldown = 10 * time.Second
)

// Probes hands verified RTTs to the sampler. Never hold the probe scheduler
// behind disk I/O. Two seconds of normal active probes fit even under load.
type Probes struct {
	mu      sync.Mutex
	wait    time.Duration
	pending [8]probe
	n       int
}
type probe struct {
	at  time.Time
	rtt time.Duration
}

func (p *Probes) Record(at time.Time, rtt time.Duration) {
	p.mu.Lock()
	if p.n < len(p.pending) {
		p.pending[p.n] = probe{at, rtt}
		p.n++
	}
	p.mu.Unlock()
}

// Waiting measures silence since the first outstanding probe. Multiple
// outstanding probes cannot yield an unambiguous round trip.
func (p *Probes) Waiting(elapsed time.Duration) {
	p.mu.Lock()
	p.wait = max(p.wait, elapsed)
	p.mu.Unlock()
}

func (p *Probes) drain(now time.Time, d *detector) Signal {
	p.mu.Lock()
	defer p.mu.Unlock()
	var why Signal
	for _, s := range p.pending[:p.n] {
		if r := d.sample(s.at, s.rtt); why != RTT && d.due(now, r) {
			why = r
		}
	}
	p.n = 0
	d.w.wait = max(d.w.wait, p.wait)
	if p.wait >= time.Second && d.due(now, ProbeGap) {
		why = ProbeGap
	}
	p.wait = 0
	return why
}

// Link describes one measurement point. TCP and UDP are sampled separately.
// The owner supplies a nonblocking, concurrency-safe snapshot for UDP.
type Link struct {
	Leg    string
	TCP    net.Conn
	UDP    func() UDP
	Probes *Probes
	Emit   func(Event)
	// AckTimeout opts an established TCP relay into a fallback for a late
	// kernel user timeout. Zero keeps this link observation-only.
	AckTimeout time.Duration
}

type track struct {
	Link
	mu      sync.Mutex
	stopped bool
	d       detector
}

// Monitor runs one sampler per active server or client, with reserved UDP
// capacity. No timer or goroutine is added per connection.
type Monitor struct {
	mu      sync.Mutex
	tracks  map[*track]struct{}
	udp     int
	done    chan struct{}
	omitted int
}

func (m *Monitor) Watch(l Link) func() {
	m.mu.Lock()
	defer m.mu.Unlock()
	if l.UDP != nil && m.udp >= maxUDP || l.UDP == nil && len(m.tracks)-m.udp >= maxTCP {
		m.omitted++
		return func() {}
	}
	if m.tracks == nil {
		m.tracks = make(map[*track]struct{})
	}
	t := &track{Link: l, d: detector{start: time.Now()}}
	m.tracks[t] = struct{}{}
	if l.UDP != nil {
		m.udp++
	}
	if m.done == nil {
		m.done = make(chan struct{})
		go m.run(m.done)
	}
	return func() {
		t.mu.Lock()
		defer t.mu.Unlock()
		if t.stopped {
			return
		}
		t.stopped = true
		m.mu.Lock()
		delete(m.tracks, t)
		if l.UDP != nil {
			m.udp--
		}
		if len(m.tracks) == 0 {
			close(m.done)
			m.done = nil
		}
		m.mu.Unlock()
	}
}

func (m *Monitor) run(done <-chan struct{}) {
	tick := time.NewTicker(interval)
	defer tick.Stop()
	var work []*track
	var suppressed int
	report := time.Now().Add(time.Minute)
	for {
		select {
		case <-done:
			return
		case <-tick.C:
		}
		m.mu.Lock()
		if m.done != done {
			m.mu.Unlock()
			return
		}
		for t := range m.tracks {
			work = append(work, t)
		}
		omitted := 0
		if time.Now().After(report) {
			omitted, m.omitted = m.omitted, 0
			report = time.Now().Add(time.Minute)
		}
		m.mu.Unlock()
		if omitted > 0 || suppressed > 0 {
			slog.Warn("Link quality sampling limited", "event", "quality_limited", "omitted_legs", omitted, "suppressed_events", suppressed)
			suppressed = 0
		}
		// Bound warning bursts on a shared broken link. Summaries are
		// already limited to one per tracked leg per minute. After a
		// restart many are due together and must not consume this budget.
		budget := 16
		for _, t := range work {
			e, ok := t.poll(time.Now())
			if !ok {
				continue
			}
			if e.Reason != Summary {
				if budget > 0 {
					budget--
				} else {
					suppressed++
					if e.elapsed < time.Minute {
						continue
					}
					// poll has closed the window. Keep its counters even
					// when a simultaneous warning is over budget.
					e.Reason = Summary
				}
			}
			t.Emit(e)
		}
		clear(work)
		work = work[:0]
	}
}

// poll holds no registry lock. Stop waits for a snapshot, never a log write.
func (t *track) poll(now time.Time) (Event, bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.stopped {
		return Event{}, false
	}
	d := &t.d
	var why Signal
	if t.UDP != nil {
		why = d.udp(now, t.UDP())
		if t.Probes != nil {
			if r := t.Probes.drain(now, d); r != Summary {
				why = r
			}
		}
	} else {
		why = t.pollTCP(now, tcptune.CountersOf)
	}
	elapsed := now.Sub(d.start)
	e := Event{Reason: why, Leg: t.Leg, window: d.w, elapsed: elapsed, base: d.base}
	if t.AckTimeout > 0 && (why == SendStall || why == RetransmitTimeout) {
		e.ack = &ackSnapshot{Counters: d.prior, timeout: t.AckTimeout}
	}
	if elapsed >= time.Minute {
		d.start, d.beginUDP, d.w = now, d.lastUDP, window{}
		if why == Summary {
			return e, e.window != (window{})
		}
	}
	if why == Summary {
		return Event{}, false
	}
	d.lastEvent[why] = now
	return e, true
}

// Check the live stall independently of the warning cooldown, log budget
// and reporting window. A window's longest stall may have ended long ago.
func (t *track) pollTCP(now time.Time, counters func(net.Conn) (tcptune.Counters, error)) Signal {
	c, err := counters(t.TCP)
	if err != nil {
		if t.AckTimeout > 0 {
			t.d.blocked = time.Time{}
		}
		return Summary
	}
	why := t.d.tcp(now, c)
	timeout := t.AckTimeout
	if timeout <= 0 || t.d.blocked.IsZero() || now.Sub(t.d.blocked) < timeout || !silentRTO(&c, timeout) {
		return why
	}
	// An ACK or incoming data could have arrived since the sample. Recheck
	// the socket immediately before waking the relay with a timeout.
	fresh, err := counters(t.TCP)
	if err != nil {
		t.d.blocked = time.Time{}
	} else if fresh.BytesAcked == c.BytesAcked && silentRTO(&fresh, timeout) {
		_ = t.TCP.SetDeadline(now)
	}
	return why
}

// Require both a retransmission timeout and peer silence. Leave idle,
// half-closed and flow-controlled sockets to the kernel.
func silentRTO(c *tcptune.Counters, timeout time.Duration) bool {
	const fields = tcptune.CounterState | tcptune.CounterUnacked | tcptune.CounterBytesAcked |
		tcptune.CounterRetransmits | tcptune.CounterSinceAck | tcptune.CounterSinceData
	return c.Known(fields) && c.State == tcptune.StateEstablished &&
		c.Unacked > 0 && c.Retransmits > 0 && c.SinceAck >= timeout && c.SinceData >= timeout &&
		(!c.Known(tcptune.CounterSendWindow) || c.SendWindow > 0)
}

// Log carries only a session log ID, transport and numeric observations.
// Account names are restricted to the private session journal.
func (e Event) Log(logger *slog.Logger, id, transport string) {
	ctx := context.Background()
	if !logger.Enabled(ctx, e.Level()) {
		return
	}
	fields := e.Attrs()
	attrs := make([]slog.Attr, 0, 3+len(fields))
	attrs = append(attrs, slog.String("event", "link_quality"), slog.String("conn", id), slog.String("transport", transport))
	logger.LogAttrs(ctx, e.Level(), "Link quality", append(attrs, fields...)...)
}
