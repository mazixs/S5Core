package quality

import (
	"testing"
	"testing/synctest"
	"time"

	"github.com/mazixs/S5Core/internal/tcptune"
)

func TestFirstRTTAndCooldownBoundaries(t *testing.T) {
	start := time.Unix(1, 0)
	var d detector
	if got := d.sample(start, 500*time.Millisecond); got != HighRTT {
		t.Errorf("first 500 ms sample = %v, want HighRTT", got)
	}
	d.lastEvent[HighRTT] = start
	if d.due(start.Add(warningCooldown-time.Nanosecond), HighRTT) || !d.due(start.Add(warningCooldown), HighRTT) {
		t.Fatal("warning should become eligible exactly at the cooldown boundary")
	}
}

func TestSingleSpikeAndZeroLossJitter(t *testing.T) {
	start := time.Now()
	var d detector
	for i, test := range []struct {
		ms     int
		reason Signal
	}{{50, Summary}, {51, Summary}, {88, Jitter}, {50, Summary}, {1200, RTT}, {50, Summary}} {
		if got := d.sample(start.Add(time.Duration(i)*interval), time.Duration(test.ms)*time.Millisecond); got != test.reason {
			t.Fatalf("sample %d: %s, want %s", test.ms, reasons[got], reasons[test.reason])
		}
	}
	if d.w.samples != 6 || d.w.pairs != 5 || d.w.peak != 1200*time.Millisecond || d.w.maxStep != 1150*time.Millisecond || d.w.variation != 2376*time.Millisecond {
		t.Fatalf("lost a short burst: %+v", d.w)
	}
	d.sample(start.Add(time.Minute), 30*time.Millisecond)
	if d.w.pairs != 5 {
		t.Fatal("idle period counted as jitter")
	}
}

func TestTCPOnlyCountsActiveSocketsAndOutstandingData(t *testing.T) {
	t0 := time.Now()
	c := tcptune.Counters{Has: tcptune.CounterRTT | tcptune.CounterUnacked | tcptune.CounterBytesAcked | tcptune.CounterRetransmits | tcptune.CounterTotalRetrans, RTT: 50 * time.Millisecond, BytesAcked: 20}
	var d detector
	d.tcp(t0, c)
	c.RTT = time.Second
	if d.tcp(t0.Add(time.Second), c) != Summary || d.w.samples != 1 {
		t.Fatal("idle RTT changed statistics")
	}
	c.BytesAcked++
	if d.tcp(t0.Add(2*time.Second), c) != RTT {
		t.Fatal("missed RTT spike")
	}
	c.Unacked = 1
	c.Retransmits = 1
	c.TotalRetrans = 2
	if d.tcp(t0.Add(3*time.Second), c) != RetransmitTimeout || d.w.retransmits != 2 {
		t.Fatal("missed RTO")
	}
	if d.tcp(t0.Add(4*time.Second), c) != SendStall {
		t.Fatal("waiting for ACK without progress")
	}
	c.BytesAcked++
	if d.tcp(t0.Add(5*time.Second), c) == SendStall {
		t.Fatal("new ACK did not clear stall")
	}
}

func TestSendStallNeedsEvidenceOfNoACKProgress(t *testing.T) {
	start := time.Now()
	const windows = tcptune.CounterInFlightBytes | tcptune.CounterBytesSent
	c := tcptune.Counters{Has: windows}
	var d detector
	for i := range 3 {
		c.BytesSent += 100
		c.InFlightBytes += 100
		got := d.tcp(start.Add(time.Duration(i)*interval), c)
		if (got == SendStall) != (i == 2) {
			t.Fatalf("tick %d, every new byte still in flight: %v", i, got)
		}
	}
	// ACKs can arrive even while the outstanding byte count grows.
	for i, flight := range []uint32{350, 350, 400, 50, 0} {
		c.BytesSent += 100
		c.InFlightBytes = flight
		if d.tcp(start.Add(time.Duration(i+3)*interval), c) == SendStall {
			t.Fatalf("ACK progress with %d bytes still in flight counted as a stall", flight)
		}
	}
	// Neither packets outstanding alone (older Linux) nor bytes outstanding
	// alone can distinguish a full, flowing pipe from one that stalled.
	for _, field := range []tcptune.CounterField{tcptune.CounterUnacked, tcptune.CounterInFlightBytes} {
		var partial detector
		c := tcptune.Counters{Has: field, Unacked: 1, InFlightBytes: 100}
		partial.tcp(start, c)
		if partial.tcp(start.Add(time.Second), c) == SendStall {
			t.Fatalf("inferred a stall from field %v alone", field)
		}
	}
}

func TestUDPGapNeedsTwoWayTrafficAndContinuedInput(t *testing.T) {
	d := detector{}
	start := time.Now()
	u := UDP{}
	for i := range 10 {
		u.Up += 5
		if i >= 4 && i < 7 {
			u.Down++
		}
		if i == 9 {
			u.Up -= 5
		}
		got := d.udp(start.Add(time.Duration(i)*interval), u)
		if (got == ReplyGap) != (i == 8) {
			t.Fatalf("tick %d: %v", i, got)
		}
	}
	for _, v := range []struct {
		u      UDP
		signal Signal
	}{
		{UDP{Lost: 1}, Loss}, {UDP{Lost: 1}, Summary}, {UDP{Lost: 1, Late: 3}, Reordering},
		{UDP{Lost: 1, Late: 3, Drops: 1}, Dropped}, {UDP{Lost: 1, Late: 3, Drops: 1, Fallbacks: 1}, Fallback},
	} {
		v.u.Up, v.u.Down = u.Up, u.Down
		if got := d.udp(start.Add(10*time.Second), v.u); got != v.signal {
			t.Fatalf("counter delta %v: got %d", v.u, got)
		}
	}
}

func TestGapCooldownDoesNotSilenceNewSymptoms(t *testing.T) {
	start := time.Now()
	var u UDP
	var probes Probes
	tr := track{Link: Link{UDP: func() UDP { return u }, Probes: &probes}, d: detector{start: start}}
	for i, want := range []Signal{Summary, Summary, Summary, Summary, ReplyGap, Fallback, ProbeGap, Loss, Summary} {
		u.Up++
		if i < 3 {
			u.Down++
		}
		if i == 5 {
			u.Fallbacks++
		}
		if i >= 6 {
			probes.Waiting(time.Duration(i-4) * interval)
		}
		if i == 7 {
			u.Lost++
		}
		e, ok := tr.poll(start.Add(time.Duration(i) * interval))
		if ok != (want != Summary) || e.Reason != want {
			t.Fatalf("tick %d: emitted %v, reason %s, want %s", i, ok, reasons[e.Reason], reasons[want])
		}
	}
	if tr.d.w.longest != 3*time.Second || tr.d.w.wait != 2*time.Second {
		t.Fatal("cooldown lost the continuing gap durations")
	}
}

func TestLiveEventsAndCooldownLeaveMinutePeaksIntact(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var m Monitor
		var p Probes
		events := make(chan Event, 8)
		stop := m.Watch(Link{Leg: "native_udp", UDP: func() UDP { return UDP{} }, Probes: &p, Emit: func(e Event) { events <- e }})
		synctest.Wait()
		for _, v := range []int{50, 1200, 50, 1500, 50} {
			p.Record(time.Now(), time.Duration(v)*time.Millisecond)
			time.Sleep(interval)
			synctest.Wait()
		}
		if len(events) != 1 {
			t.Fatalf("got %d warnings", len(events))
		}
		if e := <-events; e.Reason != RTT || !e.Incident() {
			t.Fatalf("warning %+v", e)
		}
		time.Sleep(time.Minute)
		synctest.Wait()
		if len(events) != 1 {
			t.Fatalf("got %d summaries", len(events))
		}
		if e := <-events; e.Reason != Summary || e.peak != 1500*time.Millisecond || e.samples != 5 {
			t.Fatalf("summary %+v", e)
		}
		time.Sleep(time.Minute)
		synctest.Wait()
		if len(events) != 0 {
			t.Fatal("idle minute was logged")
		}
		stop()
		stop()
		synctest.Wait()
		if m.done != nil || len(m.tracks) > 0 {
			t.Fatal("sampler leaked")
		}
	})
}

func TestSimultaneousMinuteReportsDoNotCrowdOutWarnings(t *testing.T) {
	for _, affected := range []int{1, 25} {
		synctest.Test(t, func(t *testing.T) {
			var m Monitor
			start := time.Now()
			events := make(chan Event, 32)
			for i := range 25 {
				defer m.Watch(Link{Leg: "native_udp", UDP: func() UDP {
					u := UDP{Up: 1, Down: 1}
					if i < affected && time.Since(start) >= time.Minute {
						u.Lost = 1
					}
					return u
				}, Emit: func(e Event) { events <- e }})()
			}
			time.Sleep(time.Minute)
			synctest.Wait()
			if len(events) != 25 {
				t.Fatalf("got %d simultaneous reports, want 25", len(events))
			}
			var warnings, losses int
			for range 25 {
				e := <-events
				if e.Reason == Loss {
					warnings++
				}
				if e.udp.Lost == 1 {
					losses++
				}
			}
			if warnings != min(affected, 16) || losses != affected {
				t.Fatalf("%d affected legs: got %d warnings and %d windows with loss", affected, warnings, losses)
			}
		})
	}
}

func TestUnknownCountersAndMissingUDPProbesAreNotZeroLatency(t *testing.T) {
	var d detector
	d.tcp(time.Now(), tcptune.Counters{RTT: time.Second})
	if d.w.samples != 0 {
		t.Fatal("kernel did not provide RTT")
	}
	e := Event{Leg: "native_udp", Reason: Loss}
	for _, a := range e.Attrs() {
		if a.Key == "rtt_ms" || a.Key == "jitter_ms" {
			t.Fatalf("invented measurement: %s", a.Key)
		}
	}
}
