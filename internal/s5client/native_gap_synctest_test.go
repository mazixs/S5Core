package s5client

import (
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/mazixs/S5Core/pkg/nativeudp"
)

// Model 50 Hz voice at an RTT of 55 ms. Cut only the return leg between
// socket changes. The server follows the actual signal and Heard counters.
func TestNativeVoiceReturnGap(t *testing.T) {
	for _, tc := range []struct {
		name    string
		jitter  float64
		outage  time.Duration
		varyRTT bool
	}{
		{"early", 0, 700 * ms, false},
		{"late", .99, 700 * ms, false},
		{"past path loss", .5, 1300 * ms, false},
		{"RTT p50 55 p95 64", .75, 840 * ms, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				const cut, rtt = 3 * time.Second, 55 * ms
				var route routeModel
				l := newLiveness(t, nil, tc.jitter, nil, route.Heard, func(p *memPath) { p.delay = rtt })
				l.client.signal = func() {
					route.Lost(l.client.tellNext.Load())
					l.signals <- time.Now()
				}
				go l.client.run(func([]byte) {})
				var lastSeen, resumed time.Duration
				for at := 20 * ms; at <= 6*time.Second; at += 20 * ms {
					l.at(at)
					if tc.varyRTT {
						// Nine tick intervals at 55 ms and one at 64 ms.
						var extra time.Duration
						if at%(200*ms) == 0 {
							extra = 9 * ms
						}
						l.path.lag.Store(int64(extra))
					}
					switch at {
					case cut:
						interval := nativeActiveEvery + time.Duration(tc.jitter*float64(nativeActiveJitter))
						if got, want := l.path.probes.Load(), 2+int64((cut-rtt)/interval); got != want {
							t.Fatalf("healthy probes = %d, want %d", got, want)
						}
						l.path.dropDown.Store(true)
					case cut + 60*ms: // the last in-flight reply has arrived
						lastSeen = time.Duration(l.client.lastSeen.Load() - 1)
					case cut + tc.outage:
						l.path.dropDown.Store(false)
					}
					sent := l.client.carry([]byte("voice"))
					if route.Native() {
						l.path.answer(nativeudp.KindData, []byte("voice"))
						if at >= cut+tc.outage && sent == byNative && resumed == 0 {
							resumed = at
						}
					} else {
						l.client.tcpAnswer()
					}
				}
				signals := l.signalled()
				if len(signals) == 0 || l.client.fallbacks.Load() != 1 || !route.Native() {
					t.Fatalf("expected one fallback and recovery, signals %v", signals)
				}
				gap, recovery := signals[0]-lastSeen, resumed-cut-tc.outage
				t.Logf("last packet to signal %v, healed to bidirectional native %v", gap, recovery)
				if gap < nativeFresh || gap > 500*ms || recovery < rtt || recovery > 250*ms+64*ms+20*ms {
					t.Fatalf("signal after %v, native resumed after %v", gap, recovery)
				}
			})
		})
	}
}

// Neither a high RTT stream nor a sparse or send-only flow should acquire
// the early probe schedule, even when incoming application data stops.
func TestNativeGapProbesRequireFrequentIncomingDataAndLowRTT(t *testing.T) {
	for _, tc := range []struct {
		name      string
		rtt, tick time.Duration
	}{
		{"long RTT", 180 * ms, 20 * ms},
		{"sparse", 55 * ms, 500 * ms},
		{"send only", 55 * ms, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				l := startLivenessPath(t, nil, .5, nil, nil, func(p *memPath) { p.delay = tc.rtt })
				for at := 20 * ms; at <= 4*time.Second; at += 20 * ms {
					l.at(at)
					l.client.carry([]byte("input"))
					if tc.tick != 0 && at%tc.tick == 0 && at < 3*time.Second {
						l.path.answer(nativeudp.KindData, []byte("state"))
					}
				}
				if got := l.path.probes.Load(); got != 9 || l.client.fallbacks.Load() != 0 {
					t.Fatalf("want two setup probes and seven regular probes without fallback, got %d probes and %v", got, l.signalled())
				}
			})
		})
	}
}

func TestNativeVoicePauseAndOneMissingProbeDoNotCauseFallback(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var miss atomic.Bool
		l := startLivenessPath(t, func(int64) bool { return miss.Swap(false) }, .5, nil, nil, func(p *memPath) { p.delay = 55 * ms })
		stop := make(chan struct{})
		l.stream(stop)
		l.at(3 * time.Second)
		close(stop)
		// Silence on the receive side, plus one lost answer and a sudden
		// jump in RTT to 225 ms. The next probe is still answered in time.
		miss.Store(true)
		l.path.lag.Store(int64(170 * ms))
		for at := 3020 * ms; at <= 6*time.Second; at += 20 * ms {
			l.at(at)
			if l.client.carry([]byte("input")) != byNative {
				t.Fatalf("left native at %v", at)
			}
		}
		if got := l.signalled(); miss.Load() || len(got) != 0 {
			t.Fatalf("miss pending %v, fallback signals %v", miss.Load(), got)
		}
		if got := l.client.overdue.Load(); got != 1 {
			t.Fatalf("got %d overdue probes, want just the missing one", got)
		}
	})
}

func TestNativeStreamGapBacksOffOnPersistentLoss(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := startLivenessPath(t, nil, .5, nil, nil, func(p *memPath) { p.delay = 55 * ms })
		stop := make(chan struct{})
		defer close(stop)
		l.stream(stop)
		l.input(stop)
		l.at(3 * time.Second)
		l.path.dropDown.Store(true)
		l.at(4 * time.Second)
		if got := l.client.overdue.Load(); got < 2 {
			t.Fatalf("only %d overdue probes during the gap", got)
		}
		l.at(8 * time.Second)
		probes := l.path.probes.Load()
		l.at(28 * time.Second)
		if delta := l.path.probes.Load() - probes; delta != 10 || l.client.fallbacks.Load() != 1 {
			t.Fatalf("got %d probes and %d fallbacks, want one retry every two seconds and one fallback",
				delta, l.client.fallbacks.Load())
		}
		l.path.dropDown.Store(false)
		l.at(30100 * ms)
		if l.client.carry([]byte("input")) != byNative {
			t.Fatal("long outage did not recover")
		}
	})
}

func TestNativeBurstCannotSustainGapProbeCadence(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := startLivenessPath(t, nil, 0, nil, nil, func(p *memPath) { p.delay = 55 * ms })
		for at := 180 * ms; at <= 10*time.Second; at += 180 * ms {
			l.at(at)
			for range 8 {
				l.path.answer(nativeudp.KindData, []byte("batch"))
			}
		}
		l.at(10 * time.Second)
		// After setup at most one gap probe per ordinary interval.
		const limit = 2 + 2*(10*time.Second/(nativeActiveEvery+nativeStreamGap)) + 1
		if got := l.path.probes.Load(); got > int64(limit) || l.client.fallbacks.Load() != 0 {
			t.Fatalf("healthy burst schedule sent %d probes, signals %v", got, l.signalled())
		}
	})
}
