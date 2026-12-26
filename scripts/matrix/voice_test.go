package main

import (
	"testing"
	"time"
)

func TestVoiceHandoffWindow(t *testing.T) {
	// 250 ticks of startup, 2750 in steady state, 250 after replacement,
	// and a final tick exactly on the steady-state boundary.
	g := newGameStream(&prober{}, "", 3251, 50, 120, gameShape{voice: true})
	g.voice.start = g.epoch.UnixNano()
	g.voice.changes = 1
	g.offered = g.n
	for i := range g.n {
		scheduled := g.epoch.Add(time.Duration(i) * g.gap)
		if i == 0 || i == 3002 {
			continue
		}
		sent := scheduled
		if i == 3000 {
			// Setup consumed 60 ms before the first packet. The RTT is only 75 ms.
			sent = sent.Add(60 * time.Millisecond)
		}
		g.sentAt[i].Store(sent.UnixNano())
		if i == 2999 {
			continue // Sent on the old association without a reply.
		}
		g.rtt[i] = 75000
	}
	g.rtt[3001] = -1
	g.rtt[3000] = -1
	g.recordEcho(3001, g.epoch.Add(60*time.Second+95*time.Millisecond), 75*time.Millisecond)
	g.recordEcho(3000, g.epoch.Add(60*time.Second+135*time.Millisecond), 75*time.Millisecond)
	st, _ := g.summary()
	if first := st.Marks["voice_first_echo_ms"]; len(first) != 1 || first[0] != 95 || st.Marks["voice_missed_ticks"][0] != 2 {
		t.Fatalf("first echo and misses: %v", st.Marks)
	}
	for key, want := range map[string]float64{
		"voice_changes": 1, "voice_steady_ticks": 2751, "voice_switch_ticks": 250,
		"voice_switch_lost": 1, "voice_steady_lost": 1, "voice_switch_reordered": 1,
		"voice_switch_skipped": 1, "voice_steady_skipped": 0,
		"voice_switch_miss100_pct": .8, "voice_switch_max_ms": 135, "voice_steady_p99_ms": 75,
		"voice_switch_p95_ms": 75, "voice_steady_p95_ms": 75,
	} {
		if got, ok := st.Extra[key]; !ok || got != want {
			t.Fatalf("%s=%v, want %v", key, got, want)
		}
	}
}

func TestVoiceHandoffDeadlineIncludesSetup(t *testing.T) {
	g := newGameStream(&prober{}, "", 3002, 50, 120, gameShape{voice: true})
	g.voice.start = g.epoch.UnixNano()
	g.offered = g.n
	for i := range g.n {
		g.sentAt[i].Store(g.voice.start + int64(time.Duration(i)*g.gap))
		g.rtt[i] = 1000
	}
	// Both RTTs are below 100 ms. Setup pushes the second tick 1 us past its deadline.
	g.sentAt[3000].Add(int64(30 * time.Millisecond))
	g.sentAt[3001].Add(int64(10 * time.Millisecond))
	g.rtt[3000], g.rtt[3001] = 70000, 90001
	st, _ := g.summary()
	if st.Extra["voice_switch_miss100_pct"] != 50 || st.Extra["voice_switch_lost"] != 0 ||
		st.Marks["voice_missed_ticks"][0] != 1 {
		t.Fatalf("switch deadline stats: %v, marks: %v", st.Extra, st.Marks)
	}
}

func TestVoiceHandoffWithoutReplies(t *testing.T) {
	g := newGameStream(&prober{}, "", 3001, 50, 120, gameShape{voice: true})
	g.offered = g.n
	st, _ := g.summary()
	if st.Extra["voice_switch_miss100_pct"] != 100 || st.Extra["voice_switch_lost"] != 1 || st.Errors == 0 {
		t.Fatalf("%+v", st)
	}
	if st.Marks["voice_first_echo_ms"][0] != -1 || st.Marks["voice_missed_ticks"][0] != 1 {
		t.Fatalf("missing interval was hidden: %v", st.Marks)
	}
	if _, ok := st.Extra["voice_switch_p99_ms"]; ok {
		t.Fatal("reported latency without a reply")
	}
}
