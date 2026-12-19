package main

import (
	"testing"
	"time"
)

func TestGameLateEchoWithoutLoss(t *testing.T) {
	g := newGameStream(&prober{}, "", 6, 100, 200, gameShape{})
	g.offered = 6
	start := time.Unix(1, 0)
	// Tick 1 arrives after tick 2. A duplicate must not split an arrival gap.
	for _, echo := range []struct{ seq, atMS int }{{0, 20}, {2, 40}, {1, 45}, {3, 50}, {3, 55}, {4, 62}, {5, 70}} {
		at := time.Duration(echo.atMS) * time.Millisecond
		g.recordEcho(echo.seq, start.Add(at), at-time.Duration(echo.seq)*g.gap)
	}
	st, _ := g.summary()
	for key, want := range map[string]float64{
		"loss_pct": 0, "late_tick_pct": 100.0 / 6, "reordered_pct": 100.0 / 6,
		"gap_p95_ms": 12, "gap_p99_ms": 12, "longest_gap_ms": 20,
	} {
		if got, ok := st.Extra[key]; !ok || got != want {
			t.Errorf("%s = %v, want %v", key, got, want)
		}
	}
}
