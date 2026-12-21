package main

import (
	"errors"
	"io"
	"net"
	"testing"
	"time"
)

func TestTCPTicksSplitAndCombined(t *testing.T) {
	left, right := net.Pipe()
	defer left.Close()
	go func() {
		defer right.Close()
		_, _ = right.Write([]byte("ab"))
		_, _ = right.Write([]byte("cdefghx"))
	}()
	stream := &tcpTicks{Conn: left, size: 4}
	buf := make([]byte, 12)
	for _, want := range []string{"abcd", "efgh"} {
		if n, _, err := stream.ReadFrom(buf); err != nil || string(buf[:n]) != want {
			t.Fatalf("read %q, err=%v, want %q", buf[:n], err, want)
		}
	}
	if n, _, err := stream.ReadFrom(buf); n != 1 || !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("partial tick length=%d, err=%v", n, err)
	}
}

func TestGameLateEchoWithoutLoss(t *testing.T) {
	g := newGameStream(&prober{}, "", 6, 100, 200, gameShape{})
	g.offered = 6
	start := time.Unix(1, 0)
	// Tick 1 arrives after tick 2. A duplicate must not split an arrival gap.
	for _, echo := range []struct{ seq, atMS int }{{0, 20}, {2, 40}, {1, 45}, {3, 50}, {3, 55}, {4, 62}, {5, 70}} {
		at := time.Duration(echo.atMS) * time.Millisecond
		g.recordEcho(echo.seq, start.Add(at), 80*time.Millisecond+at-time.Duration(echo.seq)*g.gap)
	}
	st, _ := g.summary()
	for key, want := range map[string]float64{
		"loss_pct": 0, "late_tick_pct": 100.0 / 6, "reordered_pct": 100.0 / 6,
		"over_100ms_pct": 200.0 / 6,
		"gap_p95_ms":     12, "gap_p99_ms": 12, "longest_gap_ms": 20,
	} {
		if got, ok := st.Extra[key]; !ok || got != want {
			t.Errorf("%s = %v, want %v", key, got, want)
		}
	}
}
