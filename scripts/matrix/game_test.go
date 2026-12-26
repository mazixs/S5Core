package main

import (
	"encoding/binary"
	"errors"
	"io"
	"net"
	"sync"
	"testing"
	"time"
)

type tickReply struct {
	from *net.UDPAddr
	wire []byte
}

type tickReplies struct {
	tickConn
	packets []tickReply
}

func (r *tickReplies) ReadFrom(buf []byte) (int, net.Addr, error) {
	if len(r.packets) == 0 {
		return 0, nil, io.EOF
	}
	first := r.packets[0]
	r.packets = r.packets[1:]
	return copy(buf, first.wire), first.from, nil
}

func TestGameCountsOnlyEchoesOfItsOwnTicks(t *testing.T) {
	g := newGameStream(&prober{}, "", 4, 64, 200, gameShape{})
	g.dest = &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 7777}
	wrong := &net.UDPAddr{IP: g.dest.IP, Port: 8888}
	r := new(tickReplies)
	for seq, from := range []*net.UDPAddr{wrong, g.dest, g.dest, g.dest} {
		at := g.epoch.UnixNano()
		if seq != 2 {
			g.sentAt[seq].Store(at)
		}
		if seq == 1 {
			at--
		}
		buf := make([]byte, g.size)
		binary.BigEndian.PutUint64(buf, uint64(seq))
		binary.BigEndian.PutUint64(buf[8:], uint64(at))
		r.packets = append(r.packets, tickReply{from, buf})
	}
	g.receive(r)
	if g.rtt[0] != -1 || g.rtt[1] != -1 || g.rtt[2] != -1 || g.rtt[3] < 0 {
		t.Fatalf("unexpected ticks %v", g.rtt)
	}
}

func TestGameFailuresBeforeFirstReply(t *testing.T) {
	g := newGameStream(&prober{}, "", 2, 64, 200, gameShape{})
	var calls sync.WaitGroup
	for range 2 {
		calls.Go(func() { g.fail(io.ErrUnexpectedEOF) })
	}
	calls.Wait()
	if st, _ := g.summary(); st.Errors != 2 || st.FirstErr == "" || st.N != 0 {
		t.Fatalf("failed attempts lost: %+v", st)
	}
	g = newGameStream(&prober{}, "", 2, 64, 200, gameShape{})
	g.offered = 2
	if st, _ := g.summary(); st.Errors != 1 || st.Extra["loss_pct"] != 100 || st.Extra["offered_ticks"] != 2 {
		t.Fatalf("unanswered ticks: %+v", st)
	}
}

func TestWrongIdleEchoIsNotHealthy(t *testing.T) {
	left, right := net.Pipe()
	defer left.Close()
	go func() {
		defer right.Close()
		if _, err := io.ReadFull(right, make([]byte, 4)); err == nil {
			_, _ = right.Write([]byte("prev"))
		}
	}()
	if err := idleEcho(t.Context(), left, []byte("next"), make([]byte, 4)); err == nil {
		t.Fatal("accepted stale reply")
	}
}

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
		"offered_ticks": 6, "late_ticks": 1, "reordered_ticks": 1, "p95_ms": 102, "jitter_ms": 6.8,
		"over_100ms_pct": 200.0 / 6,
		"gap_p95_ms":     12, "gap_p99_ms": 12, "longest_gap_ms": 20,
	} {
		if got, ok := st.Extra[key]; !ok || got != want {
			t.Errorf("%s = %v, want %v", key, got, want)
		}
	}
}

func TestLateTicksUseReportedMedianAt64Hz(t *testing.T) {
	g := newGameStream(&prober{}, "", 4, 64, 200, gameShape{})
	g.offered = 4
	// One tick is exactly 15,625 us. Only the last reply exceeds p50 + one tick.
	copy(g.rtt, []int32{1000, 1000, 16625, 16626})
	st, _ := g.summary()
	if st.P50 != 1 || st.Extra["late_ticks"] != 1 || st.Extra["late_tick_pct"] != 25 {
		t.Fatalf("p50=%v, late ticks=%v (%v%%)", st.P50, st.Extra["late_ticks"], st.Extra["late_tick_pct"])
	}
}
