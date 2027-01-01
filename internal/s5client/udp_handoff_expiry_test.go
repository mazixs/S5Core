package s5client

import (
	"errors"
	"net"
	"os"
	"testing"
	"testing/synctest"
	"time"
)

func TestStaleUDPHandoffDoesNotWaitForFIN(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		cfg := prewarmParams(true)
		cfg.instance = new(clientState)
		cfg.UDPNative, cfg.requestNativeExtensions = true, true
		cfg.sessionCtx, cfg.setup = t.Context(), new(udpSetup)
		p := &cfg.state().spares
		startPool(t, p, cfg)
		next := udpCadence{key: spareKey(cfg), at: p.stamp(), gap: time.Minute}
		c, remote := net.Pipe()
		defer remote.Close()
		fin := make(chan error, 1)
		p.activeUDP[0] = next
		p.handoff = &udpHandoff{
			source: cfg.sessionCtx, next: next, cfg: cfg,
			cancel: func() {}, stop: func() bool { return true },
			expire: time.AfterFunc(time.Minute, func() {}),
			conn:   finWritingPipe{Conn: c, result: fin},
			reply:  udpTunnelReply,
		}
		// Sleep advanced the wall clock past expiry before the timer ran.
		// The old peer keeps the connection open but never reads its FIN.
		p.now = func() time.Time { return next.at.wall.Add(next.gap + udpGapTolerance) }
		start := time.Now()
		if p.takeUDP(cfg, nativeHandoffRequest) != nil {
			t.Fatal("stale association handed out")
		}
		if elapsed := time.Since(start); elapsed != 0 {
			t.Errorf("stale reservation delayed normal dial by %s", elapsed)
		}
		select {
		case err := <-fin:
			if !errors.Is(err, os.ErrDeadlineExceeded) {
				t.Fatalf("final write returned %v, want a timeout", err)
			}
		case <-time.After(time.Second):
			t.Fatal("stale association was not closed")
		}
		synctest.Wait()
		if p.handoff != nil || cfg.state().minutes.prewarmWasted.Load() != 1 {
			t.Fatal("stale association was not released exactly once")
		}
	})
}
