package s5client

import (
	"context"
	"errors"
	"io"
	"net"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

func TestIngressConnectBudget(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		old := dialOutbound
		t.Cleanup(func() { dialOutbound = old })
		var budget time.Duration
		dialOutbound = func(ctx context.Context, _, _ string) (net.Conn, error) {
			deadline, _ := ctx.Deadline()
			budget = time.Until(deadline)
			return nil, context.DeadlineExceeded
		}
		for _, tc := range []struct {
			cfg            clientParams
			outer, tcp, ws time.Duration
		}{
			{clientParams{}, 10 * time.Second, 10 * time.Second, 0},
			{clientParams{IngressRotation: true, IngressIPs: "192.0.2.2"}, 10 * time.Second, 10 * time.Second, 0},
			{clientParams{IngressFallbacks: "192.0.2.2"}, 10 * time.Second, 1250 * time.Millisecond, 1250 * time.Millisecond},
			{clientParams{IngressFallbacks: "192.0.2.2"}, time.Second, time.Second, 1250 * time.Millisecond},
			{clientParams{ingressProbe: true}, 1500 * time.Millisecond, 500 * time.Millisecond, 500 * time.Millisecond},
		} {
			ctx, cancel := context.WithTimeout(t.Context(), tc.outer)
			_, err := dialTCP(ctx, tc.cfg)
			cancel()
			ws := tc.cfg.wsOptions().ConnectTimeout
			if err == nil || budget != tc.tcp || ws != tc.ws {
				t.Fatalf("TCP budget %v, WS connect limit %v, err %v", budget, ws, err)
			}
		}
	})
}

func TestIngressSilentPrimaryLeavesTimeForSecondBackup(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		pool := newIngressPool(t.Context(), []ingressEndpoint{{}, {}, {}})
		cfg := clientParams{ingress: pool, DialTimeout: 10 * time.Second, HandshakeTimeout: 15 * time.Second}
		pool.probe = func(_ context.Context, c clientParams) error {
			if c.ingressIndex == 2 {
				time.Sleep(600 * time.Millisecond)
				return nil
			}
			time.Sleep(ingressProbeTimeout)
			return &tunnelError{phase: phaseDial, err: context.DeadlineExceeded}
		}
		save := dialServer
		t.Cleanup(func() { dialServer = save })
		stop := errors.New("reached live backup")
		dialServer = func(c clientParams) (net.Conn, error) {
			if c.ingressIndex == 2 {
				return nil, stop
			}
			time.Sleep(c.DialTimeout)
			return nil, context.DeadlineExceeded
		}
		start := time.Now()
		_, used, err := dialAttempt(cfg.attempt(), connectRequest())
		elapsed := time.Since(start)
		if !errors.Is(err, stop) || used.ingressIndex != 2 || elapsed >= cfg.HandshakeTimeout {
			pool.refresh(cfg) // let any outstanding shared check finish
			t.Fatalf("ingress %d after %v: %v", used.ingressIndex, elapsed, err)
		}
	})
}

func TestOrderedIngressBoundsSilentSpare(t *testing.T) {
	for _, tc := range []struct {
		name                  string
		negotiate, optimistic bool
		timeout, want         time.Duration
	}{
		{"unsent", true, false, 15 * time.Second, ingressConnectTimeout},
		{"pipelined", false, false, 15 * time.Second, ingressConnectTimeout},
		{"optimistic", false, true, 15 * time.Second, ingressConnectTimeout},
		{"shorter limit", false, true, 500 * time.Millisecond, 500 * time.Millisecond},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				server := newCountingServer(t)
				cfg := prewarmParams(true)
				cfg.ingress = newIngressPool(t.Context(), []ingressEndpoint{{}, {}})
				cfg.HandshakeTimeout = tc.timeout
				cfg.deferGreeting = tc.optimistic
				if tc.negotiate {
					cfg.ProxyUser = "alice"
				}
				spareFrom(t, server, cfg, drain)
				before, start := server.count(), time.Now()
				conn, err := dialObfsTunnel(cfg, connectRequest())
				if err == nil {
					defer conn.Close()
					_, err = awaitConnectReply(conn, cfg)
				}
				te, ok := errors.AsType[*tunnelError](err)
				if !ok || !isTimeout(err) || te.phase != phaseGreeting || te.beforeRequest != tc.negotiate || mayRetry(err) {
					t.Fatalf("greeting failure %+v, unsent request %t", te, tc.negotiate)
				}
				if got := time.Since(start); got != tc.want || server.count() != before+1 {
					t.Fatalf("silent spare took %v, want %v with only a replacement spare, dials %d", got, tc.want, server.count()-before)
				}
			})
		})
	}
}

func TestOrderedSpareRestoresDeadlineAfterGreeting(t *testing.T) {
	for _, optimistic := range []bool{false, true} {
		synctest.Test(t, func(t *testing.T) {
			server := newCountingServer(t)
			cfg := prewarmParams(true)
			cfg.ingress = newIngressPool(t.Context(), []ingressEndpoint{{}, {}})
			cfg.deferGreeting = optimistic
			spareFrom(t, server, cfg, func(raw net.Conn) {
				c, err := newObfsConnForTest(raw, cfg)
				if err != nil {
					return
				}
				defer c.Close()
				if _, err := io.ReadFull(c, make([]byte, 3+len(connectRequest()))); err != nil {
					return
				}
				if _, err := c.Write([]byte{socks5Ver, socks5NoAuth}); err != nil {
					return
				}
				// A slow destination says nothing about the path to the authenticated server.
				time.Sleep(2 * ingressConnectTimeout)
				_, _ = c.Write(successReply)
			})
			conn, err := dialObfsTunnel(cfg, connectRequest())
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			if code, err := awaitConnectReply(conn, cfg); err != nil || code != socks5Success {
				t.Fatalf("deferred=%t, CONNECT reply %d, error %v", optimistic, code, err)
			}
		})
	}
}

func TestIngressRetryUsesRemainingSetupTime(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		pool := newIngressPool(t.Context(), []ingressEndpoint{{serverAddr: "first"}, {serverAddr: "second"}})
		cfg := pool.apply(clientParams{DialTimeout: 10 * time.Second, HandshakeTimeout: 15 * time.Second})
		start := time.Now()
		time.Sleep(9 * time.Second) // Spent opening the original transport.
		original := &tunnelError{phase: phaseDial, beforeRequest: true, err: errors.New("unavailable")}
		pool.probe = func(_ context.Context, c clientParams) error {
			time.Sleep(time.Second)
			if c.ingressIndex == 0 {
				return original
			}
			return nil
		}
		var dialed []clientParams
		save := dialServer
		t.Cleanup(func() { dialServer = save })
		stop := errors.New("stop at the alternate dial")
		dialServer = func(c clientParams) (net.Conn, error) {
			dialed = append(dialed, c)
			return nil, stop
		}
		_, used, err := pool.retryDial(cfg, connectRequest(), original, start)
		if !errors.Is(err, stop) || len(dialed) != 1 {
			t.Fatalf("retry error = %v, dials = %d", err, len(dialed))
		}
		dial := dialed[0]
		if dial.ServerAddr != "second" || dial.HandshakeTimeout != 3*time.Second || !dial.awaitUpgrade {
			t.Fatalf("retry addr = %s, timeout = %v, wait for upgrade = %t", dial.ServerAddr, dial.HandshakeTimeout, dial.awaitUpgrade)
		}
		if used.ingressIndex != 1 || used.HandshakeTimeout != 15*time.Second || used.DialTimeout != 10*time.Second {
			t.Fatalf("returned addr = %s, handshake timeout = %v, dial timeout = %v", used.ServerAddr, used.HandshakeTimeout, used.DialTimeout)
		}
	})
}

func TestIngressRetryBoundsProbeWithUnlimitedHandshake(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		pool := newIngressPool(ctx, []ingressEndpoint{{}, {}})
		cfg := clientParams{}
		before := time.Now()
		original := &tunnelError{phase: phaseDial, beforeRequest: true}
		probes := 0
		pool.probe = func(ctx context.Context, _ clientParams) error {
			probes++
			<-ctx.Done()
			return original
		}
		_, used, err := pool.retryDial(cfg, connectRequest(), original, before)
		synctest.Wait()
		if kept := errors.Is(err, original); !kept || used.ingressIndex != 0 || probes != 1 || time.Since(before) != ingressRetryBudget {
			t.Fatalf("unlimited handshake retry: original error = %t, addr = %d, probes = %d, elapsed = %v", kept, used.ingressIndex, probes, time.Since(before))
		}
	})
}

func TestIngressRetryCanLeaveSharedCheck(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		pool := newIngressPool(t.Context(), []ingressEndpoint{{}, {}})
		cfg := clientParams{HandshakeTimeout: time.Second}
		original := &tunnelError{phase: phaseDial, beforeRequest: true}
		proceed := make(chan struct{})
		done := make(chan struct{})
		pool.probe = func(_ context.Context, c clientParams) error {
			<-proceed
			if c.ingressIndex == 0 {
				return original
			}
			return nil
		}
		go func() {
			pool.refresh(cfg)
			close(done)
		}()
		synctest.Wait()
		before := time.Now()
		_, used, err := pool.retryDial(cfg, connectRequest(), original, before)
		if kept := errors.Is(err, original); !kept || used.ingressIndex != 0 || time.Since(before) != cfg.HandshakeTimeout {
			t.Fatalf("waiting caller: original error = %t, addr = %d, elapsed = %v", kept, used.ingressIndex, time.Since(before))
		}
		close(proceed)
		<-done
		if pool.apply(cfg).ingressIndex != 1 {
			t.Fatal("the caller's timeout canceled the shared health check")
		}
	})
}

func TestIngressRetrySkipsAssociationThatLeftDuringCheck(t *testing.T) {
	pool := newIngressPool(t.Context(), []ingressEndpoint{{}, {}})
	setup := &udpSetup{}
	cfg := clientParams{setup: setup}
	original := &tunnelError{phase: phaseDial, beforeRequest: true}
	pool.probe = func(_ context.Context, c clientParams) error {
		if c.ingressIndex == 0 {
			return original
		}
		setup.abandon()
		return nil
	}
	save := dialServer
	t.Cleanup(func() { dialServer = save })
	dialServer = func(clientParams) (net.Conn, error) {
		t.Fatal("retried the application request after it left")
		return nil, net.ErrClosed
	}
	_, used, err := pool.retryDial(cfg, connectRequest(), original, time.Now())
	if kept := errors.Is(err, original); !kept || used.ingressIndex != 0 || pool.apply(cfg).ingressIndex != 1 {
		t.Fatalf("original error = %t, application addr = %d, confirmed addr = %d", kept, used.ingressIndex, pool.apply(cfg).ingressIndex)
	}
}

func TestIngressRetrySkipsExpiredOrPossiblyDeliveredRequests(t *testing.T) {
	pool := newIngressPool(t.Context(), []ingressEndpoint{{}, {}})
	pool.probe = func(context.Context, clientParams) error {
		t.Fatal("started a probe for a request that cannot be retried")
		return nil
	}
	cfg := clientParams{HandshakeTimeout: time.Second}
	for _, tc := range []struct {
		name    string
		failure *tunnelError
		start   time.Time
	}{
		{"expired", &tunnelError{phase: phaseDial, beforeRequest: true}, time.Now().Add(-time.Minute)},
		{"unanswered greeting", &tunnelError{phase: phaseGreeting}, time.Now()},
		{"deferred dial failure", &tunnelError{phase: phaseDial}, time.Now()},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, used, err := pool.retryDial(cfg, connectRequest(), tc.failure, tc.start)
			if kept := errors.Is(err, tc.failure); !kept || used.ingressIndex != 0 {
				t.Fatalf("original error = %t, addr = %d", kept, used.ingressIndex)
			}
		})
	}
}

func TestIngressAuthRejectionPausesAllProbes(t *testing.T) {
	for _, tc := range []struct {
		name        string
		rejectIndex int
		expected    int32
	}{{"primary", 0, 1}, {"alternate", 1, 3}} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				pool := newIngressPool(ctx, []ingressEndpoint{{}, {}, {}})
				cfg := clientParams{ingress: pool}
				wss := cfg
				wss.transport = transportWS
				down := &tunnelError{phase: phaseDial, beforeRequest: true}
				reject := &tunnelError{phase: phaseAuthRejected}
				var calls atomic.Int32
				var healthy atomic.Bool
				pool.probe = func(_ context.Context, c clientParams) error {
					calls.Add(1)
					if healthy.Load() {
						return nil
					}
					if c.ingressIndex == tc.rejectIndex {
						return reject
					}
					return down
				}
				pool.refresh(cfg)
				if calls.Load() != tc.expected {
					t.Fatalf("probes before rejection = %d, want %d", calls.Load(), tc.expected)
				}
				healthy.Store(true)
				pool.notify(wss, down)
				pool.refresh(wss)
				_, _, _ = pool.retryDial(cfg, connectRequest(), down, time.Now())
				time.Sleep(ingressAuthBackoff - time.Nanosecond)
				if calls.Load() != tc.expected {
					t.Fatalf("probes continued during authentication backoff: %d", calls.Load())
				}
				time.Sleep(time.Nanosecond)
				pool.refresh(wss)
				if calls.Load() <= tc.expected {
					t.Fatal("authentication backoff did not expire")
				}
			})
		})
	}
}

func TestIngressAuthRejectionAtDeadlineStillPausesProbes(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		pool := newIngressPool(t.Context(), []ingressEndpoint{{}, {}})
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()
		calls := 0
		pool.probe = func(context.Context, clientParams) error {
			calls++
			time.Sleep(2 * time.Second)
			return &tunnelError{phase: phaseAuthRejected}
		}
		check := pool.startCheck(clientParams{})
		pool.refreshContext(ctx, clientParams{})
		if ctx.Err() == nil {
			t.Fatal("returned before caller's deadline")
		}
		<-check
		pool.refresh(clientParams{transport: transportWS})
		if calls != 1 {
			t.Fatalf("made %d probes after an explicit rejection", calls)
		}
	})
}

func TestIngressRejectionStopsOtherTransportCheckingAlternates(t *testing.T) {
	pool := newIngressPool(t.Context(), []ingressEndpoint{{}, {}})
	entered := make(chan struct{})
	resume := make(chan struct{})
	done := make(chan struct{})
	var obfsCalls atomic.Int32
	pool.probe = func(_ context.Context, cfg clientParams) error {
		if cfg.usesWS() {
			return &tunnelError{phase: phaseAuthRejected}
		}
		if obfsCalls.Add(1) == 1 {
			close(entered)
			<-resume
		}
		return &tunnelError{phase: phaseDial}
	}
	go func() {
		pool.refresh(clientParams{})
		close(done)
	}()
	<-entered
	pool.refresh(clientParams{transport: transportWS})
	close(resume)
	<-done
	if calls := obfsCalls.Load(); calls != 1 {
		t.Fatalf("the other transport made %d probes after a shared credential rejection", calls)
	}
}
