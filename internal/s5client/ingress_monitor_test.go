package s5client

import (
	"context"
	"errors"
	"net"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/mazixs/S5Core/pkg/obfs"
)

func TestIngressHealthChecksRequirePathFailure(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		pool := newIngressPool(t.Context(), []ingressEndpoint{{}, {}})
		probes := 0
		pool.probe = func(context.Context, clientParams) error {
			probes++
			return nil
		}
		attempt := clientParams{ingress: pool}.attempt()

		time.Sleep(obfs.DefaultSaltRetention)
		synctest.Wait()
		if probes != 0 {
			t.Errorf("idle client made %d authenticated probes", probes)
		}
		canceled := &tunnelError{phase: phaseDial, beforeRequest: true, err: context.Canceled}
		_, _, _ = pool.retryDial(attempt, connectRequest(), canceled, time.Now())
		pool.notify(attempt, canceled)
		synctest.Wait()
		if probes != 0 {
			t.Fatalf("canceled dial triggered %d ingress probes", probes)
		}
		pool.notify(attempt, &tunnelError{phase: phaseConnectReply, err: errors.New("destination failed")})
		synctest.Wait()
		if probes != 0 {
			t.Errorf("destination failure triggered an ingress probe: %d probes", probes)
		}
		pool.notify(attempt, &tunnelError{phase: phaseGreeting, err: errors.New("greeting failed")})
		synctest.Wait()
		if probes != 1 {
			t.Errorf("got %d probes after path failure, want one", probes)
		}
		time.Sleep(obfs.DefaultSaltRetention)
		synctest.Wait()
		if probes != 1 {
			t.Errorf("health check caused new probes in the next idle interval: %d total probes", probes)
		}
	})
}

func TestOrderedIngressWaitsForRealRepliesDuringRecovery(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		pool := newIngressPool(t.Context(), []ingressEndpoint{{}, {}})
		cfg := clientParams{ingress: pool, OptimisticConnect: true}
		other := cfg
		other.transport = transportWS
		other.WSUrl = "wss://192.0.2.1/ws"
		failure := &tunnelError{phase: phaseDial, err: context.DeadlineExceeded}
		if !cfg.attempt().OptimisticConnect {
			t.Fatal("healthy ingress lost optimistic replies")
		}
		pool.probe = func(context.Context, clientParams) error {
			time.Sleep(time.Second)
			return failure
		}
		done := pool.startCheck(cfg)
		if cfg.attempt().OptimisticConnect || !other.attempt().OptimisticConnect {
			t.Error("only the transport being checked should wait for a real SOCKS reply")
		}
		<-done
		if cfg.attempt().OptimisticConnect {
			t.Error("early success while all addresses are resting")
		}
		time.Sleep(ingressRetryDelay)
		if !cfg.attempt().OptimisticConnect {
			t.Error("did not resume after the cooldown")
		}
		pool.probe = func(_ context.Context, c clientParams) error {
			if c.ingressIndex == 0 {
				return failure
			}
			return nil
		}
		pool.refresh(cfg)
		if next := cfg.attempt(); next.ingressIndex != 1 || !next.OptimisticConnect {
			t.Fatal("confirmed backup should accept optimistic requests immediately")
		}
	})
}

func TestRequestsJoinAnActiveIngressCheck(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		pool := newIngressPool(t.Context(), []ingressEndpoint{{serverAddr: "primary"}, {serverAddr: "alternate"}})
		cfg := clientParams{ingress: pool, HandshakeTimeout: 5 * time.Second}
		down := &tunnelError{phase: phaseDial, err: context.DeadlineExceeded}
		recovered := false
		var probes atomic.Int32
		pool.probe = func(_ context.Context, c clientParams) error {
			probes.Add(1)
			time.Sleep(time.Second)
			if recovered && c.ingressIndex == 1 {
				return nil
			}
			return down
		}
		save := dialServer
		t.Cleanup(func() { dialServer = save })
		var dials atomic.Int32
		stop := errors.New("stop at the first actual dial")
		dialServer = func(c clientParams) (net.Conn, error) {
			dials.Add(1)
			if c.ServerAddr != "alternate" || c.HandshakeTimeout != 2*time.Second {
				t.Errorf("dialed %s with %v left", c.ServerAddr, c.HandshakeTimeout)
			}
			return nil, stop
		}
		request := func(cfg clientParams) error {
			_, _, err := dialAttempt(cfg.attempt(), connectRequest())
			return err
		}
		done := pool.startCheck(cfg)
		short := cfg
		short.HandshakeTimeout = 100 * time.Millisecond
		start := time.Now()
		if err := request(short); !isTimeout(err) || time.Since(start) != short.HandshakeTimeout {
			t.Errorf("short caller waited %v, error %v", time.Since(start), err)
		}
		const n = 16
		failures := make(chan error, n)
		for range n {
			go func() { failures <- request(cfg) }()
		}
		<-done
		for range n {
			if err := <-failures; err == nil || errors.Is(err, stop) {
				t.Fatalf("joined request %v", err)
			}
		}
		if err := request(cfg); err == nil || dials.Load() != 0 {
			t.Fatalf("made %d dials during or just after a failed scan, error %v", dials.Load(), err)
		}
		time.Sleep(ingressProbeConnect)
		for range n {
			go func() { failures <- request(cfg) }()
		}
		for range n {
			if err := <-failures; err == nil || errors.Is(err, stop) {
				t.Fatalf("automatic recheck: %v", err)
			}
		}
		if probes.Load() != 4 || dials.Load() != 0 {
			t.Fatalf("expected one primary recheck after three original probes, got %d checks and %d dials", probes.Load(), dials.Load())
		}
		time.Sleep(ingressRetryDelay)
		recovered = true
		pool.startCheck(cfg)
		if err := request(cfg); !errors.Is(err, stop) || dials.Load() != 1 {
			t.Fatalf("dials %d, error %v", dials.Load(), err)
		}
	})
}

func TestIngressNotificationBurstSharesCheckUntilShutdown(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		pool := newIngressPool(ctx, []ingressEndpoint{{}, {}})
		var probes atomic.Int32
		var stopped atomic.Bool
		pool.probe = func(ctx context.Context, _ clientParams) error {
			probes.Add(1)
			<-ctx.Done()
			stopped.Store(true)
			return ctx.Err()
		}
		attempt := clientParams{ingress: pool}.attempt()
		failure := &tunnelError{phase: phaseGreeting, err: errors.New("greeting failed")}
		pool.notify(attempt, failure)
		synctest.Wait()
		for range 32 {
			pool.notify(attempt, failure)
		}
		synctest.Wait()
		if got := probes.Load(); got != 1 {
			t.Errorf("got %d probes for one burst, want one", got)
		}
		cancel()
		synctest.Wait()
		if !stopped.Load() {
			t.Error("pool shutdown did not cancel its active probe")
		}
		pool.notify(attempt, failure)
		synctest.Wait()
		if got := probes.Load(); got != 1 {
			t.Errorf("shutdown started a new probe, got %d probes", got)
		}
	})
}
