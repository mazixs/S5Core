package s5client

import (
	"context"
	"errors"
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
