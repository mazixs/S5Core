package s5client

import (
	"context"
	"errors"
	"net"
	"testing"
	"testing/synctest"
	"time"
)

func TestChainGreetingFailureChecksIngressWithoutReplaying(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		server := newCountingServer(t) // consumes the pipelined CONNECT without answering
		cfg := testClientParams()
		pool := newIngressPool(t.Context(), []ingressEndpoint{{}, {}})
		cfg.ingress = pool
		probes := 0
		pool.probe = func(_ context.Context, c clientParams) error {
			probes++
			if c.ingressIndex == 0 {
				return &tunnelError{phase: phaseGreeting, err: context.DeadlineExceeded}
			}
			return nil
		}
		_, err := cfg.dialNext(t.Context(), "tcp", "192.0.2.3:443")
		if !isTimeout(err) || tunnelPhaseOf(err) != phaseGreeting {
			t.Fatalf("expected a greeting timeout, got %v", err)
		}
		synctest.Wait()
		if next := cfg.attempt().ingressIndex; next != 1 || probes != 3 || server.count() != 1 {
			t.Fatalf("next ingress %d, probes %d, CONNECT dials %d", next, probes, server.count())
		}
	})
}

func TestChainCanceledGreetingKeepsTransport(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		server := newCountingServer(t)
		cfg := testClientParams()
		cfg.WSUrl, cfg.TransportCooldown = "wss://192.0.2.1/ws", time.Minute
		policy, err := newClientPolicy(cfg)
		if err != nil {
			t.Fatal(err)
		}
		cfg.policy = policy
		cfg.ingress = newIngressPool(t.Context(), []ingressEndpoint{{}, {}})
		probes := 0
		cfg.ingress.probe = func(context.Context, clientParams) error {
			probes++
			return nil
		}
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		time.AfterFunc(2*prewarmRTT, cancel)
		_, err = cfg.dialNext(ctx, "tcp", "192.0.2.3:443")
		synctest.Wait()
		if !errors.Is(err, context.Canceled) || !cfg.attempt().usesWS() || probes != 0 || server.count() != 1 {
			t.Fatalf("after cancellation: error %v, transport %s, probes %d, dials %d", err, cfg.attempt().transport, probes, server.count())
		}
	})
}

func TestChainDialCanLeaveSharedIngressCheck(t *testing.T) {
	for _, cause := range []error{context.DeadlineExceeded, context.Canceled} {
		t.Run(cause.Error(), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				cfg := testClientParams()
				pool := newIngressPool(t.Context(), []ingressEndpoint{{}, {}})
				cfg.ingress = pool
				pool.probe = func(ctx context.Context, c clientParams) error {
					time.Sleep(ingressProbeConnect)
					if c.ingressIndex == 0 {
						return &tunnelError{phase: phaseDial, err: context.DeadlineExceeded}
					}
					return ctx.Err()
				}
				save := dialServer
				t.Cleanup(func() { dialServer = save })
				dials := 0
				dialServer = func(clientParams) (net.Conn, error) {
					dials++
					return nil, net.ErrClosed
				}
				const wait = 100 * time.Millisecond
				var ctx context.Context
				var cancel context.CancelFunc
				if errors.Is(cause, context.Canceled) {
					ctx, cancel = context.WithCancel(t.Context())
					time.AfterFunc(wait, cancel)
				} else {
					ctx, cancel = context.WithTimeout(t.Context(), wait)
				}
				defer cancel()
				start := time.Now()
				_, err := cfg.dialNext(ctx, "tcp", "192.0.2.3:443")
				if !errors.Is(err, cause) || time.Since(start) != wait {
					t.Errorf("dial ended after %v with %v, want %v after %v", time.Since(start), err, cause, wait)
				}
				other := cfg.attempt()
				if err := pool.waitForCheck(&other); err != nil || other.ingressIndex != 1 || dials != 1 {
					t.Fatalf("second caller got ingress %d, error %v, initial dials %d", other.ingressIndex, err, dials)
				}
			})
		})
	}
}
