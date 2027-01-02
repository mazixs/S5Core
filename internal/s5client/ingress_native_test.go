package s5client

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

func TestOrderedIngressNativeSelection(t *testing.T) {
	for _, tc := range []struct {
		name                string
		first, second       int
		disabled, duplicate bool
		want, probes        int
	}{
		{name: "one flow hides a broken address", first: 1, second: 3, want: 2, probes: 6},
		{name: "prefer more replies", first: 1, second: 2, want: 2, probes: 6},
		{name: "prefer earlier on equal replies", first: 2, second: 2, want: 1, probes: 6},
		{name: "all native paths blocked", want: 1, probes: 6},
		{name: "working first ends search", first: 3, second: 3, want: 1, probes: 3},
		{name: "port reuse cannot vote twice", first: 3, second: 2, duplicate: true, want: 2, probes: 6},
		{name: "native disabled", second: 3, disabled: true, want: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pool := newIngressPool(t.Context(), []ingressEndpoint{{}, {}, {}})
			cfg := clientParams{ingress: pool, UDPNative: !tc.disabled}
			var calls [3]atomic.Int32
			pool.probe = func(_ context.Context, cfg clientParams) error {
				if cfg.ingressIndex == 0 {
					return &tunnelError{phase: phaseDial}
				}
				return nil
			}
			pool.nativeProbe = func(_ context.Context, cfg clientParams) (netip.AddrPort, error) {
				i := cfg.ingressIndex
				n := int(calls[i].Add(1))
				if n > [3]int{0, tc.first, tc.second}[i] {
					return netip.AddrPort{}, context.DeadlineExceeded
				}
				if tc.duplicate && i == 1 {
					n = 1
				}
				return netip.AddrPortFrom(netip.IPv6Loopback(), uint16(1000+n)), nil
			}
			pool.refresh(cfg.attempt())
			if got := cfg.attempt().ingressIndex; got != tc.want {
				t.Fatalf("selected ingress %d, want %d", got, tc.want)
			}
			if calls[0].Load() != 0 || int(calls[1].Load()+calls[2].Load()) != tc.probes {
				t.Fatalf("native probes per ingress: %d, %d, %d", calls[0].Load(), calls[1].Load(), calls[2].Load())
			}
		})
	}
}

func TestOrderedIngressDoesNotSampleWithoutChoice(t *testing.T) {
	pool := newIngressPool(t.Context(), []ingressEndpoint{{}, {}, {}})
	pool.probe = func(_ context.Context, cfg clientParams) error {
		if cfg.ingressIndex != 2 {
			return &tunnelError{phase: phaseDial}
		}
		return nil
	}
	pool.nativeProbe = func(context.Context, clientParams) (netip.AddrPort, error) {
		t.Error("sampling the only usable ingress")
		return netip.AddrPort{}, nil
	}
	cfg := clientParams{ingress: pool, UDPNative: true}
	pool.refresh(cfg.attempt())
	if got := cfg.attempt().ingressIndex; got != 2 {
		t.Fatalf("selected ingress %d, want 2", got)
	}
}

func TestOrderedIngressRetainsTCPWhenOptionalCheckTimesOut(t *testing.T) {
	pool := newIngressPool(t.Context(), []ingressEndpoint{
		{serverAddr: "primary"}, {serverAddr: "legacy"}, {serverAddr: "slow"},
	})
	cfg := clientParams{ingress: pool, UDPNative: true, instance: new(clientState)}
	cfg.state().noNative.Store(nativeKey(pool.withEndpoint(cfg, 1)), time.Now())
	pool.probe = func(_ context.Context, cfg clientParams) error {
		switch cfg.ingressIndex {
		case 0:
			return &tunnelError{phase: phaseDial}
		case 1:
			return nil
		default:
			// A handshake may finish concurrently with its own deadline.
			return context.DeadlineExceeded
		}
	}
	pool.nativeProbe = func(context.Context, clientParams) (netip.AddrPort, error) {
		t.Error("sampling an endpoint already known not to support native UDP")
		return netip.AddrPort{}, nil
	}
	pool.refresh(cfg.attempt())
	if got := cfg.attempt().ingressIndex; got != 1 {
		t.Fatalf("selected ingress %d, want the working TCP route", got)
	}
}

type blockedIngressFIN struct{ net.Conn }

func (c blockedIngressFIN) CloseWrite() error {
	_, err := c.Write([]byte{1})
	return err
}

func TestReplacingOfferedIngressBoundsBlockedFIN(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		conn, peer := net.Pipe()
		defer peer.Close()
		if err := conn.SetDeadline(time.Now().Add(ingressProbeTimeout)); err != nil {
			t.Fatal(err)
		}
		offer := checkedIngress{index: 1, conn: blockedIngressFIN{conn}, stop: func() bool { return true }}
		start := time.Now()
		offer.replace(&checkedIngress{index: 2})
		if elapsed := time.Since(start); elapsed != controlFINBudget || offer.index != 2 {
			t.Fatalf("replacement took %v, index %d", elapsed, offer.index)
		}
	})
}

func TestOrderedIngressNativeBudget(t *testing.T) {
	for _, tc := range []struct {
		name            string
		remaining, want time.Duration
	}{
		{"blocked UDP with many alternates", 5 * time.Second, 2300 * time.Millisecond},
		{"leave time for the request", time.Second, 500 * time.Millisecond},
		{"tight setup skips optional work", 300 * time.Millisecond, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				pool := newIngressPool(t.Context(), make([]ingressEndpoint, maxIngressFallbacks+1))
				pool.probe = func(_ context.Context, c clientParams) error {
					if c.ingressIndex == 0 {
						return &tunnelError{phase: phaseDial}
					}
					return nil
				}
				pool.nativeProbe = func(ctx context.Context, _ clientParams) (netip.AddrPort, error) {
					<-ctx.Done()
					return netip.AddrPort{}, ctx.Err()
				}
				ctx, cancel := context.WithTimeout(t.Context(), tc.remaining)
				defer cancel()
				cfg := clientParams{ingress: pool, UDPNative: true, probeOffer: &checkedIngress{ctx: ctx}}
				start := time.Now()
				pool.refresh(cfg.attempt())
				if got := cfg.attempt().ingressIndex; got != 1 || time.Since(start) != tc.want {
					t.Fatalf("selected ingress %d after %v, want 1 after %v", got, time.Since(start), tc.want)
				}
			})
		})
	}
}

func TestNativeCheckRejectionPausesOtherTransport(t *testing.T) {
	pool := newIngressPool(t.Context(), []ingressEndpoint{{}, {}, {}})
	cfg := clientParams{ingress: pool, UDPNative: true}
	var checked atomic.Int32
	pool.probe = func(_ context.Context, c clientParams) error {
		checked.Add(1)
		if c.ingressIndex == 0 {
			return &tunnelError{phase: phaseDial}
		}
		return nil
	}
	pool.nativeProbe = func(context.Context, clientParams) (netip.AddrPort, error) {
		return netip.AddrPort{}, &tunnelError{phase: phaseAuthRejected, err: errors.New("rejected")}
	}
	pool.refresh(cfg.attempt())
	pool.refresh(clientParams{transport: transportWS})
	if got := cfg.attempt().ingressIndex; got != 0 || checked.Load() != 3 {
		t.Fatalf("after rejection active ingress %d, total TCP checks %d", got, checked.Load())
	}
}

func TestOrderedIngressRejectionDiscardsPriorOffer(t *testing.T) {
	for _, tc := range []struct {
		name           string
		rejectOnNative bool
	}{
		{"tcp auth rejection on later candidate", false},
		{"native auth rejection on later candidate", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pool := newIngressPool(t.Context(), []ingressEndpoint{{}, {}, {}})
			offerCtx, cancel := context.WithCancel(t.Context())
			defer cancel()
			offer := &checkedIngress{ctx: offerCtx, index: 0}
			cfg := clientParams{ingress: pool, UDPNative: true, probeOffer: offer}
			var peer1, peer2 net.Conn
			pool.probe = func(_ context.Context, c clientParams) error {
				switch c.ingressIndex {
				case 0:
					return &tunnelError{phase: phaseDial}
				case 1:
					conn, peer := net.Pipe()
					peer1 = peer
					c.probeOffer.index, c.probeOffer.conn = 1, conn
					c.probeOffer.stop = context.AfterFunc(c.probeOffer.ctx, func() { closeIngressProbe(conn) })
					return nil
				case 2:
					if !tc.rejectOnNative {
						return &tunnelError{phase: phaseAuthRejected, err: errors.New("rejected")}
					}
					conn, peer := net.Pipe()
					peer2 = peer
					c.probeOffer.index, c.probeOffer.conn = 2, conn
					c.probeOffer.stop = context.AfterFunc(c.probeOffer.ctx, func() { closeIngressProbe(conn) })
					return nil
				default:
					return nil
				}
			}
			pool.nativeProbe = func(_ context.Context, c clientParams) (netip.AddrPort, error) {
				if c.ingressIndex == 1 {
					return netip.AddrPort{}, context.DeadlineExceeded
				}
				return netip.AddrPort{}, &tunnelError{phase: phaseAuthRejected, err: errors.New("rejected")}
			}
			pool.refresh(cfg.attempt())
			if peer1 == nil {
				t.Fatal("first alternate did not populate an offered connection")
			}
			defer peer1.Close()
			if peer2 != nil {
				defer peer2.Close()
			}
			if got := cfg.attempt().ingressIndex; got != 0 {
				t.Fatalf("active ingress %d after rejection, want 0", got)
			}
			if offer.conn != nil {
				t.Fatal("prior offered connection remained attached after rejection")
			}
			for _, peer := range []net.Conn{peer1, peer2} {
				if peer == nil {
					continue
				}
				_ = peer.SetReadDeadline(time.Now().Add(time.Second))
				var buf [1]byte
				if _, err := peer.Read(buf[:]); err == nil {
					t.Fatal("discarded offered connection stayed open")
				}
			}
		})
	}
}
