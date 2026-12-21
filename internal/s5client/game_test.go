package s5client

import (
	"io"
	"testing"
	"testing/synctest"
	"time"

	"github.com/mazixs/S5Core/internal/socks5"
	"github.com/mazixs/S5Core/pkg/obfs"
)

func TestGameProfileSettings(t *testing.T) {
	cfg := clientParams{Config: DefaultConfig()}
	cfg.PSK = testPSK32
	cfg.ServerAddr = "192.0.2.1:1443"
	cfg.IngressFallbacks = "192.0.2.2"
	cfg.GameProfile = gameLowLatency
	cfg.WSMaxJitterMs = 40
	if err := prepareConfig(&cfg); err != nil {
		t.Fatal(err)
	}
	cfg.ingress = newIngressPool(t.Context(), cfg.ingressEndpoints)
	cfg.policy.onAdvice(obfs.Advice{WSMaxJitterMs: 10})
	got := cfg.attempt()
	if !got.UDPNative || got.WSMaxJitterMs != 0 || got.DialTimeout != gameDialTimeout || cfg.DialTimeout != DefaultConfig().DialTimeout {
		t.Fatal("low-latency did not preserve the original configuration and limit the attempt")
	}
	cfg.DialTimeout = time.Second
	if cfg.attempt().DialTimeout != time.Second {
		t.Fatal("lengthened an explicit short timeout")
	}
	got.transport = transportWS
	if got.fastGameDial() {
		t.Fatal("shortened the WebSocket dial")
	}
	cfg.GameProfile = gameStableRoute
	if err := cfg.prepareGameProfile(); err != nil || cfg.UDPRouteCandidates != 0 || cfg.fastGameDial() {
		t.Fatal("stable profile should keep the selected port and normal ingress timing")
	}
	cfg.IngressRotation = true
	if cfg.prepareGameProfile() == nil {
		t.Fatal("allowed carousel with stable routing")
	}
	cfg.GameProfile = "typo"
	if cfg.prepareGameProfile() == nil {
		t.Fatal("unknown game profile")
	}
}

func TestGamePathRecovery(t *testing.T) {
	for _, name := range []string{gameLowLatency, gameStableRoute} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				l := newLiveness(t, nil, 0, nil, nil, nil)
				n := l.client
				n.writer = socks5.NewTunnelWriter(io.Discard, n.signalFrame, nil)
				n.applyGameProfile(name)
				go n.run(func([]byte) {})
				stop := make(chan struct{})
				defer close(stop)
				l.input(stop)
				l.at(1 * time.Second)
				long := n.session.MaxPayload() + 1
				if !n.up.Load() || n.carry(make([]byte, long)) != byTunnel || !n.tcpAnswer(long) {
					t.Fatal("oversized update not handed to TCP")
				}
				l.path.dropUp.Store(true)
				l.at(1300 * time.Millisecond)
				if !n.hears(n.clock(time.Now())) {
					t.Fatal("switched after a short interruption")
				}
				if name == gameLowLatency {
					l.at(1750 * time.Millisecond)
					if !n.up.Load() || n.hears(n.clock(time.Now())) {
						t.Fatal("expected temporary TCP delivery before declaring loss")
					}
					l.at(1950 * time.Millisecond)
					if n.up.Load() {
						t.Fatal("still on lost path after 950ms")
					}
				}
				l.at(13 * time.Second)
				if n.up.Load() {
					t.Fatal("no TCP fallback")
				}
				l.path.dropUp.Store(false)
				l.at(15100 * time.Millisecond)
				if !n.up.Load() {
					t.Fatal("active game waited more than two seconds for a retry")
				}
			})
		})
	}
}
