package s5client

import (
	"errors"
	"net"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"

	"github.com/mazixs/S5Core/pkg/transport/ws"
)

func TestTunnelControlRequiresLiteralIngress(t *testing.T) {
	cfg := clientParams{Config: DefaultConfig()}
	cfg.PSK = testPSK32
	cfg.TunnelControl = func(string, string, syscall.RawConn) error { return nil }
	cfg.ServerAddr = "server.invalid:443"
	if err := prepareConfig(&cfg); err == nil || !strings.Contains(err.Error(), "ServerAddr") {
		t.Fatalf("hostname accepted: %v", err)
	}
	cfg.ServerAddr = "127.0.0.1:443"
	cfg.WSUrl = "wss://server.invalid/ws"
	if err := prepareConfig(&cfg); err == nil || !strings.Contains(err.Error(), "WSUrl") {
		t.Fatalf("WS hostname accepted: %v", err)
	}
	cfg.WSUrl, cfg.ServerName = "wss://127.0.0.1/ws", "server.invalid"
	if err := prepareConfig(&cfg); err != nil {
		t.Fatalf("separate TLS identity: %v", err)
	}
}

func TestTunnelControlCannotBeSkippedOnRetry(t *testing.T) {
	denied := errors.New("network unavailable")
	for _, mode := range []string{"tcp", "fast_open", "ws", "wss", "wss_cached", "wss_alt", "wss_utls", "udp"} {
		t.Run(mode, func(t *testing.T) {
			cfg := clientParams{Config: DefaultConfig(), instance: new(clientState)}
			cfg.ServerAddr = "127.0.0.1:12345"
			wantAddr, wantNet := cfg.ServerAddr, "tcp4"
			var calls atomic.Int32
			cfg.TunnelControl = func(network, addr string, raw syscall.RawConn) error {
				if network != wantNet || addr != wantAddr {
					t.Errorf("control for %s %s, expected %s %s", network, addr, wantNet, wantAddr)
				}
				if err := raw.Control(func(uintptr) { calls.Add(1) }); err != nil {
					t.Error(err)
				}
				return denied
			}
			cfg.FastOpen = mode == "fast_open"
			if cfg.FastOpen || mode == "wss_alt" || mode == "wss_cached" {
				cfg.GameProfile = gameLowLatency
			}
			if strings.HasPrefix(mode, "ws") {
				cfg.WSUrl = "wss://" + cfg.ServerAddr + "/ws"
				switch mode {
				case "ws":
					cfg.WSUrl = "ws://" + cfg.ServerAddr + "/ws"
				case "wss_cached":
					cfg.wsDialer = ws.NewDialer(cfg.wsOptions())
				case "wss_utls":
					cfg.TLSFingerprint = "chrome"
				case "wss_alt":
					cfg.IngressFallbacks = "127.0.0.2"
					points, err := ingressEndpoints(cfg)
					if err != nil {
						t.Fatal(err)
					}
					cfg = newIngressPool(t.Context(), points).withEndpoint(cfg, 1)
					wantAddr = "127.0.0.2:12345"
				}
			}
			for range 2 {
				var err error
				if mode == "udp" {
					wantNet = "udp4"
					_, err = dialRoute(t.Context(), &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 12345}, cfg.TunnelControl)
				} else {
					_, err = dialTransport(t.Context(), cfg)
				}
				if !errors.Is(err, denied) {
					t.Fatalf("connection escaped the control error: %v", err)
				}
			}
			if calls.Load() != 2 {
				t.Fatalf("controlled %d of 2 calls", calls.Load())
			}
		})
	}
}
