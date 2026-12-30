package s5client

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/mazixs/S5Core/internal/socks5"
	"github.com/mazixs/S5Core/pkg/s5server"
)

// Expose the same server on a second loopback address. Every TCP connection
// works, but only the first UDP source port can exchange packets with the hub.
func partialNativeIngress(t *testing.T, server string, cfg s5server.Config) *atomic.Int32 {
	t.Helper()
	host := "127.0.0.2"
	hub := netip.MustParseAddrPort(net.JoinHostPort(cfg.ListenIP, cfg.UDPPort))
	front, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP(host), Port: int(hub.Port())})
	if err != nil {
		if errors.Is(err, syscall.EADDRNOTAVAIL) {
			t.Skipf("no second loopback address: %v", err)
		}
		t.Fatal(err)
	}
	l, err := net.Listen("tcp4", net.JoinHostPort(host, cfg.ObfsPort))
	if err != nil {
		_ = front.Close()
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	t.Cleanup(func() { _ = l.Close(); _ = front.Close(); wg.Wait() })
	wg.Go(func() {
		for {
			client, err := l.Accept()
			if err != nil {
				return
			}
			wg.Go(func() {
				defer client.Close()
				upstream, err := (&net.Dialer{}).DialContext(t.Context(), "tcp", server)
				if err != nil {
					return
				}
				defer upstream.Close()
				stop := context.AfterFunc(t.Context(), func() { _ = client.Close(); _ = upstream.Close() })
				defer stop()
				relayAfter(client, upstream, nil)
			})
		}
	})
	var sources atomic.Int32
	wg.Go(func() {
		ports := make(map[uint16]bool)
		var first netip.AddrPort
		var packet [2048]byte
		for {
			n, from, err := front.ReadFromUDPAddrPort(packet[:])
			if err != nil {
				return
			}
			to := hub
			if from == hub {
				to = first
			} else {
				if !ports[from.Port()] {
					ports[from.Port()] = true
					sources.Add(1)
				}
				if !first.IsValid() {
					first = from
				}
				if from != first {
					continue
				}
			}
			if _, err := front.WriteToUDPAddrPort(packet[:n], to); err != nil {
				return
			}
		}
	})
	return &sources
}

func TestIngressPrefersWorkingNativeFlowsOverOneLuckySourcePort(t *testing.T) {
	journal := filepath.Join(t.TempDir(), "sessions.jsonl")
	echo := target(t, "")
	var targetDials atomic.Int32
	healthy, server := startTunnelServerWith(t, func(c *s5server.Config) {
		c.UDPPort = strconv.Itoa(freeUDPPort(t))
		c.SessionLog, c.SessionLogFile = s5server.SessionLogAll, journal
		c.Dial = func(ctx context.Context, network, addr string) (net.Conn, error) {
			targetDials.Add(1)
			if addr != echo {
				return nil, errors.New("unexpected target during ingress check")
			}
			return (&net.Dialer{}).DialContext(ctx, network, addr)
		}
	})
	partialPorts := partialNativeIngress(t, healthy, server)
	primary := net.JoinHostPort("127.0.0.3", server.ObfsPort)
	cfg := nativeParams(primary, server.ObfsPSK)
	cfg.IngressFallbacks = "127.0.0.2,127.0.0.1"
	cfg.HandshakeTimeout = 8 * time.Second
	var healthyTCP atomic.Int32
	cfg.TunnelControl = func(network, addr string, _ syscall.RawConn) error {
		switch {
		case addr == primary:
			return syscall.ECONNREFUSED
		case network == "tcp4" && addr == healthy:
			healthyTCP.Add(1)
		}
		return nil
	}
	points, err := ingressEndpoints(cfg)
	if err != nil {
		t.Fatal(err)
	}
	cfg.ingress = newIngressPool(t.Context(), points)
	// Observe the real authenticated replies, including the route proof.
	var answered [3]atomic.Int32
	probe := cfg.ingress.nativeProbe
	cfg.ingress.nativeProbe = func(ctx context.Context, c clientParams) (netip.AddrPort, error) {
		from, err := probe(ctx, c)
		if err == nil && from.IsValid() {
			answered[c.ingressIndex].Add(1)
		}
		return from, err
	}
	tunnel, used, err := dialAttempt(cfg.attempt(), connectTo(t, echo))
	if err != nil {
		t.Fatal(err)
	}
	defer tunnel.Close()
	if err := tunnel.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if reply := readReply(t, tunnel); reply[1] != socks5Success {
		t.Fatalf("CONNECT reply %x", reply)
	}
	const payload = "single request after failover"
	if _, err := io.WriteString(tunnel, payload); err != nil {
		t.Fatal(err)
	}
	endWrite(tunnel)
	if got, err := io.ReadAll(tunnel); err != nil || string(got) != payload {
		t.Fatalf("echo after failover: %q, %v", got, err)
	}
	if dials := targetDials.Load(); dials != 1 {
		t.Fatalf("server dialed an application target %d times, want exactly once", dials)
	}
	if used.ServerAddr != healthy || cfg.attempt().ServerAddr != healthy {
		t.Fatalf("retried on %s, next %s, want %s", used.ServerAddr, cfg.attempt().ServerAddr, healthy)
	}
	if ports := partialPorts.Load(); ports != 3 {
		t.Fatalf("partial ingress saw %d distinct source ports, want 3", ports)
	}
	if partial, full := answered[1].Load(), answered[2].Load(); partial != 1 || full != 3 {
		t.Fatalf("authenticated UDP replies: got %d and %d, want 1 and 3", partial, full)
	}
	if dials := healthyTCP.Load(); dials != 4 {
		t.Fatalf("healthy ingress got %d TCP dials, want three native probes and one reused CONNECT", dials)
	}
	awaitTrue(t, "six idle native probes to close", func() bool {
		data, err := os.ReadFile(journal)
		if err != nil {
			t.Fatal(err)
		}
		var closed int
		for line := range bytes.Lines(data[:bytes.LastIndexByte(data, '\n')+1]) {
			var e wsSessionEnd
			if err := json.Unmarshal(line, &e); err != nil {
				t.Fatal(err)
			}
			if e.Event == "assoc_end" && e.Cmd == socks5.AssociationNative {
				if e.End != socks5.EndedByClient || e.Result != socks5.ResultOK {
					t.Fatalf("native probe ended with %s/%s, want client/ok", e.End, e.Result)
				}
				if e.NativeUp != 0 || e.NativeDown != 0 {
					t.Fatal("a native probe carried application traffic")
				}
				closed++
			}
		}
		return closed == 6
	})
}
