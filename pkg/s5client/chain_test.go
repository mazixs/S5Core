package s5client_test

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/mazixs/S5Core/internal/testcert"
	"github.com/mazixs/S5Core/pkg/s5client"
	"github.com/mazixs/S5Core/pkg/s5server"
	"golang.org/x/net/proxy"
)

// Each server permits just its immediate successor. An accidental direct
// dial would reach a real listener on this host and fail the counters.
type hopAudit struct {
	next    string
	named   bool
	seen    atomic.Int32
	refused atomic.Bool
	wrong   atomic.Bool
}

func (a *hopAudit) dial(ctx context.Context, network, addr string) (net.Conn, error) {
	a.seen.Add(1)
	if a.named {
		// A v6 localhost record in the system hosts file is valid for this
		// name. The controlled TCP target itself listens on v4 only.
		if ep, err := netip.ParseAddrPort(addr); err == nil && ep.Addr().IsLoopback() {
			addr = netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), ep.Port()).String()
		}
	}
	if addr != a.next {
		a.wrong.Store(true)
		return nil, errors.New("unexpected target")
	}
	if a.refused.Load() {
		return nil, errors.New("link unavailable")
	}
	return (&net.Dialer{}).DialContext(ctx, network, addr)
}

func chainServer(t *testing.T, ws bool, audit *hopAudit) s5client.Config {
	t.Helper()
	var secret [24]byte
	rand.Read(secret[:])
	cfg := s5server.DefaultConfig()
	cfg.ListenIP, cfg.Port = "127.0.0.1", "0"
	cfg.RequireAuth = false
	cfg.Dial = audit.dial
	cfg.AllowedDestFqdn = `127\.0\.0\.1`
	if audit.named {
		cfg.AllowedDestFqdn = "localhost"
	}
	cfg.Logger = slog.New(slog.DiscardHandler)
	cfg.ObfsPSK = base64.RawStdEncoding.EncodeToString(secret[:])
	kind := s5server.TransportObfs
	if ws {
		cert, key, err := testcert.Generate(t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		cfg.WSCertFile, cfg.WSKeyFile = cert, key
		cfg.WSEnabled, cfg.WSAddr = true, "127.0.0.1:0"
		kind = s5server.TransportWS
	} else {
		cfg.ObfsEnabled, cfg.ObfsPort = true, "0"
	}
	srv, err := s5server.NewServer(cfg)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- srv.Start(ctx) }()
	t.Cleanup(func() {
		cancel()
		_ = srv.Stop()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Error("hop did not stop")
		}
	})
	c := s5client.DefaultConfig()
	c.ListenAddr, c.PSK, c.Transport = "127.0.0.1:0", cfg.ObfsPSK, kind
	c.UDPNative, c.Prewarm, c.ShutdownTimeout = true, false, 0
	for until := time.Now().Add(4 * time.Second); time.Now().Before(until); time.Sleep(time.Millisecond) {
		if c.ServerAddr = srv.ListenerAddr(kind); c.ServerAddr != "" {
			break
		}
	}
	if c.ServerAddr == "" {
		t.Fatal("hop did not listen")
	}
	if ws {
		c.WSUrl, c.WSCAFile = "wss://"+c.ServerAddr+"/ws", cfg.WSCertFile
	}
	return c
}

func TestChainRefusesUnsafeRoutes(t *testing.T) {
	entry, exit := s5client.DefaultConfig(), s5client.DefaultConfig()
	var keys [48]byte
	rand.Read(keys[:])
	entry.PSK, entry.ServerAddr = base64.RawStdEncoding.EncodeToString(keys[:24]), "192.0.2.1:443"
	exit.PSK, exit.ServerAddr = base64.RawStdEncoding.EncodeToString(keys[24:]), "192.0.2.2:443"
	exit.ListenAddr = "127.0.0.1:0"
	for _, change := range []func(*s5client.Config){
		func(x *s5client.Config) { x.PSK = entry.PSK },
		func(x *s5client.Config) { x.WSUrl = "wss://exit.example/ws" },
		func(x *s5client.Config) { x.ServerAddr = "exit.example:443" },
		func(x *s5client.Config) { x.ListenAddr = "0.0.0.0:0" },
	} {
		bad := exit
		change(&bad)
		if c, err := s5client.StartChain(t.Context(), []s5client.Config{entry, bad}); err == nil {
			_ = c.Close()
			t.Fatal("unsafe chain accepted")
		}
	}
}

func TestChainedSockets(t *testing.T) {
	for _, n := range []int{2, 3, 4} {
		t.Run(fmt.Sprintf("%d hops", n), func(t *testing.T) {
			target, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
			if err != nil {
				t.Fatal(err)
			}
			defer target.Close()
			route := make([]s5client.Config, n)
			audit := make([]hopAudit, n)
			next := target.Addr().String()
			dest := next
			named := n == 4
			if named {
				audit[n-1].named = true
				dest = fmt.Sprintf("localhost:%d", target.Addr().(*net.TCPAddr).Port)
			}
			for i := n - 1; i >= 0; i-- {
				audit[i].next = next
				route[i] = chainServer(t, i%2 == 1, &audit[i])
				next = route[i].ServerAddr
			}
			if n == 3 {
				route[1].TLSFingerprint = "chrome"
			}
			var outside atomic.Int32
			route[0].TunnelControl = func(netw, addr string, _ syscall.RawConn) error {
				if netw != "tcp4" || addr != route[0].ServerAddr {
					return errors.New("unexpected socket")
				}
				outside.Add(1)
				return nil
			}
			c, err := s5client.StartChain(t.Context(), route)
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			p, err := proxy.SOCKS5("tcp", c.Addr(), nil, proxy.Direct)
			if err != nil {
				t.Fatal(err)
			}
			dial := func() (net.Conn, error) {
				ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
				defer cancel()
				return p.(proxy.ContextDialer).DialContext(ctx, "tcp", dest)
			}
			roundTrip := func() {
				t.Helper()
				app, err := dial()
				if err != nil {
					t.Fatal(err)
				}
				defer app.Close()
				_ = target.SetDeadline(time.Now().Add(3 * time.Second))
				peer, err := target.AcceptTCP()
				if err != nil {
					t.Fatal(err)
				}
				defer peer.Close()
				_ = app.SetDeadline(time.Now().Add(3 * time.Second))
				_ = peer.SetDeadline(time.Now().Add(3 * time.Second))
				for _, pair := range [][2]net.Conn{{app, peer}, {peer, app}} {
					if _, err := io.WriteString(pair[0], "hello"); err != nil {
						t.Fatal(err)
					}
					var msg [5]byte
					if _, err := io.ReadFull(pair[1], msg[:]); err != nil || string(msg[:]) != "hello" {
						t.Fatalf("payload %q: %v", msg, err)
					}
				}
			}
			roundTrip()
			sockets := int32(1)
			if !named {
				chainUDP(t, c.Addr())
				sockets++
			}
			if outside.Load() != sockets {
				t.Fatalf("first hop sockets: %d", outside.Load())
			}
			for i := range audit {
				want := sockets
				if i == n-1 {
					want = 1
				}
				if audit[i].seen.Load() != want || audit[i].wrong.Load() {
					t.Fatalf("hop %d opened %d unexpected=%t", i, audit[i].seen.Load(), audit[i].wrong.Load())
				}
			}
			audit[n-2].refused.Store(true)
			if conn, err := dial(); err == nil {
				_ = conn.Close()
				t.Fatal("failed hop was bypassed")
			}
			if audit[n-1].seen.Load() != 1 {
				t.Fatal("request reached exit after intermediate rejection")
			}
			audit[n-2].refused.Store(false)
			roundTrip()
		})
	}
}

func chainUDP(t *testing.T, proxyAddr string) {
	t.Helper()
	ctrl, err := net.DialTimeout("tcp", proxyAddr, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer ctrl.Close()
	_ = ctrl.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := ctrl.Write([]byte{5, 1, 0, 5, 3, 0, 1, 0, 0, 0, 0, 0, 0}); err != nil {
		t.Fatal(err)
	}
	var reply [12]byte
	if _, err := io.ReadFull(ctrl, reply[:]); err != nil || reply[1] != 0 || reply[3] != 0 || reply[5] != 1 {
		t.Fatalf("associate %x: %v", reply, err)
	}
	relay := &net.UDPAddr{IP: net.IP(reply[6:10]), Port: int(binary.BigEndian.Uint16(reply[10:]))}
	udp := func() *net.UDPConn {
		s, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = s.Close() })
		_ = s.SetDeadline(time.Now().Add(4 * time.Second))
		return s
	}
	game, client := udp(), udp()
	port := game.LocalAddr().(*net.UDPAddr).Port
	data := []byte{0, 0, 0, 1, 127, 0, 0, 1, byte(port >> 8), byte(port), 1, 2, 3}
	if _, err := client.WriteToUDP(data, relay); err != nil {
		t.Fatal(err)
	}
	var b [32]byte
	n, relayPeer, err := game.ReadFromUDP(b[:])
	if err != nil || n != 3 {
		t.Fatalf("game got %d: %v", n, err)
	}
	if _, err := game.WriteToUDP(b[:n], relayPeer); err != nil {
		t.Fatal(err)
	}
	n, _, err = client.ReadFromUDP(b[:])
	if err != nil || string(b[:n]) != string(data) {
		t.Fatalf("UDP return %x: %v", b[:n], err)
	}
}
