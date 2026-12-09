package s5client_test

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"io"
	"net"
	"testing"
	"time"

	"github.com/mazixs/S5Core/internal/testcert"
	"github.com/mazixs/S5Core/pkg/s5client"
	"github.com/mazixs/S5Core/pkg/s5server"
)

func TestSDKRequiresCallerConfiguration(t *testing.T) {
	t.Setenv("SERVER_ADDR", "127.0.0.1:1")
	var key [24]byte
	rand.Read(key[:])
	t.Setenv("OBFS_PSK", base64.RawStdEncoding.EncodeToString(key[:]))
	cfg := s5client.DefaultConfig()
	if cfg.ServerAddr != "" || cfg.PSK != "" || cfg.WSUrl != "" ||
		cfg.ProxyUser != "" || cfg.ProxyPass != "" || cfg.MemberKey != "" || cfg.IngressIPs != "" {
		t.Fatal("client defaults contain upstream settings")
	}
	if c, err := s5client.Start(t.Context(), cfg); err == nil {
		_ = c.Close()
		t.Fatal("SDK accepted an upstream from the process environment")
	}
}

func TestSDKServesAndClosesAnEncryptedTunnel(t *testing.T) {
	cert, key, err := testcert.Generate(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	var secret [24]byte
	rand.Read(secret[:])
	psk := base64.RawStdEncoding.EncodeToString(secret[:])
	serverCfg := s5server.DefaultConfig()
	serverCfg.ListenIP, serverCfg.Port = "127.0.0.1", "0"
	serverCfg.RequireAuth, serverCfg.WSEnabled = false, true
	serverCfg.WSAddr = "127.0.0.1:0"
	serverCfg.WSCertFile, serverCfg.WSKeyFile, serverCfg.ObfsPSK = cert, key, psk
	server, err := s5server.NewServer(serverCfg)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	serverDone := make(chan error, 1)
	go func() { serverDone <- server.Start(ctx) }()
	t.Cleanup(func() {
		cancel()
		_ = server.Stop()
		select {
		case <-serverDone:
		case <-time.After(5 * time.Second):
			t.Error("server did not stop")
		}
	})
	upstream := ""
	for until := time.Now().Add(5 * time.Second); time.Now().Before(until); time.Sleep(time.Millisecond) {
		if upstream = server.WSAddr(); upstream != "" {
			break
		}
	}
	if upstream == "" {
		t.Fatal("WSS listener did not start")
	}
	target, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = target.Close() })
	_ = target.SetDeadline(time.Now().Add(5 * time.Second))

	cfg := s5client.DefaultConfig()
	cfg.ListenAddr, cfg.ServerAddr, cfg.PSK = "127.0.0.1:0", upstream, psk
	cfg.Transport, cfg.WSUrl, cfg.WSCAFile = "ws", "wss://"+upstream+"/ws", cert
	cfg.IngressRotation, cfg.IngressIPs = true, "127.0.0.1"
	cfg.ShutdownTimeout = 0
	client, err := s5client.Start(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = client.Close() })
	other, err := s5client.Start(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = other.Close() })

	conn, err := net.DialTimeout("tcp", client.Addr(), 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	port := target.Addr().(*net.TCPAddr).Port
	greetingAndRequest := []byte{5, 1, 0, 5, 1, 0, 1, 127, 0, 0, 1, byte(port >> 8), byte(port)}
	if _, err := conn.Write(greetingAndRequest); err != nil {
		t.Fatal(err)
	}
	var reply [12]byte
	if _, err := io.ReadFull(conn, reply[:]); err != nil || reply[1] != 0 || reply[3] != 0 {
		t.Fatalf("SOCKS negotiation: %x, %v", reply, err)
	}
	peer, err := target.AcceptTCP()
	if err != nil {
		t.Fatal(err)
	}
	defer peer.Close()
	_ = peer.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := peer.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	var payload [4]byte
	if _, err := io.ReadFull(conn, payload[:]); err != nil || string(payload[:]) != "ping" {
		t.Fatalf("relay read %q, %v", payload, err)
	}
	if status := client.Status(); !status.Running || status.ActiveConnections != 1 || status.ActiveTunnels != 1 {
		t.Fatalf("active client status: %+v", status)
	}
	if status := other.Status(); !status.Running || status.ActiveConnections != 0 || status.ActiveTunnels != 0 {
		t.Fatalf("idle client status: %+v", status)
	}
	if err := client.Close(); err != nil {
		t.Fatal(err)
	}
	if status := client.Status(); status.Running || status.ActiveConnections != 0 || status.ActiveTunnels != 0 {
		t.Fatalf("stopped client status: %+v", status)
	}
	if !other.Status().Running {
		t.Fatal("stopping one client stopped another instance")
	}
}
