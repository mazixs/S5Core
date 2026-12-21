package s5client

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/mazixs/S5Core/internal/socks5"
)

func TestLocalCLIAuthFailsClosed(t *testing.T) {
	t.Setenv("CLIENT_AUTH_USER", "fixture")
	t.Setenv("CLIENT_AUTH_PASS", "local-test-secret")
	allow, err := localAuthFromEnv()
	if err != nil || allow == nil || !allow("fixture", "local-test-secret") ||
		allow("other", "local-test-secret") || allow("fixture", "wrong") {
		t.Fatal("local credentials do not select exactly one pair")
	}
	t.Setenv("CLIENT_AUTH_PASS", strings.Repeat("x", 256))
	if _, err := localAuthFromEnv(); err == nil || strings.Contains(err.Error(), "fixture") {
		t.Fatal("invalid credentials must fail without logging values")
	}
	t.Setenv("CLIENT_AUTH_PASS", "")
	if _, err := localAuthFromEnv(); err == nil {
		t.Fatal("empty password enabled anonymous access")
	}
	if err := os.Unsetenv("CLIENT_AUTH_PASS"); err != nil {
		t.Fatal(err)
	}
	if _, err := localAuthFromEnv(); err == nil {
		t.Fatal("missing password enabled anonymous access")
	}
	if err := os.Unsetenv("CLIENT_AUTH_USER"); err != nil {
		t.Fatal(err)
	}
	if allow, err := localAuthFromEnv(); err != nil || allow != nil {
		t.Fatal("a listener without local settings must preserve anonymous access")
	}
}

func TestLocalMethodSelection(t *testing.T) {
	allow := func(user, password string) bool { return user == "a" && password == "b" }
	req := clientRequest()
	for _, tc := range []struct {
		name        string
		check       localAuth
		hello, want []byte
		ok          bool
	}{
		{"unoffered", nil, []byte{5, 1, 2}, []byte{5, 255}, false},
		{"required", allow, []byte{5, 1, 0}, []byte{5, 255}, false},
		{"wrong", allow, []byte{5, 2, 0, 2, 1, 1, 'a', 1, 'x'}, []byte{5, 2, 1, 1}, false},
		{"accepted", allow, []byte{5, 2, 0, 2, 1, 1, 'a', 1, 'b'}, []byte{5, 2, 1, 0}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			app := &fuzzAppConn{r: bytes.NewReader(append(tc.hello, req...))}
			got, _, _, err := socks5Handshake(app, tc.check)
			if (err == nil) != tc.ok || !bytes.Equal(app.w.Bytes(), tc.want) {
				t.Fatalf("reply %x, err %v", app.w.Bytes(), err)
			}
			if tc.ok && !bytes.Equal(got, req) || !tc.ok && (got != nil || app.r.Len() != len(req)) {
				t.Fatal("authentication crossed the request boundary")
			}
		})
	}
}

func TestLocalAuthBindsTheApplicationUDPPort(t *testing.T) {
	addr, server := startTunnelServer(t, true)
	cfg := DefaultConfig()
	cfg.ServerAddr, cfg.PSK = addr, server.ObfsPSK
	cfg.UDPNative, cfg.Prewarm = true, false
	cfg.LocalAuth = func(user, pass string) bool { return user == "a" && pass == "b" }
	cfg.ListenAddr = "0.0.0.0:0"
	if c, err := Start(t.Context(), cfg); err == nil {
		_ = c.Close()
		t.Fatal("accepted cleartext local credentials on a wildcard listener")
	}
	cfg.ListenAddr = "127.0.0.1:0"
	client, err := Start(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	associate := func(port uint16) (net.Conn, []byte) {
		t.Helper()
		d := net.Dialer{Timeout: 2 * time.Second}
		c, err := d.DialContext(t.Context(), "tcp", client.Addr())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = c.Close() })
		_ = c.SetDeadline(time.Now().Add(4 * time.Second))
		request := []byte{5, 2, 0, 2, 1, 1, 'a', 1, 'b', 5, 3, 0, 1, 127, 0, 0, 1}
		if _, err := c.Write(binary.BigEndian.AppendUint16(request, port)); err != nil {
			t.Fatal(err)
		}
		var auth [4]byte
		if _, err := io.ReadFull(c, auth[:]); err != nil || auth != [4]byte{5, 2, 1, 0} {
			t.Fatalf("auth %x: %v", auth, err)
		}
		return c, readAppReply(t, c)
	}
	unknown, reply := associate(0)
	_ = unknown.Close()
	if reply[1] != replyNotAllowed {
		t.Fatalf("unknown port: %x", reply)
	}
	owner, other := appSocket(t), appSocket(t)
	control, reply := associate(owner.LocalAddr().(*net.UDPAddr).AddrPort().Port())
	defer control.Close()
	if reply[1] != 0 {
		t.Fatalf("bound port: %x", reply)
	}
	relay := boundUDPPort(t, reply)
	target := appSocket(t)
	dest := &socks5.AddrSpec{IP: net.IPv4(127, 0, 0, 1), Port: target.LocalAddr().(*net.UDPAddr).Port}
	send := func(sender *net.UDPConn, payload string) {
		t.Helper()
		if _, err := sender.WriteToUDP(socksDatagram(dest, []byte(payload)), relay); err != nil {
			t.Fatal(err)
		}
	}
	send(other, "first")
	send(owner, "owner")
	var buf [256]byte
	_ = target.SetReadDeadline(time.Now().Add(3 * time.Second))
	n, peer, err := target.ReadFromUDP(buf[:])
	if err != nil || string(buf[:n]) != "owner" {
		t.Fatalf("target read %q: %v", buf[:n], err)
	}
	send(other, "move")
	_ = target.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
	if _, _, err := target.ReadFromUDP(buf[:]); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("unexpected second packet: %v", err)
	}
	if _, err := target.WriteToUDP([]byte("reply"), peer); err != nil {
		t.Fatal(err)
	}
	_ = owner.SetReadDeadline(time.Now().Add(3 * time.Second))
	n, _, err = owner.ReadFromUDP(buf[:])
	if err != nil || !bytes.HasSuffix(buf[:n], []byte("reply")) {
		t.Fatalf("owner read %x: %v", buf[:n], err)
	}
}
