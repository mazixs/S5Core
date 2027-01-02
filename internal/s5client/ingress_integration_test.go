package s5client

import (
	"bytes"
	"context"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/url"
	"testing"
	"time"
)

func TestIngressRetriesWSSConnectOnTheHealthyAddress(t *testing.T) {
	cfg, echo := earlyNode(t, "")
	alternate, err := url.Parse(cfg.WSUrl)
	if err != nil {
		t.Fatal(err)
	}
	primary := alternate.Clone()
	primary.Host = net.JoinHostPort("127.0.0.2", alternate.Port())
	cfg.ServerAddr, cfg.WSUrl = primary.Host, primary.String()
	cfg.IngressFallbacks = "127.0.0.3," + alternate.Hostname()
	cfg.ServerName = alternate.Hostname() // the identity on the node's test certificate
	points, err := ingressEndpoints(cfg)
	if err != nil {
		t.Fatal(err)
	}
	cfg.ingress = newIngressPool(t.Context(), points)

	// Only the primary gets an application dial. After probing the
	// alternate, the initiating request must use that verified connection.
	oldDial := dialServer
	t.Cleanup(func() { dialServer = oldDial })
	dialServer = func(c clientParams) (net.Conn, error) {
		if c.ingressIndex != 0 {
			return nil, errors.New("redialed a verified alternate")
		}
		return oldDial(c)
	}
	cfg.deferGreeting = true
	tunnel, used, err := dialAttempt(cfg.attempt(), connectTo(t, echo))
	if err != nil {
		t.Fatal(err)
	}
	defer tunnel.Close()
	if used.greetingDeferred() {
		t.Fatal("the verified alternate has already read its greeting")
	}
	_ = tunnel.SetDeadline(time.Now().Add(5 * time.Second))
	if reply := readReply(t, tunnel); reply[1] != 0 {
		t.Fatalf("CONNECT reply %x", reply)
	}
	if used.ServerAddr != alternate.Host || cfg.attempt().ServerAddr != alternate.Host {
		t.Fatalf("retried on %q, next address %q, want %q", used.ServerAddr, cfg.attempt().ServerAddr, alternate.Host)
	}

	echoByte := func(value byte) {
		t.Helper()
		if _, err := tunnel.Write([]byte{value}); err != nil {
			t.Fatal(err)
		}
		var got [1]byte
		if _, err := io.ReadFull(tunnel, got[:]); err != nil || got[0] != value {
			t.Fatalf("echo on established tunnel: got %x, error %v, want %x", got, err, value)
		}
	}
	echoByte('a')
	cfg.ingress.probe = func(_ context.Context, checked clientParams) error {
		if checked.ServerAddr == alternate.Host {
			return &tunnelError{phase: phaseDial, err: io.EOF}
		}
		return nil
	}
	cfg.ingress.refresh(used)
	if cfg.attempt().ServerAddr != primary.Host {
		t.Fatal("new connections still use the alternate after its probes failed")
	}
	echoByte('b')

	// With no explicit TLS identity the certificate must cover the primary.
	// This node's certificate covers only the alternate IP.
	cfg.ServerName = ""
	points, err = ingressEndpoints(cfg)
	if err != nil {
		t.Fatal(err)
	}
	pool := newIngressPool(t.Context(), points)
	err = probeIngress(t.Context(), pool.withEndpoint(cfg, 2))
	var mismatch x509.HostnameError
	if !errors.As(err, &mismatch) || mismatch.Host != primary.Hostname() {
		t.Fatalf("alternate certificate: got %v, want hostname mismatch for %s", err, primary.Hostname())
	}
}

func TestIngressProbeAuthenticatesWithoutSendingConnect(t *testing.T) {
	t.Run("background", func(t *testing.T) { checkUnusedIngress(t, false) })
	t.Run("caller left", func(t *testing.T) { checkUnusedIngress(t, true) })
}

func checkUnusedIngress(t *testing.T, pending bool) {
	t.Helper()
	cfg := clientParams{PSK: testPSK32, MTU: 1400, ProxyUser: "alice", ProxyPass: "secret"}
	addr, done := startTestObfsServer(t, cfg.PSK, func(t *testing.T, conn net.Conn) {
		_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
		for _, exchange := range []struct{ want, reply []byte }{
			{[]byte{5, 2, 0, 2}, []byte{5, 2}},
			{buildUserPassAuthPacket(cfg.ProxyUser, cfg.ProxyPass), []byte{1, 0}},
		} {
			got := make([]byte, len(exchange.want))
			if _, err := io.ReadFull(conn, got); err != nil || !bytes.Equal(got, exchange.want) {
				t.Errorf("authentication exchange: got %x, error %v", got, err)
				return
			}
			if _, err := conn.Write(exchange.reply); err != nil {
				t.Error(err)
				return
			}
		}
		var extra [1]byte
		if n, err := conn.Read(extra[:]); n != 0 || !errors.Is(err, io.EOF) {
			t.Errorf("after authentication: read %d bytes, error %v, want EOF", n, err)
		}
	})
	defer done()
	cfg.ServerAddr = addr
	// A shared check can start after the request that triggered it has left.
	requestCtx, leave := context.WithCancel(t.Context())
	leave()
	cfg.sessionCtx = requestCtx
	if pending {
		cfg.probeOffer = &checkedIngress{ctx: requestCtx}
		cfg.ingressIndex = 1
	}
	if err := probeIngress(t.Context(), cfg); err != nil {
		t.Fatal(err)
	}
}
