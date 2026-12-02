package ws

import (
	"context"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/gorilla/websocket"
)

func requireDialStage(t *testing.T, err error, want string) {
	t.Helper()
	if got := DialFailureStage(err); got != want {
		t.Fatalf("failure stage = %q, want %q (err = %v)", got, want, err)
	}
}

func TestTransportFailureStage(t *testing.T) {
	endpoint, roots, _, _ := wssEcho(t)
	for _, mode := range []struct {
		name        string
		early       bool
		fingerprint string
	}{
		{name: "regular"}, {name: "early", early: true},
		{name: "regular_browser", fingerprint: "chrome"}, {name: "early_browser", early: true, fingerprint: "chrome"},
	} {
		t.Run(mode.name, func(t *testing.T) {
			dial := func(ctx context.Context, opts DialOpts) error {
				opts.TLSFingerprint = mode.fingerprint
				if mode.early {
					c, err := DialEarly(ctx, opts, Shape{})
					if c != nil {
						_ = c.Close()
					}
					return err
				}
				c, err := DialContext(ctx, opts)
				if c != nil {
					_ = c.Close()
				}
				return err
			}
			t.Run("tcp", func(t *testing.T) {
				// No listener can accept connections to port zero.
				err := dial(t.Context(), DialOpts{URL: "wss://127.0.0.1:0/ws"})
				requireDialStage(t, err, "tcp_connect")
				var op *net.OpError
				if !errors.As(err, &op) || op.Op != "dial" {
					t.Fatalf("missing TCP dial error: %v", err)
				}
			})
			t.Run("tls_no_reply", func(t *testing.T) {
				addr, accepted := silentServer(t)
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				done := make(chan error, 1)
				go func() { done <- dial(ctx, DialOpts{URL: "wss://" + addr + "/ws"}) }()
				select {
				case peer := <-accepted:
					if err := peer.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
						t.Fatal(err)
					}
					// Wait for TLS bytes before cancelling. Accept alone only proves TCP.
					var header [5]byte
					if _, err := io.ReadFull(peer, header[:]); err != nil {
						t.Fatal(err)
					}
					if header[0] != 22 {
						t.Fatalf("unexpected TLS record type %d", header[0])
					}
				case err := <-done:
					t.Fatalf("dial ended before TLS: %v", err)
				case <-time.After(5 * time.Second):
					t.Fatal("no TCP connection")
				}
				cancel()
				select {
				case err := <-done:
					requireDialStage(t, err, "tls_handshake")
					if !errors.Is(err, context.Canceled) {
						t.Fatalf("lost cancellation: %v", err)
					}
				case <-time.After(5 * time.Second):
					t.Fatal("cancel did not interrupt TLS")
				}
			})
			t.Run("certificate", func(t *testing.T) {
				err := dial(t.Context(), DialOpts{URL: endpoint, RootCAs: roots, ServerName: "wrong-name.invalid"})
				requireDialStage(t, err, "tls_verify")
				var mismatch x509.HostnameError
				if !errors.As(err, &mismatch) {
					t.Fatalf("lost hostname verification error: %v", err)
				}
			})
		})
	}
}

func TestFailedDNSLookupHasItsOwnStage(t *testing.T) {
	old := net.DefaultResolver
	net.DefaultResolver = &net.Resolver{PreferGo: true, Dial: func(context.Context, string, string) (net.Conn, error) {
		return nil, errors.New("fixture resolver unavailable")
	}}
	defer func() { net.DefaultResolver = old }()
	c, err := DialContext(t.Context(), DialOpts{URL: "wss://fixture-dns.invalid./ws"})
	if c != nil {
		_ = c.Close()
	}
	requireDialStage(t, err, "dns")
	var dns *net.DNSError
	if !errors.As(err, &dns) {
		t.Fatalf("lost DNS error: %v", err)
	}
}

func TestPlainWebSocketRecordsUpgradeRefusal(t *testing.T) {
	srv := httptest.NewServer(http.NotFoundHandler())
	defer srv.Close()
	conn, err := DialContext(t.Context(), DialOpts{URL: "ws://" + srv.Listener.Addr().String() + "/ws"})
	if conn != nil {
		_ = conn.Close()
	}
	requireDialStage(t, err, "ws_upgrade")
	if !errors.Is(err, websocket.ErrBadHandshake) {
		t.Fatalf("lost upgrade refusal: %v", err)
	}
}
