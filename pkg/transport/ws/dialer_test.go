package ws

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/url"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestPreviousHopDialNeverFallsBackToTheSystemDialer(t *testing.T) {
	blocked := errors.New("route blocked")
	calls := 0
	opts := DialOpts{URL: "wss://exit.invalid/ws", ConnectTimeout: time.Second,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			calls++
			deadline, ok := ctx.Deadline()
			if !ok || time.Until(deadline) > time.Second || network != "tcp" || addr != "exit.invalid:443" {
				t.Errorf("unbounded or redirected hop %s %s", network, addr)
			}
			return nil, blocked
		}}
	for _, profile := range []string{"", "chrome"} {
		opts.TLSFingerprint = profile
		if _, err := DialContext(t.Context(), opts); !errors.Is(err, blocked) {
			t.Fatalf("path failure: %v", err)
		}
	}
	opts.Control = func(string, string, syscall.RawConn) error { return nil }
	if _, err := DialContext(t.Context(), opts); err == nil || calls != 2 {
		t.Fatalf("incompatible socket policy: %v, dials %d", err, calls)
	}
}

func TestIncompatibleTLSOptionsAreRejectedBeforeDial(t *testing.T) {
	pins := []string{strings.Repeat("ab", 32)}
	for _, tt := range []struct {
		name string
		opts DialOpts
	}{
		{"plain WebSocket with pins", DialOpts{URL: "ws://fixture.invalid/ws", PinSHA256: pins}},
		{"pins without certificate verification", DialOpts{
			URL: "wss://fixture.invalid/ws", PinSHA256: pins,
			TLSConfig: &tls.Config{InsecureSkipVerify: true}, //nolint:gosec // This configuration must be refused.
		}},
		{"fingerprint with custom verification", DialOpts{
			URL: "wss://fixture.invalid/ws", TLSFingerprint: "chrome",
			TLSConfig: &tls.Config{VerifyConnection: func(tls.ConnectionState) error {
				return errors.New("certificate refused by the application")
			}},
		}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			for _, entry := range []struct {
				name   string
				opts   DialOpts
				ownTLS bool
			}{
				{"regular", tt.opts, false},
				{"early", tt.opts, true},
				{"cached regular", NewDialer(tt.opts).opts, false},
				{"cached early", NewDialer(tt.opts).opts, true},
			} {
				t.Run(entry.name, func(t *testing.T) {
					dialer, _, _, err := newGorillaDialer(entry.opts, entry.ownTLS)
					if err == nil || dialer != nil {
						t.Fatal("configured a dialer that cannot enforce the requested verification")
					}
				})
			}
		})
	}
}

func TestInvalidEndpointDoesNotAppearInDialErrors(t *testing.T) {
	opts := DialOpts{URL: "wss://user:private-password@fixture.invalid/private-path/%zz?token=private-query"}
	_, ordinary := DialContext(t.Context(), opts)
	_, early := DialEarly(t.Context(), opts, Shape{})
	for _, err := range []error{ordinary, early} {
		if err == nil || !strings.Contains(err.Error(), "invalid URL") || strings.Contains(err.Error(), "private-") {
			t.Fatalf("unexpected URL diagnostic: %v", err)
		}
		requireDialStage(t, err, "")
		if _, ok := errors.AsType[*url.Error](err); !ok {
			t.Fatalf("missing URL parse cause: %v", err)
		}
	}
}

// gorilla's DefaultDialer honors HTTP_PROXY and HTTPS_PROXY; this dialer must
// connect to the target itself, so none of its variants may set a proxy selector.
func TestStandaloneDialerDoesNotSelectEnvironmentHTTPProxy(t *testing.T) {
	t.Setenv("HTTP_PROXY", "http://unused.invalid:1")
	t.Setenv("HTTPS_PROXY", "http://unused.invalid:1")
	for _, test := range []struct {
		name   string
		ownTLS bool
	}{
		{name: "gorilla_tls"},
		{name: "owned_tls", ownTLS: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			dialer, _, _, err := newGorillaDialer(DialOpts{URL: "wss://fixture.invalid/ws"}, test.ownTLS)
			if err != nil {
				t.Fatal(err)
			}
			if dialer.Proxy != nil {
				t.Fatal("standalone dialer started consulting an HTTP proxy selector")
			}
		})
	}
}
