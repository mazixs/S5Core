package ws

import (
	"crypto/tls"
	"errors"
	"strings"
	"testing"
)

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
