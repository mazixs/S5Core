package ws

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net"
	"net/http"
	"strings"
	"syscall"
	"time"

	"github.com/gorilla/websocket"
	"github.com/mazixs/S5Core/internal/redactedurl"
	"github.com/mazixs/S5Core/internal/utls"
	utlslib "github.com/refraction-networking/utls"
)

// DialOpts configures the WebSocket dialer.
type DialOpts struct {
	// URL is the WebSocket endpoint (e.g. wss://example.com/ws).
	URL string
	// ConnectTimeout limits the underlying dial, including name resolution.
	// Zero uses the caller's deadline. TLS and HTTP retain their own budget.
	ConnectTimeout time.Duration
	// Control is passed to the underlying TCP net.Dialer on all TLS paths.
	Control func(network, address string, c syscall.RawConn) error
	// DialContext supplies a stream through a previous hop. It is mutually
	// exclusive with Control, which requires an actual TCP socket.
	DialContext func(context.Context, string, string) (net.Conn, error)
	// Host overrides the Host header (optional, for domain fronting).
	Host string
	// ServerName is the name sent in SNI and verified against the
	// certificate. Empty falls back to the hostname in Host and then in URL.
	//
	// Host used to decide the SNI on its own, which made one setting do two
	// unrelated things: a deployment that set Host to front a CDN silently
	// moved its SNI with it, and a deployment that wanted only the SNI moved
	// had no way to say so (plan task Ф6-4).
	ServerName string
	// Origin sets the Origin header (optional).
	Origin string
	// UserAgent sets the User-Agent header (optional).
	UserAgent string
	// Subprotocols requested via Sec-WebSocket-Protocol.
	Subprotocols []string
	// TLSConfig configures standard crypto/tls. With TLSFingerprint, use
	// RootCAs, ServerName and PinSHA256 instead. A non-nil TLSConfig
	// together with a fingerprint is a configuration error.
	TLSConfig *tls.Config
	// TLSFingerprint selects a browser TLS fingerprint (e.g. "chrome", "firefox").
	// Requires a wss URL. If empty, standard crypto/tls is used.
	TLSFingerprint string
	// RootCAs trusts a private certificate authority in addition to nothing
	// else: it replaces the system roots rather than adding to them, which is
	// what a self-signed deployment wants. Nil keeps the system roots.
	RootCAs *x509.CertPool
	// PinSHA256 pins the server's public key (hex SHA-256 of its SPKI).
	// Pins require a wss URL with certificate verification enabled.
	PinSHA256 []string
	// ReadLimit bounds one message from the server. Zero means
	// DefaultReadLimit; a negative value removes the limit.
	ReadLimit int64
	// WriteBufferSize is the payload one socket write carries, the shaper's
	// WS_MAX_FRAME. Zero means DefaultMaxFrame; see writeBufferSize.
	WriteBufferSize  int
	utlsSessionCache utlslib.ClientSessionCache
}

// Dialer owns TLS session caches for one immutable endpoint and trust
// configuration. Construct a new Dialer when endpoint, SNI, CA, pin or browser
// fingerprint changes. Each instance has its own cache for its TLS stack.
//
// Browser presets carry no resumption extension, so each dial with such a
// preset is a full handshake and the uTLS cache stays unused. Without a
// fingerprint crypto/tls does not spend a TLS 1.3 ticket: dials that start before a fresh
// ticket arrives offer the same PSK identity in clear text, which links them
// for a passive observer (session_cache_test.go).
type Dialer struct{ opts DialOpts }

// NewDialer snapshots options. Both stacks key sessions by server name, so one
// Dialer holds one live session; the LRU bound of 16 is headroom, not a pool.
// Caller-supplied TLSConfig session caches are replaced to prevent cross-policy
// resumption. Verification callbacks must themselves remain immutable.
func NewDialer(opts DialOpts) *Dialer {
	opts.PinSHA256 = append([]string(nil), opts.PinSHA256...)
	opts.Subprotocols = append([]string(nil), opts.Subprotocols...)
	if opts.RootCAs != nil {
		opts.RootCAs = opts.RootCAs.Clone()
	}
	if opts.TLSFingerprint != "" {
		opts.utlsSessionCache = utlslib.NewLRUClientSessionCache(16)
		return &Dialer{opts: opts}
	}
	if opts.TLSConfig == nil {
		opts.TLSConfig = &tls.Config{MinVersion: tls.VersionTLS12}
	} else {
		opts.TLSConfig = opts.TLSConfig.Clone()
		if opts.TLSConfig.RootCAs != nil {
			opts.TLSConfig.RootCAs = opts.TLSConfig.RootCAs.Clone()
		}
		opts.TLSConfig.NextProtos = append([]string(nil), opts.TLSConfig.NextProtos...)
	}
	opts.TLSConfig.ClientSessionCache = tls.NewLRUClientSessionCache(16)
	return &Dialer{opts: opts}
}

// WithConnectTimeout returns a copy with a different dial limit. It retains
// the same endpoint, verification settings and TLS session state.
func (d *Dialer) WithConnectTimeout(timeout time.Duration) *Dialer {
	opts := d.opts
	opts.ConnectTimeout = timeout
	return &Dialer{opts: opts}
}

// DialContext opens a new connection, reusing only the TLS session state.
func (d *Dialer) DialContext(ctx context.Context) (*Conn, error) { return DialContext(ctx, d.opts) }

// DialFrames is DialContext for a shaper whose band moved after NewDialer, as
// transport advice does: the write buffer follows maxFrame, the caches stay.
func (d *Dialer) DialFrames(ctx context.Context, maxFrame int) (*Conn, error) {
	opts := d.opts
	opts.WriteBufferSize = maxFrame
	return DialContext(ctx, opts)
}

// wsHandshakeTimeout is the maximum time allowed for the WS handshake.
//
// There was a defaultPingInterval next to it, reserved for keepalive. It is
// gone: keepalive lives in pkg/obfs (plan task Ф4-8), because a WebSocket ping
// is a control frame an observer can pick out by opcode and by length whatever
// it carries, and because the plain obfuscated listener has no WebSocket layer
// to put one in while having the same idle timeouts to survive.
const wsHandshakeTimeout = 10 * time.Second

// Dial connects to a WebSocket endpoint and returns a net.Conn adapter.
func Dial(opts DialOpts) (*Conn, error) {
	return DialContext(context.Background(), opts)
}

// DialContext bounds DNS, TCP, TLS and HTTP Upgrade with the caller's
// context. The internal handshake limit can only shorten that budget.
func DialContext(ctx context.Context, opts DialOpts) (*Conn, error) {
	dialer, target, headers, err := newGorillaDialer(opts, false)
	if err != nil {
		return nil, err
	}

	// Gorilla applies deadlines but does not interrupt an HTTP Upgrade read
	// on cancellation alone. Close the acquired socket until ownership is
	// handed to the caller, and join any cancellation already in progress.
	var stopCancel func() bool
	var canceled chan struct{}
	wrapDial := func(dial func(context.Context, string, string) (net.Conn, error)) func(context.Context, string, string) (net.Conn, error) {
		return func(dialCtx context.Context, network, addr string) (net.Conn, error) {
			c, err := dial(dialCtx, network, addr)
			if err != nil {
				return nil, err
			}
			canceled = make(chan struct{})
			stopCancel = context.AfterFunc(ctx, func() { _ = c.Close(); close(canceled) })
			return c, nil
		}
	}
	if dialer.NetDialTLSContext != nil {
		dialer.NetDialTLSContext = wrapDial(dialer.NetDialTLSContext)
	} else {
		dialer.NetDialContext = wrapDial(dialer.NetDialContext)
	}
	var progress dialProgress
	traceCtx := progress.trace(ctx, strings.HasPrefix(target, "wss:"), dialer.NetDialTLSContext != nil)
	wsConn, resp, err := dialer.DialContext(traceCtx, target, headers)
	if stopCancel != nil && !stopCancel() {
		<-canceled
	}
	ctxErr := ctx.Err()
	if ctxErr != nil && wsConn != nil {
		_ = wsConn.Close()
	}
	err = progress.failure(err, ctxErr)
	if resp != nil && resp.Body != nil {
		// Тело ответа на апгрейд не читается ни в одной ветке; без закрытия
		// соединение с неудачным рукопожатием остается в пуле keep-alive.
		_ = resp.Body.Close()
	}
	if err != nil {
		return nil, dialError(err, resp)
	}
	return WrapWithLimit(wsConn, opts.ReadLimit), nil
}

func dialError(err error, resp *http.Response) error {
	if resp != nil {
		return fmt.Errorf("ws dial: %w (status %d)", err, resp.StatusCode)
	}
	return fmt.Errorf("ws dial: %w", err)
}

// newGorillaDialer turns DialOpts into a gorilla dialer, its URL and the
// request headers. ownTLS moves the crypto/tls handshake out of gorilla into
// NetDialTLSContext, with the same configuration and the same checks, so
// that the dial hook sees where the plaintext upgrade request ends.
func newGorillaDialer(opts DialOpts, ownTLS bool) (*websocket.Dialer, string, http.Header, error) {
	u, err := redactedurl.Parse(opts.URL)
	if err != nil {
		return nil, "", nil, fmt.Errorf("ws dial: %w", err)
	}

	dialer := &websocket.Dialer{
		Subprotocols:     namedSubprotocols(opts.Subprotocols),
		HandshakeTimeout: wsHandshakeTimeout,
		WriteBufferSize:  writeBufferSize(opts.WriteBufferSize),
		NetDialContext:   (&net.Dialer{Timeout: opts.ConnectTimeout, Control: opts.Control}).DialContext,
	}

	if opts.DialContext != nil {
		if opts.Control != nil {
			return nil, "", nil, fmt.Errorf("ws dial: Control and DialContext cannot be combined")
		}
		dialer.NetDialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
			if opts.ConnectTimeout > 0 {
				var cancel context.CancelFunc
				ctx, cancel = context.WithTimeout(ctx, opts.ConnectTimeout)
				defer cancel()
			}
			return opts.DialContext(ctx, network, addr)
		}
	}
	headers := make(http.Header)
	if opts.Host != "" {
		headers.Set("Host", opts.Host)
	}
	if opts.Origin != "" {
		headers.Set("Origin", opts.Origin)
	}
	if opts.UserAgent != "" {
		headers.Set("User-Agent", opts.UserAgent)
	}

	serverName := opts.ServerName
	if serverName == "" && opts.Host != "" {
		serverName = opts.Host
		// HTTP Host can include a port. TLS verifies just the hostname.
		if host, _, err := net.SplitHostPort(opts.Host); err == nil && host != "" {
			serverName = host
		}
	}
	if serverName == "" {
		serverName = u.Hostname()
	}

	pinCheck, err := utls.NewPinChecker(opts.PinSHA256)
	if err != nil {
		return nil, "", nil, fmt.Errorf("ws dial: %w", err)
	}
	if pinCheck != nil && u.Scheme != "wss" {
		return nil, "", nil, fmt.Errorf("ws dial: TLS pins require a wss URL")
	}

	if opts.TLSFingerprint != "" {
		if u.Scheme != "wss" {
			return nil, "", nil, fmt.Errorf("ws dial: TLS fingerprint requires a wss URL")
		}
		if opts.TLSConfig != nil {
			return nil, "", nil, fmt.Errorf("ws dial: TLSFingerprint cannot use TLSConfig. Set RootCAs, ServerName or PinSHA256 on DialOpts")
		}
		// Gorilla skips its TLS layer when NetDialTLSContext supplies it.
		dialer.NetDialTLSContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
			return utls.DialContext(ctx, network, addr, utls.Options{
				ServerName:     serverName,
				Fingerprint:    opts.TLSFingerprint,
				RootCAs:        opts.RootCAs,
				PinSHA256:      opts.PinSHA256,
				SessionCache:   opts.utlsSessionCache,
				ConnectTimeout: opts.ConnectTimeout,
				DialContext:    dialer.NetDialContext,
			})
		}
	} else {
		tlsCfg := opts.TLSConfig
		if tlsCfg == nil {
			tlsCfg = &tls.Config{MinVersion: tls.VersionTLS12}
		} else {
			tlsCfg = tlsCfg.Clone()
		}
		if tlsCfg.ServerName == "" {
			tlsCfg.ServerName = serverName
		}
		if opts.RootCAs != nil {
			tlsCfg.RootCAs = opts.RootCAs
		}
		// A caller-supplied verification callback can reject with any error,
		// including one without an x509 type.
		if verify := tlsCfg.VerifyPeerCertificate; verify != nil {
			tlsCfg.VerifyPeerCertificate = func(rawCerts [][]byte, chains [][]*x509.Certificate) error {
				return verificationFailure(verify(rawCerts, chains))
			}
		}
		if pinCheck != nil && tlsCfg.InsecureSkipVerify {
			return nil, "", nil, fmt.Errorf("ws dial: TLS pins require certificate verification. Set RootCAs for a private CA")
		}
		// VerifyConnection also runs on resumed sessions. Honor the caller's
		// policy before checking our pin.
		if verify := tlsCfg.VerifyConnection; verify != nil {
			tlsCfg.VerifyConnection = func(cs tls.ConnectionState) error {
				if err := verify(cs); err != nil {
					return verificationFailure(err)
				}
				if pinCheck != nil {
					return pinCheck(cs)
				}
				return nil
			}
		} else {
			tlsCfg.VerifyConnection = pinCheck
		}
		if ownTLS && u.Scheme == "wss" {
			dialer.NetDialTLSContext = dialTLS(tlsCfg, dialer.NetDialContext)
		} else {
			dialer.TLSClientConfig = tlsCfg
		}
	}
	return dialer, u.String(), headers, nil
}

// dialTLS is the handshake gorilla performs itself (client.go,
// tls_handshake.go): same configuration, same session cache, same
// ClientHello.
func dialTLS(cfg *tls.Config, dial func(context.Context, string, string) (net.Conn, error)) func(context.Context, string, string) (net.Conn, error) {
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		raw, err := dial(ctx, network, addr)
		if err != nil {
			return nil, err
		}
		tc := tls.Client(raw, cfg.Clone())
		if err := tc.HandshakeContext(ctx); err != nil {
			_ = raw.Close()
			return nil, &stageError{stageTLS, err}
		}
		if !cfg.InsecureSkipVerify {
			if err := tc.VerifyHostname(cfg.ServerName); err != nil {
				_ = tc.Close()
				return nil, &stageError{stageVerify, err}
			}
		}
		return tc, nil
	}
}

// namedSubprotocols drops empty entries from a subprotocol list and returns
// nil when nothing is left.
//
// An empty string is not "no subprotocol": on the dialer it puts an empty
// Sec-WebSocket-Protocol header on the wire, which no browser and no ordinary
// client ever sends, and on the upgrader it offers to agree to one. A
// transport whose purpose is to look like every other WebSocket connection
// cannot carry a header that only it sends (plan task Ф6-5). The filter lives
// here, at the transport, so that no caller can reintroduce it.
func namedSubprotocols(list []string) []string {
	var out []string
	for _, p := range list {
		if p != "" {
			out = append(out, p)
		}
	}
	return out
}
