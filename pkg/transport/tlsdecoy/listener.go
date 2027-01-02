package tlsdecoy

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	stdpath "path"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/gorilla/websocket"

	"github.com/mazixs/S5Core/pkg/transport/ws"
)

// Listener accepts WebSocket connections over TLS or on an explicit
// loopback backend. Other paths serve the configured HTTP site.
type Listener struct {
	tlsListener net.Listener
	conns       chan net.Conn
	pending     chan struct{}
	server      *http.Server
	upgrader    *ws.Upgrader

	// done is closed exactly once, by Close. The handover channel is never
	// closed: an upgrade handler may be about to send on it, and closing a
	// channel underneath a sender is a panic - a crash on shutdown, in the
	// one code path that runs on every deployment.
	closeOnce sync.Once
	closeErr  error
	done      chan struct{}
	serveErr  error // set under handlersMu before closing done

	// HTTP shutdown does not wait for hijacked upgrade handlers. Register
	// handlers under the same lock as closing done so Wait cannot race Add.
	handlersMu sync.Mutex
	handlers   sync.WaitGroup
	cancelHTTP context.CancelFunc
}

type listenerConnKey struct{}

// Config holds parameters for the TLS decoy listener.
type Config struct {
	Addr     string
	CertFile string
	KeyFile  string
	WSPath   string
	// DecoyHTML is the built-in page served when there is no upstream.
	DecoyHTML string
	// DecoyUpstream, when set, is the site every non-tunnel request is
	// proxied to (plan task Ф5-6). It replaces DecoyHTML entirely: the
	// upstream answers for the root, for unknown paths and for the
	// tunnel's own path when the request is not a WebSocket upgrade.
	DecoyUpstream string
	Subprotocols  []string
	// MaxFrame is the server shaper's WS_MAX_FRAME, which sizes the
	// upgrader's write buffer. Zero means ws.DefaultMaxFrame.
	MaxFrame int
	// Logger receives upstream failures. Nil means slog.Default.
	Logger *slog.Logger
}

// Timeouts for the decoy HTTP server. Without them a handful of sockets that
// open and never finish a request holds the decoy indefinitely - and the decoy
// is the part of this transport that faces the open internet.
//
// They apply to HTTP requests only: the WebSocket upgrade hijacks the
// connection and clears its deadlines, after which the tunnel's own timeouts
// take over.
const (
	decoyReadHeaderTimeout = 10 * time.Second
	decoyReadTimeout       = 30 * time.Second
	decoyWriteTimeout      = 30 * time.Second
	decoyIdleTimeout       = 60 * time.Second
	handoverCapacity       = 64
)

// ValidatePath reports whether a path can serve as the WebSocket endpoint.
//
// What it accepts is one exact, literal, already-canonical path, because that
// is the only thing the two sides of this listener agree on. The path is used
// twice: as a net/http.ServeMux pattern here, and as an exact comparison
// against r.URL.Path in ws.Upgrader. A ServeMux pattern is a small language -
// it has wildcards, a host part and a method part - and anything that uses
// that language matches requests here that the upgrader then refuses, so the
// tunnel is registered and unreachable. Worse, a pattern the language cannot
// parse is a panic: net/http documents ServeMux.Handle as panicking on a bad
// pattern, and the listener's socket is already open by then, so a
// configuration mistake became a crash with a message about mux registration
// (F16 in docs/reports/code-quality-audit-2026-09-20.md).
//
// The checks are therefore in two parts: named rules, which produce an error
// that says what to fix, and one last question put to net/http itself, which
// catches whatever its pattern language grows next.
func ValidatePath(path string) error {
	switch {
	case path == "":
		return errors.New("tlsdecoy: WebSocket path is empty, use something like /ws")
	case !strings.HasPrefix(path, "/"):
		return errors.New("tlsdecoy: WebSocket path must start with /")
	case path == "/":
		return errors.New(`tlsdecoy: WebSocket path cannot be "/" - that is the decoy site's own path`)
	case path == "/favicon.ico":
		return errors.New("tlsdecoy: WebSocket path cannot be /favicon.ico - the decoy serves it")
	case strings.HasSuffix(path, "/"):
		return errors.New("tlsdecoy: WebSocket path must not end with / - a trailing slash claims the whole subtree and hides it from the decoy")
	case strings.ContainsAny(path, " \t"):
		return errors.New("tlsdecoy: WebSocket path must not contain whitespace")
	case strings.ContainsAny(path, "{}"):
		return errors.New("tlsdecoy: WebSocket path uses ServeMux wildcard syntax and must be literal")
	case strings.ContainsAny(path, "?#"):
		return errors.New("tlsdecoy: query and fragment are not part of a path")
	case strings.Contains(path, "%"):
		return errors.New("tlsdecoy: WebSocket path is percent-encoded, use the decoded path")
	}

	if i := strings.IndexFunc(path, func(r rune) bool { return r < 0x20 || r == 0x7f }); i >= 0 {
		return fmt.Errorf("tlsdecoy: WebSocket path contains a control character at offset %d", i)
	}
	if cleaned := stdpath.Clean(path); cleaned != path {
		return errors.New("tlsdecoy: WebSocket path is not canonical, remove redundant slashes and dot segments")
	}

	return registrable(path)
}

// registrable asks net/http whether it would accept this pattern, by
// registering it on a throwaway mux and catching the panic its documentation
// promises. Asking is better than predicting: the pattern language gained
// wildcards in Go 1.22 and the rules above would have been silently
// incomplete for a release.
func registrable(pattern string) (err error) {
	defer func() {
		if recover() != nil {
			err = errors.New("tlsdecoy: WebSocket path is not a pattern net/http accepts")
		}
	}()
	http.NewServeMux().Handle(pattern, http.NotFoundHandler())
	return nil
}

// ValidateEndpoint permits a certificate-free backend only on a literal
// loopback IP. Never resolve a name to decide whether plaintext is safe.
func ValidateEndpoint(addr, cert, key string) error {
	if cert != "" && key != "" {
		return nil
	}
	if cert != "" || key != "" {
		return errors.New("WS_CERT_FILE and WS_KEY_FILE must be configured together")
	}
	ap, err := netip.ParseAddrPort(addr)
	if err != nil || ap.Addr().Zone() != "" || !ap.Addr().IsLoopback() {
		return errors.New("WS_CERT_FILE and WS_KEY_FILE are required unless WS_ADDR explicitly binds a loopback IP and port")
	}
	return nil
}

// NewListener upgrades WebSockets on the configured path. Omit both
// certificate files only behind a trusted TLS proxy on the same host.
func NewListener(cfg Config) (*Listener, error) {
	return NewListenerWithEarlyData(cfg, false)
}

// NewListenerWithEarlyData can accept WebSocket frames before the upgrade response.
func NewListenerWithEarlyData(cfg Config, earlyData bool) (*Listener, error) {
	return NewListenerWithOptions(cfg, ListenerOptions{EarlyData: earlyData})
}

// ListenerOptions controls early WebSocket frames and TLS failure reporting.
type ListenerOptions struct {
	EarlyData bool
	// OnTLSHandshakeFailure runs once per handshake failure reported by net/http.
	// It may run concurrently and must return promptly.
	OnTLSHandshakeFailure func()
	// Control runs on the underlying TCP socket before bind.
	Control func(network, address string, raw syscall.RawConn) error
}

// NewListenerWithOptions starts the listener with the supplied options.
func NewListenerWithOptions(cfg Config, opts ListenerOptions) (*Listener, error) {
	if err := ValidatePath(cfg.WSPath); err != nil {
		return nil, err
	}

	if err := ValidateEndpoint(cfg.Addr, cfg.CertFile, cfg.KeyFile); err != nil {
		return nil, err
	}
	decoy, err := newDecoyHandler(cfg)
	if err != nil {
		return nil, err
	}
	var tlsConf *tls.Config
	if cfg.CertFile != "" {
		cert, err := tls.LoadX509KeyPair(cfg.CertFile, cfg.KeyFile)
		if err != nil {
			return nil, fmt.Errorf("tlsdecoy: failed to load certificates: %w", err)
		}
		tlsConf = &tls.Config{
			MinVersion:   tls.VersionTLS13,
			Certificates: []tls.Certificate{cert},
			NextProtos:   []string{"http/1.1"},
		}
	}
	lc := net.ListenConfig{Control: opts.Control}
	listener, err := lc.Listen(context.Background(), "tcp", cfg.Addr)
	if err != nil {
		return nil, fmt.Errorf("tlsdecoy: failed to listen: %w", err)
	}
	protocol := "HTTP"
	if tlsConf != nil {
		listener = tls.NewListener(listener, tlsConf)
		protocol = "TLS"
	}

	l := &Listener{
		tlsListener: listener,
		conns:       make(chan net.Conn, handoverCapacity),
		pending:     make(chan struct{}, handoverCapacity),
		done:        make(chan struct{}),
		upgrader:    ws.NewUpgraderWithEarlyData(ws.UpgraderOpts{Path: cfg.WSPath, Subprotocols: cfg.Subprotocols, WriteBufferSize: cfg.MaxFrame}, opts.EarlyData),
	}

	mux := http.NewServeMux()
	// The tunnel's path answers the tunnel only when the request is a
	// WebSocket upgrade. Everything else on it goes to the decoy, so a
	// plain GET of the path gets exactly what a plain GET of any other
	// path gets - which is what keeps the endpoint from being found by
	// asking for it (plan task Ф5-6).
	mux.HandleFunc(cfg.WSPath, func(w http.ResponseWriter, r *http.Request) {
		if websocket.IsWebSocketUpgrade(r) {
			l.handleWS(w, r)
			return
		}
		decoy.ServeHTTP(w, r)
	})
	mux.Handle("/", decoy)

	httpCtx, cancelHTTP := context.WithCancel(context.Background())
	l.cancelHTTP = cancelHTTP
	l.server = &http.Server{
		Handler:     l.trackHandlers(mux),
		ErrorLog:    newServerErrorLog(cfg.Logger, opts.OnTLSHandshakeFailure),
		BaseContext: func(net.Listener) context.Context { return httpCtx },
		ConnContext: func(ctx context.Context, conn net.Conn) context.Context {
			return context.WithValue(ctx, listenerConnKey{}, conn)
		},
		ReadHeaderTimeout: decoyReadHeaderTimeout,
		ReadTimeout:       decoyReadTimeout,
		WriteTimeout:      decoyWriteTimeout,
		IdleTimeout:       decoyIdleTimeout,
	}

	go func() {
		if err := l.server.Serve(listener); !errors.Is(err, http.ErrServerClosed) {
			l.handlersMu.Lock()
			select {
			case <-l.done:
			default:
				l.serveErr = fmt.Errorf("tlsdecoy: serving %s: %w", protocol, err)
			}
			l.handlersMu.Unlock()
			_ = l.Close()
		}
	}()

	return l, nil
}

// Accept returns a net.Conn for an accepted WebSocket connection. After Close
// it returns net.ErrClosed, which is what callers already treat as "this
// listener is finished".
func (l *Listener) Accept() (net.Conn, error) {
	select {
	case <-l.done:
		return nil, l.acceptError()
	default:
	}
	select {
	case c := <-l.conns:
		<-l.pending
		return c, nil
	case <-l.done:
		return nil, l.acceptError()
	}
}

func (l *Listener) acceptError() error {
	if l.serveErr != nil {
		return l.serveErr
	}
	return net.ErrClosed
}

// Close shuts down the listener and the underlying HTTP server. It is safe to
// call more than once and safe to call while an upgrade is in flight: done is
// what releases a handler waiting to hand its connection over, and nothing
// closes the handover channel.
func (l *Listener) Close() error {
	l.closeOnce.Do(func() {
		l.handlersMu.Lock()
		close(l.done)
		l.handlersMu.Unlock()
		// A streaming decoy may never finish its body. Listener.Close stops
		// work immediately, like the enclosing server's Stop; it must not
		// wait for that upstream to become idle. Cancel its request context
		// and close active HTTP sockets, including blocked response writes.
		l.cancelHTTP()
		if err := l.server.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
			l.closeErr = err
		}
		if err := l.tlsListener.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
			l.closeErr = errors.Join(l.closeErr, err)
		}
		// In-flight upgrades must finish before the final drain: otherwise
		// a handler could enqueue a hijacked socket after we drained it.
		l.handlers.Wait()
		// Connections that were handed over but never accepted belong to
		// nobody now, so this is the last chance to close them.
		for {
			select {
			case c := <-l.conns:
				<-l.pending
				_ = c.Close()
			default:
				return
			}
		}
	})
	return l.closeErr
}

func (l *Listener) trackHandlers(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		l.handlersMu.Lock()
		select {
		case <-l.done:
			l.handlersMu.Unlock()
			return
		default:
			l.handlers.Add(1)
		}
		l.handlersMu.Unlock()
		defer l.handlers.Done()
		next.ServeHTTP(w, r)
	})
}

// Addr returns the listener's network address.
func (l *Listener) Addr() net.Addr {
	return l.tlsListener.Addr()
}

func (l *Listener) handleWS(w http.ResponseWriter, r *http.Request) {
	// Reserve a handover slot before Upgrade takes ownership of the socket.
	// Queued connections and upgrades in flight share the same limit.
	select {
	case l.pending <- struct{}{}:
	default:
		http.Error(w, http.StatusText(http.StatusServiceUnavailable), http.StatusServiceUnavailable)
		return
	}
	handedOver := false
	defer func() {
		if !handedOver {
			<-l.pending
		}
	}()

	// Upgrade hijacks the socket before writing its HTTP response. From
	// that instant Server.Close no longer owns it, even if Upgrade is still
	// blocked writing to the peer. Keep cancellation attached until the
	// handler hands the connection off or closes it itself.
	if raw, ok := r.Context().Value(listenerConnKey{}).(net.Conn); ok {
		stop := context.AfterFunc(r.Context(), func() { _ = raw.Close() })
		defer stop()
	}
	c, err := l.upgrader.Upgrade(w, r)
	if err != nil {
		// Upgrader already wrote an HTTP error response.
		return
	}
	select {
	case l.conns <- c:
		handedOver = true
	case <-l.done:
		// The listener closed between the upgrade and the handover. The
		// connection is ours to close; before, this send raced with
		// close(l.conns) and crashed the process.
		_ = c.Close()
	}
}

// newDecoyHandler is what answers everything that is not the tunnel: the
// upstream site when one is configured, the built-in page otherwise.
func newDecoyHandler(cfg Config) (http.Handler, error) {
	target, err := ValidateUpstream(cfg.DecoyUpstream)
	if err != nil {
		return nil, err
	}
	if target != nil {
		return newDecoyProxy(target, cfg.Logger), nil
	}
	return staticDecoy(cfg.DecoyHTML), nil
}

// staticDecoy is the built-in page: one landing page at the root, an empty
// favicon, and a 404 for everything else. It is the fallback for a
// deployment that has no site to mirror; docs/design/decoy.md says what it costs.
func staticDecoy(html string) http.HandlerFunc {
	if html == "" {
		html = defaultDecoyHTML
	}
	return func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/":
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(html))
		case "/favicon.ico":
			w.WriteHeader(http.StatusNoContent)
		default:
			http.NotFound(w, r)
		}
	}
}

// defaultDecoyHTML is a minimal, plausible webpage served to non-WebSocket
// visitors and active probes. It looks like a generic SaaS landing page.
const defaultDecoyHTML = `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>CloudSync – Secure Data Pipeline</title>
<style>
body{font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif;
max-width:720px;margin:60px auto;padding:0 20px;color:#333;line-height:1.6}
h1{font-size:2rem;margin-bottom:.5rem}
p{color:#666}
footer{margin-top:80px;font-size:.875rem;color:#999}
</style>
</head>
<body>
<h1>CloudSync</h1>
<p>Real-time data synchronization for modern teams.</p>
<p>Please sign in to access your workspace.</p>
<footer>CloudSync Inc. All rights reserved.</footer>
</body>
</html>`
