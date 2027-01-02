package s5client

import (
	"bytes"
	"cmp"
	"context"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"net"
	"net/netip"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/mazixs/S5Core/internal/buildinfo"
	"github.com/mazixs/S5Core/internal/diagnostics"
	"github.com/mazixs/S5Core/internal/logging"
	"github.com/mazixs/S5Core/internal/signals"
	"github.com/mazixs/S5Core/internal/sockerr"
	"github.com/mazixs/S5Core/internal/socks5"
	"github.com/mazixs/S5Core/internal/tcptune"
	"github.com/mazixs/S5Core/internal/udpbuf"
	"github.com/mazixs/S5Core/pkg/obfs"
	"github.com/mazixs/S5Core/pkg/transport/ws"
	"github.com/mazixs/S5Core/pkg/veil"
)

const (
	socks5Ver          = 0x05
	socks5Success      = 0x00
	socks5NoAuth       = 0x00
	socks5UserPassAuth = 0x02
	socks5CmdNotSup    = 0x07
	socks5GenFailure   = 0x01
	socks5TTLExpired   = 0x06 // RFC 1928: TTL expired - used here for "we waited and nothing came"
	replyNotAllowed    = 0x02 // connection not allowed by ruleset
)

// Config describes the local SOCKS5 listener and the upstream tunnel.
// Start uses only the settings supplied by the caller.
type Config struct {
	// TunnelControl runs before connect on each upstream TCP and native
	// UDP socket, including replacements. It follows net.Dialer.Control
	// semantics. An error aborts that socket. Use literal ingress IPs so
	// dialing cannot trigger resolver sockets outside this callback.
	// The SDK caller must handle concurrent invocations. Local SOCKS
	// listeners and application sockets are outside its scope.
	TunnelControl func(network, address string, c syscall.RawConn) error `env:"-" json:"-"`

	// LocalAuth requires username/password authentication on a loopback
	// listener. The callback must be concurrency-safe and return promptly.
	// Use a separate client for each local security context. Authenticated
	// UDP clients must announce their bound source port in UDP ASSOCIATE.
	LocalAuth func(username, password string) bool `env:"-" json:"-"`

	MaxConnections   int    `env:"CLIENT_MAX_CONNECTIONS" envDefault:"1024"`
	ListenAddr       string `env:"CLIENT_LISTEN_ADDR" envDefault:"127.0.0.1:1080"`
	ServerAddr       string `env:"SERVER_ADDR" envDefault:""`
	IngressFallbacks string `env:"INGRESS_FALLBACKS"`
	IngressRotation  bool   `env:"INGRESS_CAROUSEL"`
	IngressIPs       string `env:"INGRESS_IPS"`
	ProxyUser        string `env:"PROXY_USER" envDefault:""`
	ProxyPass        string `env:"PROXY_PASS" envDefault:""`
	AuthMode         string `env:"PROXY_AUTH_MODE" envDefault:"auto"`
	PSK              string `env:"OBFS_PSK" envDefault:""`
	MaxPadding       int    `env:"OBFS_MAX_PADDING" envDefault:"256"`
	MTU              int    `env:"OBFS_MTU" envDefault:"1400"`
	// NodeID must match the server's OBFS_NODE_ID. It is not sent anywhere;
	// it goes into the key derivation, so a wrong one fails like a wrong
	// PSK (plan task Ф5-4).
	NodeID string `env:"OBFS_NODE_ID" envDefault:""`
	// Cipher overrides the automatic choice. Empty is the normal setting:
	// the client then takes AES where the processor has AES instructions
	// and ChaCha20 where it has not (plan task Ф5-5). The server accepts
	// either, so this is a knob for measuring, not for matching.
	Cipher string `env:"OBFS_CIPHER" envDefault:""`
	// Prologue is how the prologue looks on the wire. Only "printable" is
	// left: it opens the connection with printable characters, which is
	// what exempts the first packet from a fully-encrypted-traffic policy.
	// "raw" is refused since 2.2 (docs/field/migration.md, 4.6).
	Prologue string `env:"OBFS_PROLOGUE" envDefault:"printable"`
	// SplitOpening sends the opening in a packet of its own, ahead of the
	// first frames. It is the second exemption measured in the field: a
	// filter that skips first packets below a length of its own lets the
	// opening through, and the decision it makes there covers the rest of
	// the connection (docs/field/stealth.md). Off by default, because a
	// short packet in a fixed place is a shape of its own; turn it on for
	// a path where the encoded prologue alone is not enough. The server
	// needs no setting: both ends read the opening the same way.
	SplitOpening bool `env:"OBFS_SPLIT_OPENING" envDefault:"false"`
	// MemberID and MemberKey are this client's own account on the tunnel,
	// as opposed to the deployment-wide PSK everyone shares. With them set,
	// the server knows who is calling before the first frame is decrypted
	// and asks for no password at all (plan task Ф5-5). MemberID must be
	// the username in the server's user file; MemberKey is that account's
	// tunnel_key, base64.
	MemberID     string `env:"OBFS_MEMBER_ID" envDefault:""`
	MemberKey    string `env:"OBFS_MEMBER_KEY" envDefault:""`
	RouteDomains string `env:"ROUTE_DOMAINS" envDefault:""`

	// A tunnel that goes quiet is dropped by whatever sits on the path: a
	// reverse proxy after about a minute, Cloudflare after about 100 seconds,
	// a mobile CGNAT sooner than either - and s5core itself after READ_TIMEOUT,
	// which is 30 seconds by default and is the shortest of them all. The
	// interval has to clear the shortest, so it is drawn from a range whose
	// top is well under it; it is drawn anew each time so that holding the
	// connection open does not itself become the thing that identifies it.
	// Setting the minimum to zero turns it off.
	//
	// The measured matrix behind these numbers is in README, under Keepalive.
	// WireGuard's persistent keepalive is 25 seconds and OpenVPN pings every
	// 10, so this range is where the rest of the field sits too.
	KeepaliveMin time.Duration `env:"KEEPALIVE_MIN" envDefault:"10s"`
	KeepaliveMax time.Duration `env:"KEEPALIVE_MAX" envDefault:"20s"`
	// UDPTunnelTCPTuning lets the connection of a UDP association retransmit
	// sooner than the kernel's default (internal/tcptune): every datagram
	// behind a lost segment waits for the retransmission timer. Off keeps the
	// kernel's timer, for a path where that turns out better.
	UDPTunnelTCPTuning     bool          `env:"UDP_TUNNEL_TCP_TUNING" envDefault:"true"`
	UDPNative              bool          `env:"UDP_NATIVE" envDefault:"false"`
	UDPDiagnosticsInterval time.Duration `env:"UDP_DIAGNOSTICS_INTERVAL" envDefault:"0"`
	// UDPRouteCandidates is how many sockets with new source ports an active
	// native association tries once for a faster route (docs/veil-spec.md,
	// 10.6.1); 0 turns the search off.
	UDPRouteCandidates int `env:"UDP_NATIVE_ROUTE_CANDIDATES" envDefault:"3"`
	// TunnelDeadTimeout closes the tunnel of a CONNECT stream once what the
	// client sent on it has gone unacknowledged this long. A path that lost
	// its state (a NAT, a provider) swallows the segments, and the kernel
	// would keep retransmitting for up to a quarter of an hour while the
	// application waits. It is above READ_TIMEOUT and WRITE_TIMEOUT of the
	// server, which gives up on a silent or a stuck stream by then anyway.
	// Zero leaves the kernel's rule.
	TunnelDeadTimeout time.Duration `env:"TUNNEL_DEAD_TIMEOUT" envDefault:"45s"`
	// FastOpen sends the first write of an obfs tunnel in its SYN (TCP Fast
	// Open, Linux 4.11 and later), from the second connection to a server
	// on. Off by default: a SYN with data is a shape a filter can see, and
	// some paths drop it. It is for measuring what it saves on a given path.
	FastOpen bool `env:"OBFS_TFO" envDefault:"false"`

	// How long a shutdown waits for connections that are still carrying
	// traffic before it stops waiting.
	ShutdownTimeout time.Duration `env:"SHUTDOWN_TIMEOUT" envDefault:"10s"`

	// WebSocket stealth transport
	WSUrl             string `env:"WS_URL" envDefault:""`
	WSHost            string `env:"WS_HOST" envDefault:""`
	WSOrigin          string `env:"WS_ORIGIN" envDefault:""`
	WSUserAgent       string `env:"WS_USER_AGENT" envDefault:""`
	TLSFingerprint    string `env:"TLS_FINGERPRINT" envDefault:""`
	WSTLSSessionCache bool   `env:"WS_TLS_SESSION_CACHE" envDefault:"true"`
	// ServerName is the SNI presented to the server and the name its
	// certificate is verified against. It was read from the environment and
	// never used until plan task Ф6-4, so a deployment that set it believed
	// it had moved its SNI and had not.
	ServerName string `env:"SERVER_NAME" envDefault:""`
	// Until now the stealth transport accepted any certificate at all: the
	// uTLS dialer was built with InsecureSkipVerify and a comment saying the
	// caller should pin the certificate, and no caller did. These two settings
	// are how a private deployment is trusted without trusting everyone.
	WSCAFile string   `env:"WS_CA_FILE" envDefault:""`
	WSPins   []string `env:"WS_PIN_SHA256" envSeparator:"," envDefault:""`

	WSMinFrame    int `env:"WS_MIN_FRAME" envDefault:"256"`
	WSMaxFrame    int `env:"WS_MAX_FRAME" envDefault:"4096"`
	WSMaxJitterMs int `env:"WS_MAX_JITTER_MS" envDefault:"0"`

	// Without these two the client had no deadline anywhere: a server that
	// accepted the TCP connection and then said nothing left the application
	// waiting forever, with not one line in the log. That is the shape of the
	// field report behind plan task Ф3-1.
	DialTimeout      time.Duration `env:"DIAL_TIMEOUT" envDefault:"10s"`
	HandshakeTimeout time.Duration `env:"HANDSHAKE_TIMEOUT" envDefault:"15s"`
	// OptimisticConnect answers the application before the server has: a
	// CONNECT with success before the tunnel exists, its bytes sent behind
	// the request; a UDP ASSOCIATE with its local port at once, its early
	// datagrams sent behind the request (docs/veil-spec.md, 10.2). That saves
	// a round trip per stream and two before the first datagram
	// (docs/plan/v2.4-rc4.md, decision 1). A refusal then reaches the
	// application as the end of its connection rather than as a reply code.
	// By default both wait for the server and pass its code on.
	OptimisticConnect bool `env:"OPTIMISTIC_CONNECT" envDefault:"false"`
	// Prewarm keeps one spare transport open while the client is busy, so
	// that a new tunnel skips the transport's round trips (prewarm.go).
	Prewarm bool `env:"PREWARM" envDefault:"true"`

	// Transport is which transport to use: obfs, ws, or auto (plan task
	// Ф5-7). Auto is the configured default - ws when WS_URL is set, obfs
	// otherwise - overridden by the server's advice when there is one,
	// with the other transport tried when the chosen one fails to set up.
	// A pinned transport is used regardless of both.
	Transport string `env:"TRANSPORT" envDefault:"auto"`
	// TransportCooldown is how long a transport that failed to set up is
	// rested while the other one is used. Zero disables the switch.
	TransportCooldown time.Duration `env:"TRANSPORT_COOLDOWN" envDefault:"5m"`
	// Format names the obfuscation format, docs/veil-spec.md: auto and v1
	// are the same one, legacy is refused since 2.2.
	Format string `env:"OBFS_FORMAT" envDefault:"auto"`
}

type clientParams struct {
	Config

	// The timezone check asks a third party where the server is, which pairs
	// the client address with the proxy address in someone else's logs and
	// puts a recognisable request on the wire right before every connection to
	// the proxy. It is a convenience, so it is opt-in: either this variable or
	// the explicit "s5client timezone" command.
	TimezoneCheck bool `env:"TIMEZONE_CHECK" envDefault:"false"`

	// LOG_LEVEL is read by internal/logging, not here.
	// LogFile, when set, takes the log off the console: see openLogFile.
	LogFile         string `env:"LOG_FILE" envDefault:""`
	LogKeep         int    `env:"LOG_KEEP" envDefault:"40"`
	LogMaxSizeMB    int    `env:"LOG_MAX_SIZE_MB" envDefault:"10"`
	LogConsoleLevel string `env:"LOG_CONSOLE_LEVEL" envDefault:"warn"`

	// rootCAs is WSCAFile after it has been read; unexported, so env.Parse
	// leaves it alone.
	instance     *clientState
	via          previousHop // previous hop, never a direct fallback
	localUDPPort uint16
	sessionCtx   context.Context
	rootCAs      *x509.CertPool
	wsDialer     *ws.Dialer
	// policy is the shared decision state built from Transport; transport
	// is what it chose for this attempt. Both are unexported for the same
	// reason as rootCAs.
	policy            *clientPolicy
	transport         transportKind
	ingressEndpoints  []ingressEndpoint
	ingress           *ingressPool
	ingressIndex      int
	ingressSelectedAt time.Time
	ingressRound      uint64
	// retryDialCtx binds a dial on a different ingress to the remaining setup.
	retryDialCtx context.Context
	// noFastOpen keeps this attempt off TCP Fast Open whatever FastOpen
	// says (tfo.go).
	noFastOpen bool
	// ingressProbe limits the TCP connect separately from authentication.
	ingressProbe bool
	// Only the request starting a shared check can claim its alternate.
	probeOffer *checkedIngress
	// deferGreeting leaves the server's reply to a pipelined greeting unread
	// at dial, for the reader of the CONNECT reply to take.
	deferGreeting bool
	// requestSent, when set, is told the tunnel the moment the request is
	// written and before its reply is read: an association writes the
	// datagrams it already holds behind the request (docs/veil-spec.md,
	// 10.2).
	requestSent func(net.Conn)
	// setup, when set, is the state an association keeps across the tunnels
	// of its setup (udpSetup).
	setup tunnelSetup
	// Offer native extensions only on an actual 0x84 request.
	requestNativeExtensions bool
	// awaitUpgrade keeps dialServer on the plain upgrade, see waitingForUpgrade.
	awaitUpgrade bool
}

// tunnelSetup is what a setup keeps across its tunnels.
type tunnelSetup interface {
	// hasLeft includes an application that left before a tunnel was attached.
	hasLeft() bool
	// abandoned says the tunnel failed because the application it was for
	// left and the setup closed it: that tells the transport policy nothing
	// about the path.
	abandoned() bool
	// failure names what the setup itself saw fail on the tunnel, a write
	// behind the request, instead of the closed connection that followed.
	failure(err error) error
	// restart forgets the tunnel of an attempt that is set up again on a
	// fresh transport (dialObfsTunnel).
	restart()
	// spare is told the attempt may be set up again on a fresh transport
	// until the server answers: it runs on a spare or an early upgrade.
	spare()
}

// loadRootCAs reads a PEM file of trusted certificates. The pool replaces the
// system roots rather than extending them: a deployment that names its own CA
// has said which certificate it expects, and the public CA system is not part
// of that answer.
func loadRootCAs(path string) (*x509.CertPool, error) {
	if path == "" {
		return nil, nil
	}
	pem, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("failed to read WS_CA_FILE: %w", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pem) {
		return nil, fmt.Errorf("WS_CA_FILE %s contains no certificate", path)
	}
	return pool, nil
}

// prepare adapts validation errors to the command's logger.
func prepare(cfg *clientParams) bool {
	if err := prepareConfig(cfg); err != nil {
		slog.Error("Invalid client configuration", "error", err)
		return false
	}
	return true
}

func prepareConfig(cfg *clientParams) error {
	if cfg.LocalAuth != nil {
		addr, err := netip.ParseAddrPort(cfg.ListenAddr)
		if err != nil || !addr.Addr().IsLoopback() {
			return errors.New("LocalAuth requires an explicit loopback listener")
		}
	}
	if err := validateClientWireConfig(*cfg); err != nil {
		return err
	}
	if err := socks5.ValidateUDPDiagnosticsInterval(cfg.UDPDiagnosticsInterval); err != nil {
		return err
	}
	if cfg.ServerAddr == "" {
		return errors.New("SERVER_ADDR is required")
	}
	if cfg.TunnelControl != nil {
		if err := checkControlledIngress(*cfg); err != nil {
			return err
		}
	}
	if len(cfg.PSK) != 32 {
		return errors.New("OBFS_PSK must be exactly 32 bytes")
	}
	if _, err := memberKey(*cfg); err != nil {
		return fmt.Errorf("OBFS_MEMBER_KEY is unusable: %w", err)
	}
	if cfg.MemberKey != "" && cfg.MemberID == "" {
		return errors.New("OBFS_MEMBER_ID is required when OBFS_MEMBER_KEY is set")
	}
	if err := validateAuthMode(*cfg); err != nil {
		return err
	}
	if err := checkPrologue(cfg.Prologue); err != nil {
		return fmt.Errorf("OBFS_PROLOGUE is not usable: %w", err)
	}
	if !veil.IsCipher(clientCipher(cfg.Cipher)) {
		return errors.New("OBFS_CIPHER is not supported")
	}
	if cfg.KeepaliveMin < 0 || cfg.KeepaliveMax < 0 {
		return errors.New("KEEPALIVE_MIN and KEEPALIVE_MAX must not be negative")
	}
	if cfg.KeepaliveMin > 0 && cfg.KeepaliveMax < cfg.KeepaliveMin {
		return errors.New("KEEPALIVE_MAX must be at least KEEPALIVE_MIN")
	}
	if err := checkTunnelDeadTimeout(cfg.TunnelDeadTimeout); err != nil {
		return fmt.Errorf("TUNNEL_DEAD_TIMEOUT is not usable: %w", err)
	}

	pool, err := loadRootCAs(cfg.WSCAFile)
	if err != nil {
		return fmt.Errorf("invalid TLS trust configuration: %w", err)
	}
	cfg.rootCAs = pool
	if cfg.WSUrl != "" && cfg.WSTLSSessionCache {
		cfg.wsDialer = ws.NewDialer(cfg.wsOptions())
	}
	policy, err := newClientPolicy(*cfg)
	if err != nil {
		return fmt.Errorf("invalid transport policy: %w", err)
	}
	cfg.policy = policy
	endpoints, err := ingressEndpoints(*cfg)
	if err != nil {
		return fmt.Errorf("invalid ingress configuration: %w", err)
	}
	cfg.ingressEndpoints = endpoints
	return nil
}

// routeDomains is ROUTE_DOMAINS as a list, without the empty entries.
func routeDomains(raw string) []string {
	var patterns []string
	for _, d := range strings.Split(raw, ",") {
		d = strings.TrimSpace(d)
		if d != "" {
			patterns = append(patterns, d)
		}
	}
	return patterns
}

// run serves the local SOCKS5 port until ctx ends, then waits for the open
// connections up to SHUTDOWN_TIMEOUT. It logs its own failures, so the caller
// only has to exit.
func run(ctx context.Context, cfg clientParams) error {
	checkFastOpen(cfg)

	logFile, prevUnclean, err := openLogFile(cfg, os.Stdout)
	if err != nil {
		slog.Error("LOG_FILE is not usable", "error", err)
		return err
	}
	if logFile != nil {
		defer func() { _ = logFile.Close() }()
	}
	// Started once the logger is final, so that its first line reaches LOG_FILE,
	// and deferred after the file's Close, so that it stops first: stopping can
	// log. The first server connection comes only after the listener below.
	defer diagnostics.StartLatency()()
	listener, err := net.Listen("tcp", cfg.ListenAddr)
	if err != nil {
		slog.Error("Failed to listen", "error", err)
		return err
	}
	cfg.instance = new(clientState)
	return serve(ctx, listener, cfg, true, prevUnclean)
}

func serve(ctx context.Context, listener net.Listener, cfg clientParams, standalone, prevUnclean bool) error {
	routePatterns := routeDomains(cfg.RouteDomains)
	routes := newDomainMatcher(routePatterns)
	boot := logging.NewBoot()
	started := time.Now()
	if standalone {
		account := cmp.Or(cfg.MemberID, cfg.ProxyUser)
		slog.Info("S5Client starting",
			append([]any{
				"event", eventStart,
				"boot", boot,
				"account", account,
				"log_file", cfg.LogFile,
				"prev_unclean", prevUnclean,
				"version", buildinfo.Version(),
				"log_level", logging.Level(),
				"listen", cfg.ListenAddr,
				"server", cfg.ServerAddr,
				"auth", cfg.ProxyUser != "",
				"mtu", cfg.MTU,
				"max_padding", cfg.MaxPadding,
				"route_domains", len(routePatterns),
			}, cfg.policy.describe()...)...,
		)

		udpbuf.Report(slog.Default())

		if len(routePatterns) > 0 {
			slog.Info("Domain routing enabled", "patterns", routePatterns)
		} else {
			slog.Info("Domain routing disabled - all traffic will be tunneled")
		}
	}
	defer listener.Close()
	var wg sync.WaitGroup
	acceptCtx, stopAccept := context.WithCancel(ctx)
	defer stopAccept()
	workCtx, stopWork := context.WithCancel(context.WithoutCancel(ctx))
	defer stopWork()
	stopListener := context.AfterFunc(acceptCtx, func() { _ = listener.Close() })
	defer stopListener()
	state := cfg.state()
	counts := &state.minutes
	var summaries sync.WaitGroup
	summaries.Go(func() { counts.run(acceptCtx, boot) })
	cfg.startIngress(acceptCtx)
	// The single spare stays on the address it was opened for. With
	// rotation the next connection will usually choose another address.
	if !cfg.IngressRotation || len(cfg.ingressEndpoints) == 1 {
		pool := &state.spares
		pool.start(acceptCtx, cfg)
		defer pool.stop()
	}

	// Waiting for live connections is right; waiting for them without end is
	// not. A tunnel carrying a long download, or one whose far end has
	// stopped answering, would otherwise keep a client that was asked to stop
	// running until it is killed.
	if standalone {
		signals.Handle(acceptCtx,
			signals.Action{Signals: signals.Reload, Do: func() {
				if level, err := logging.SetLevelFromEnv(); err != nil {
					slog.Error("Failed to apply LOG_LEVEL on SIGHUP, keeping previous", "error", err, "log_level", level)
				} else {
					slog.Info("Log level applied", "log_level", level)
				}
			}},
			signals.Action{Signals: signals.ToggleDebug, Do: func() {
				slog.Info("Log level toggled by SIGUSR1", "log_level", logging.ToggleDebug())
			}},
		)
	}
	err := serveLoop(acceptCtx, workCtx, listener, cfg, routes, &wg)
	stopAccept()
	summaries.Wait()
	slog.Info("Shutting down s5client...")
	done := make(chan struct{})
	go func() {
		wg.Wait()
		close(done)
	}()
	timer := time.NewTimer(max(cfg.ShutdownTimeout, 0))
	defer timer.Stop()
	select {
	case <-done:
	case <-timer.C:
		stopWork()
		<-done
	}
	counts.emit(boot)
	slog.Info("S5Client stopped", "event", eventStop, "boot", boot,
		"uptime_s", int64(time.Since(started).Seconds()), "open", counts.open.Load())
	if errors.Is(err, ctx.Err()) {
		return nil
	}
	return err
}

// serveLoop accepts local connections until the listener closes, at most
// MAX_CONNECTIONS at a time: one over the limit is closed at once.
func serveLoop(ctx, workCtx context.Context, listener net.Listener, cfg clientParams, routes *domainMatcher, wg *sync.WaitGroup) error {
	limit := cfg.MaxConnections
	if limit <= 0 {
		limit = 1024
	}
	slots := make(chan struct{}, limit)
	for {
		clientConn, err := acceptWithBackoff(ctx, listener)
		if err != nil {
			if cause := ctx.Err(); cause != nil {
				return cause
			}
			slog.Error("Accept stopped", "error", err)
			return err
		}
		select {
		case slots <- struct{}{}:
		default:
			_ = clientConn.Close()
			continue
		}
		wg.Go(func() {
			defer func() { <-slots }()
			counts := &cfg.state().minutes
			counts.open.Add(1)
			defer counts.open.Add(-1)
			sessionCtx, cancel := context.WithCancel(workCtx)
			stop := context.AfterFunc(sessionCtx, func() { _ = clientConn.Close() })
			defer cancel()
			defer stop()
			sessionCfg := cfg
			sessionCfg.sessionCtx = sessionCtx
			handleClient(clientConn, sessionCfg, routes)
		})
	}
}

func handleClient(clientConn net.Conn, cfg clientParams, routes *domainMatcher) {
	defer clientConn.Close()

	// Silent local clients must not hold descriptors forever.
	budget := cfg.HandshakeTimeout
	if budget <= 0 {
		budget = 15 * time.Second
	}
	if err := clientConn.SetDeadline(time.Now().Add(budget)); err != nil {
		return
	}
	// Step 1-2: SOCKS5 handshake (read request)
	connectReq, cmd, destFQDN, err := socks5Handshake(clientConn, cfg.LocalAuth)
	if errors.Is(err, io.EOF) {
		// A port check or a scanner: it connected and left without a word.
		slog.Debug("SOCKS5 handshake failed", "error", err)
		return
	}
	if err != nil {
		slog.Error("SOCKS5 handshake failed", "error", err)
		return
	}
	if cmd == socks5.AssociateCommand && cfg.LocalAuth != nil {
		port, ok := localAssociationPort(connectReq, addrOf(clientConn.RemoteAddr()))
		if !ok {
			refuseLocalRequest(clientConn, replyNotAllowed)
			return
		}
		cfg.localUDPPort = port
	}
	if cmd == socks5.AssociateCommand && (cfg.LocalAuth != nil || cfg.via != nil) {
		// The application's source belongs to the local hop alone.
		connectReq = []byte{socks5Ver, socks5.AssociateCommand, 0, addrIPv4, 0, 0, 0, 0, 0, 0}
	}
	dest := logDest(connectReq, destFQDN)

	if err := clientConn.SetDeadline(time.Time{}); err != nil {
		return
	}

	// Step 3: Check domain routing (only for CONNECT)
	if cmd == socks5.ConnectCommand && !checkRouting(clientConn, destFQDN, routes) {
		return
	}

	setupStart := time.Now()
	// The policy decides the transport and shape of this attempt (plan task
	// Ф5-7) before the request is built: the command of an association
	// depends on what is known of the node behind that transport.
	attempt := cfg.attempt()
	if cmd == socks5.ConnectCommand && attempt.OptimisticConnect {
		connectOptimistically(clientConn, attempt, connectReq, dest)
		return
	}

	// For UDP Associate, we need to rewrite the command byte to our custom UDPTunnelCommand (0x83)
	// before sending it through the tunnel, so the server knows to multiplex it over TCP.
	wireReq := make([]byte, len(connectReq))
	copy(wireReq, connectReq)
	if cmd == socks5.AssociateCommand {
		wireReq[1] = udpCommandFor(attempt)
		handleUDPAssociate(clientConn, dest, attempt, wireReq)
		return
	}

	// Step 4-5: Establish obfs tunnel and forward SOCKS5 request; from here
	// on cfg is what was actually used.
	obfsConn, cfg, err := dialAttempt(attempt, wireReq)
	if err != nil {
		// A timeout here used to be invisible: no deadline, no error, no log
		// line, and an application waiting forever. The phase says which step
		// went silent, which is the difference between "the server is
		// unreachable" and "the server accepted us and never replied".
		logTunnelFailure(err, dest, cfg)
		refuseLocalRequest(clientConn, replyForTunnelError(err))
		return
	}
	defer obfsConn.Close()

	// Handle normal CONNECT
	// Read CONNECT response from server, still under the handshake deadline.
	// The reply is read by its format and nothing past it: a target that
	// answers and closes at once sends the reply, its bytes and the FIN in one
	// batch, and one Read of that batch is data and io.EOF together.
	connectResp, err := readSOCKSReply(obfsConn)
	if err != nil {
		wrapped := &tunnelError{phase: phaseConnectReply, err: err}
		logTunnelFailure(wrapped, dest, cfg)
		refuseLocalRequest(clientConn, replyForTunnelError(wrapped))
		return
	}
	// The tunnel is up: relayed traffic must not inherit the setup deadline.
	clearDeadline(obfsConn)
	if connectResp[1] == 0x00 {
		tuneStream(obfsConn, cfg.TunnelDeadTimeout)
		noteFastOpen(obfsConn)
	}

	// Forward CONNECT response to client
	if !writeLocalReply(clientConn, connectResp) {
		return
	}

	if connectResp[1] != 0x00 {
		cfg.state().minutes.tcpClosed(closedByServer)
		logTCPClosed(obfs.LogIDOf(obfsConn), dest, cfg, time.Since(setupStart), 0, 0, 0, closedByServer, nil,
			"reply", connectResp[1])
		return
	}

	// Step 6: Bidirectional relay
	tunnels := &cfg.state().tunnels
	tunnels.Add(1)
	defer tunnels.Add(-1)
	relayStart := time.Now()
	tunnelReady(obfsConn, relayStart.Sub(setupStart))
	defer cfg.watchTCP(obfsConn, "tunnel_tcp")()
	r := relayAfter(clientConn, obfsConn, nil)
	logRelayEnd(obfs.LogIDOf(obfsConn), dest, cfg, relayStart.Sub(setupStart), relayStart, r)
}

// tunnelReady records a CONNECT the server accepted on the latency
// recorder's flow of its transport; setup is the setup_ms of its line.
func tunnelReady(tunnel net.Conn, setup time.Duration) {
	if f := diagnostics.FlowOf(tunnel); f != (diagnostics.Flow{}) {
		f.TunnelSetup(setup, takenFromSpare(tunnel))
	}
}

// logRelayEnd counts and logs a relay that ran, by the direction that ended
// first.
func logRelayEnd(id, dest string, cfg clientParams, setup time.Duration, relayStart time.Time, r relayResult) {
	first := r.down
	if r.firstUp {
		first = r.up
	}
	closedBy := relayClosedBy(first, r.firstUp)
	cfg.state().minutes.tcpClosed(closedBy)
	var extra []any
	if closedBy == closedByTunnelError && cfg.usesWS() {
		op := "write"
		if first.reading {
			op = "read"
		}
		extra = append(extra, "relay_op", op)
		if ws.IsAbnormalClosure(first.err) {
			extra = append(extra, "ws_close", 1006)
		}
	}
	logTCPClosed(id, dest, cfg, setup, time.Since(relayStart), r.up.n, r.down.n, closedBy, first.err, extra...)
}

// relayResult is how a relay ended.
type relayResult struct {
	up, down copyResult
	firstUp  bool
	// awaitErr ended the downstream before its copy began.
	awaitErr error
	// abortedByUp says the upstream failed first and aborted both sockets.
	abortedByUp bool
}

// relayAfter preserves a clean half-close until both directions finish. A
// failed direction aborts both sockets: no idle application can retain a
// handler, and a truncated tunnel response does not become a clean EOF.
//
// A non-nil await runs in the downstream before it starts copying, while the
// upstream copies from the start; an error from await aborts both sockets.
// Until await returns, a failed write to the tunnel resets only the
// application: a server that refuses closes with the early bytes unread, and
// its reply, still to be read, says more than the reset of the write. A
// successful await after such a write copies nothing and aborts.
func relayAfter(clientConn, obfsConn net.Conn, await func() error) (r relayResult) {
	// The application beside the tunnel, when the latency recorder selected
	// the tunnel. Its wrapper is closed with the relay, so that its flow ends
	// by its own close.
	if app := diagnostics.ObserveRelated(obfsConn, clientConn, "application"); app != clientConn {
		clientConn = app
		defer app.Close()
	}
	ends := make(chan struct{}, 2)
	var state atomic.Int32
	if await == nil {
		state.Store(relayCopying)
	}
	// A half passes its end on before it reports it, and the end it passes on
	// can end the other half, whose report then arrives first. Each half marks
	// itself as it ends, before the pass-on: firstUp says which half marked
	// first, not which reported first.
	var endOnce sync.Once
	ended := func(byUp bool) { endOnce.Do(func() { r.firstUp = byUp }) }
	var abortOnce sync.Once
	abort := func(byUp bool) {
		abortOnce.Do(func() {
			r.abortedByUp = byUp
			resetConn(clientConn)
			_ = obfsConn.Close()
		})
	}
	finish := func(dst net.Conn, result copyResult, byUp bool) {
		ended(byUp)
		if result.err == nil {
			endWrite(dst)
			return
		}
		if byUp && !result.reading && state.CompareAndSwap(relayAwaiting, relayWriteFailed) {
			resetConn(clientConn)
			return
		}
		abort(byUp)
	}

	go func() {
		r.up = relayCopy(obfsConn, clientConn)
		finish(obfsConn, r.up, true)
		ends <- struct{}{}
	}()
	go func() {
		if await != nil {
			if err := await(); err != nil {
				r.awaitErr = err
				ended(false)
				abort(false)
				ends <- struct{}{}
				return
			}
			// The upstream's write failed first and has marked itself.
			if !state.CompareAndSwap(relayAwaiting, relayCopying) {
				abort(false)
				ends <- struct{}{}
				return
			}
		}
		r.down = relayCopy(clientConn, obfsConn)
		finish(clientConn, r.down, false)
		ends <- struct{}{}
	}()

	<-ends
	<-ends
	return r
}

// The phases of relayAfter's await.
const (
	relayAwaiting int32 = iota
	relayWriteFailed
	relayCopying
)

// resetConn closes a TCP connection with a reset rather than a FIN, so that
// the application does not take a failure for the end of a complete answer.
// The reset is set on the socket under the latency recorder's wrapper, and
// the wrapper is closed.
func resetConn(c net.Conn) {
	if sc, err := tcptune.Socket(c); err == nil {
		if tcp, ok := sc.(*net.TCPConn); ok {
			_ = tcp.SetLinger(0)
		}
	}
	_ = c.Close()
}

// relayBuffers backs both directions of every tunnel. Plain io.Copy reaches
// TCPConn.ReadFrom/WriteTo, which have nothing to splice to a tunnel and fall
// back to a fresh 32 KiB buffer per direction per connection - garbage the
// router pays for on every page load.
var relayBuffers = sync.Pool{New: func() any {
	b := make([]byte, 32*1024)
	return &b
}}

// relayCopy hides ReaderFrom/WriterTo so that io.CopyBuffer uses the pooled
// buffer instead of handing the copy to the socket.
func relayCopy(dst io.Writer, src io.Reader) copyResult {
	buf := relayBuffers.Get().(*[]byte)
	defer relayBuffers.Put(buf)
	r := readErr{Reader: src}
	n, err := io.CopyBuffer(struct{ io.Writer }{dst}, &r, *buf)
	return copyResult{n: n, err: err, reading: r.err != nil && errors.Is(err, r.err)}
}

// readErr remembers the error of the source, so a relay can tell a failed
// read from a failed write.
type readErr struct {
	io.Reader
	err error
}

func (r *readErr) Read(p []byte) (int, error) {
	n, err := r.Reader.Read(p)
	if err != nil && err != io.EOF {
		r.err = err
	}
	return n, err
}

// endWrite tells the other end that this side has nothing more to send.
//
// Without it the relay hung: the application closing its connection ended one
// copy, while the other sat reading the tunnel for a peer that had no reason
// to close it, so handleClient never returned, its deferred Close never ran,
// and a client asked to shut down waited for goroutines that would wait
// forever. It was visible as a client that ignored SIGTERM while any tunnel
// had ever been opened.
//
// A half-close is the right signal and the one the server sends. Both ends of
// a tunnel now carry it whatever the transport underneath: the obfuscation
// layer sends a FIN frame of its own (plan task Ф4-9), because a WebSocket has
// no half-close of its own and would otherwise have to close the whole
// connection, losing the traffic still in flight the other way. The fallback
// below is for a transport that has neither - none is in the tree today, and
// it is a closed connection rather than a hang.
func endWrite(c net.Conn) {
	if cw, ok := c.(interface{ CloseWrite() error }); ok {
		if err := cw.CloseWrite(); err == nil {
			return
		}
	}
	if err := c.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
		slog.Debug("Failed to close stream after half-close failed", "error", err)
	}
}

type localAuth func(username, password string) bool

func (verify localAuth) Valid(user, password string) bool {
	return user != "" && password != "" && verify(user, password)
}

// socks5Handshake reads the SOCKS5 greeting and request from the client.
// Returns the raw request bytes, the command type, parsed destination FQDN, and any error.
func socks5Handshake(clientConn net.Conn, verify localAuth) (req []byte, cmd byte, destFQDN string, err error) {
	var auth socks5.Authenticator = socks5.NoAuthAuthenticator{}
	if verify != nil {
		auth = socks5.UserPassAuthenticator{Credentials: verify}
	}
	// Read SOCKS5 greeting exactly to avoid relying on packet boundaries.
	if err := readSocks5Greeting(clientConn, auth.GetCode()); err != nil {
		if errors.Is(err, socks5.ErrNoSupportedAuth) {
			if _, writeErr := clientConn.Write([]byte{socks5Ver, 0xff}); writeErr != nil {
				err = errors.Join(err, writeErr)
			}
		}
		return nil, 0, "", fmt.Errorf("invalid SOCKS5 greeting: %w", err)
	}

	if _, err := auth.Authenticate(clientConn, clientConn, ""); err != nil {
		return nil, 0, "", fmt.Errorf("local SOCKS5 authentication: %w", err)
	}

	// Read SOCKS5 request exactly to avoid partial-read stalls and truncation.
	req, cmd, destFQDN, err = readSocks5Request(clientConn)
	if err != nil {
		return nil, 0, "", fmt.Errorf("invalid SOCKS5 request: %w", err)
	}

	if cmd != socks5.ConnectCommand && cmd != socks5.AssociateCommand {
		refuseLocalRequest(clientConn, socks5CmdNotSup)
		return nil, 0, "", fmt.Errorf("unsupported command: %d", cmd)
	}

	return req, cmd, destFQDN, nil
}

// Tunnel setup can outlast the initial SOCKS deadline. Bound the small
// reply separately and let the established stream run without that limit.
func writeLocalReply(c net.Conn, reply []byte) bool {
	if err := c.SetWriteDeadline(time.Now().Add(5 * time.Second)); err != nil {
		slog.Debug("Failed to bound local SOCKS reply", "error", err)
		return false
	}
	n, err := c.Write(reply)
	if err == nil && n != len(reply) {
		err = io.ErrShortWrite
	}
	if err != nil {
		slog.Debug("Failed to send local SOCKS reply", "error", err)
		return false
	}
	if err := c.SetWriteDeadline(time.Time{}); err != nil {
		// The application can leave immediately after reading the entire
		// reply. The tunnel was established and still needs its normal FIN.
		if errors.Is(err, io.ErrClosedPipe) || errors.Is(err, net.ErrClosed) {
			return true
		}
		slog.Debug("Failed to clear local SOCKS reply deadline", "error", err)
		return false
	}
	return true
}

func refuseLocalRequest(c net.Conn, code byte) {
	writeLocalReply(c, []byte{socks5Ver, code, 0, addrIPv4, 0, 0, 0, 0, 0, 0})
}

// checkRouting verifies if the destination domain should be routed through the tunnel.
// Returns true if routing is allowed, false if rejected.
func checkRouting(clientConn net.Conn, destFQDN string, routes *domainMatcher) bool {
	if routes == nil || len(routes.exact) == 0 || destFQDN == "" {
		return true
	}

	if routes.Match(destFQDN) {
		return true
	}

	slog.Info("Domain not in route list, rejecting", "domain", destFQDN)
	refuseLocalRequest(clientConn, replyNotAllowed)
	return false
}

// tunnelPhase names the step of tunnel setup where something went wrong. It
// exists so a failure says "the server accepted the connection and never
// answered the greeting" instead of a bare i/o timeout.
type tunnelPhase string

const (
	phaseDial     tunnelPhase = "dial"
	phaseGreeting tunnelPhase = "greeting"
	phaseAuth     tunnelPhase = "auth"
	// phaseAuthRejected is the server answering "no" to the credentials,
	// as opposed to phaseAuth, which is the server going quiet where an
	// answer was due. The two look the same to the caller and mean
	// opposite things about the path: a rejection is proof that the
	// obfuscation worked, because the frames were decrypted and a SOCKS5
	// exchange took place. Only the silent case says anything about the
	// format or the PSK, so only the silent case may move the policy.
	phaseAuthRejected tunnelPhase = "auth_rejected"
	phaseConnect      tunnelPhase = "connect"
	phaseConnectReply tunnelPhase = "connect_reply"
)

// tunnelError carries the phase alongside the cause.
type tunnelError struct {
	phase tunnelPhase
	err   error
	// beforeRequest marks a failure before any application request could
	// reach this ingress, including an unanswered method negotiation.
	beforeRequest bool
	// retryable: the setup may be repeated on a fresh transport without the
	// application or the transport policy hearing of it (mayRetry).
	retryable bool
	// deadSpare: the setup failed on a dead spare and is not repeated, since
	// the server may have got the request, but says nothing of the path
	// (markSpareFailure).
	deadSpare bool
}

func (e *tunnelError) Error() string { return string(e.phase) + ": " + e.err.Error() }
func (e *tunnelError) Unwrap() error { return e.err }

// tunnelFail is a failure of a step of setup. A Fast Open connection that
// never reached the server fails at its first read or write, and that is a
// failure of the dial, whichever step saw it (fastOpenConn).
func tunnelFail(phase tunnelPhase, format string, args ...any) error {
	err := fmt.Errorf(format, args...)
	var unreached *unreachedError
	if errors.As(err, &unreached) {
		phase = phaseDial
	}
	return &tunnelError{phase: phase, err: err}
}

// isTimeout reports whether an error is a deadline or network timeout.
func isTimeout(err error) bool {
	if errors.Is(err, os.ErrDeadlineExceeded) || errors.Is(err, context.DeadlineExceeded) {
		return true
	}
	return sockerr.Timeout(err)
}

// tunnelPhaseOf returns the phase an error was raised in, or an empty phase.
func tunnelPhaseOf(err error) tunnelPhase {
	if phase, ok := earlyPhaseOf(err); ok {
		return phase
	}
	var te *tunnelError
	if errors.As(err, &te) {
		return te.phase
	}
	return ""
}

// replyForTunnelError maps a tunnel failure to the SOCKS5 reply the local
// application gets. A timeout is reported as TTL expired, everything else as a
// general failure - both of which applications handle, unlike the command-not-
// supported code this used to send for every kind of failure.
func replyForTunnelError(err error) byte {
	if isTimeout(err) {
		return socks5TTLExpired
	}
	return socks5GenFailure
}

// Plain TCP has no TLS or Upgrade. Its broad dial phase also covers local
// setup and deferred Fast Open failures, so only label an actual dial operation.
func failedDialStage(err error, cfg clientParams, phase tunnelPhase) string {
	if cfg.usesWS() {
		return ws.DialFailureStage(err)
	}
	if phase != phaseDial {
		return ""
	}
	op, ok := errors.AsType[*net.OpError](err)
	if !ok || op.Op != "dial" || op.Net != "tcp" {
		return ""
	}
	if _, ok := errors.AsType[*net.DNSError](op.Err); ok {
		return "dns"
	}
	if _, ok := op.Addr.(*net.TCPAddr); ok {
		return "tcp_connect"
	}
	return ""
}

// logTunnelFailure records a failed tunnel setup at the level that matches
// what happened: a timeout is a warning about a specific phase, anything else
// is an error. The destination is included because this log lives on the
// user's own machine, where it is the only way to tell which site stalled;
// docs/design/observability-policy.md governs the server, not the client.
func logTunnelFailure(err error, dest string, cfg clientParams) {
	if cfg.ingress != nil {
		cfg.ingress.notify(cfg, err)
	}
	phase := tunnelPhaseOf(err)
	cfg.state().minutes.setupFailed(phase)
	attrs := []any{
		"phase", string(phase),
		"dest", dest,
		"server", cfg.ServerAddr,
		"transport", cfg.effectiveTransport(),
		"error", err,
	}
	timedOut := isTimeout(err)
	if stage := failedDialStage(err, cfg, phase); stage != "" {
		reason := "other"
		switch {
		case timedOut:
			reason = "timeout"
		case errors.Is(err, context.Canceled):
			reason = "canceled"
		case sockerr.Is(err, syscall.ECONNREFUSED):
			reason = "refused"
		}
		attrs = append(attrs, "dial_stage", stage, "dial_reason", reason)
	}
	if hint := setupHint(err, cfg); hint != "" {
		attrs = append(attrs, "hint", hint)
	}
	if timedOut {
		attrs = append(attrs, "dial_timeout", cfg.DialTimeout, "handshake_timeout", cfg.HandshakeTimeout)
		slog.Warn("Tunnel setup timed out", attrs...)
		return
	}
	slog.Error("Tunnel setup failed", attrs...)
}

// setupHint names the two causes a client cannot be told about over the wire.
//
// A server that does not recognise a connection says nothing and closes: it
// must not answer a wrong key faster than a wrong payload, or an active probe
// learns there is a server here at all. The cost of that silence lands on the
// operator, who sees a connection that dials fine and then stalls, with no
// reason given anywhere.
//
// Two things produce exactly that picture: a PSK that does not match, and a
// clock too far out for the epoch window (plan task Ф5-3). Neither is
// detectable from this side, so the hint names both rather than guessing.
// It is printed only for a server that has not answered anything yet: past the
// dial phase, where it has accepted the connection (before that the network is
// the likelier story), and before the reply to the greeting. That reply is
// the proof - it was decrypted and answered - so a silence later on, at the
// authentication or at the reply to CONNECT (where the server may simply be
// dialling a slow target), says nothing about the PSK or the clock.
func setupHint(err error, cfg clientParams) string {
	if cfg.PSK == "" {
		return ""
	}
	switch tunnelPhaseOf(err) {
	case phaseGreeting:
		return fmt.Sprintf("the server accepted the connection and then went quiet: check OBFS_PSK, OBFS_NODE_ID and OBFS_MEMBER_KEY, "+
			"and check this machine's clock - the tunnel binds its keys to the hour and tolerates about %d "+
			"hours of skew (local time is now %s); a server older than 2.0 is also silent",
			veil.DefaultEpochWindow, time.Now().Format(time.RFC3339))
	default:
		return ""
	}
}

// maxTunnelDeadTimeout is what a socket option in milliseconds can hold.
const maxTunnelDeadTimeout = math.MaxInt32 * time.Millisecond

func checkTunnelDeadTimeout(d time.Duration) error {
	if d < 0 || d > 0 && d < time.Second || d > maxTunnelDeadTimeout {
		return fmt.Errorf("%s: want 0 or between 1s and %s", d, maxTunnelDeadTimeout)
	}
	return nil
}

// tuneStream bounds how long the tunnel of a CONNECT stream may keep data
// unacknowledged. A refused option is said once, at debug level.
func tuneStream(c net.Conn, d time.Duration) {
	if err := tcptune.ForStream(c, d); err != nil {
		streamTuneSaid.Do(func() {
			slog.Debug("tunnel: could not bound the time a stream may stay unacknowledged", "error", err)
		})
	}
}

var streamTuneSaid sync.Once

// clearDeadline removes the handshake deadline once the tunnel is up. Relayed
// traffic must not inherit it: a long-lived connection is not a stalled one.
func clearDeadline(conn net.Conn) {
	if err := conn.SetDeadline(time.Time{}); err != nil {
		slog.Debug("Could not clear the handshake deadline", "error", err)
	}
}

// dialServer opens the raw transport to the server: a WebSocket when WS_URL is
// set, a plain TCP connection otherwise. It is a variable so that timing tests
// can hand back an in-memory pipe - a real socket cannot run inside a
// synctest bubble, because its deadlines belong to the kernel clock.
var dialServer = func(cfg clientParams) (net.Conn, error) {
	ctx := cmp.Or(cfg.retryDialCtx, cfg.sessionCtx, context.Background())
	budget := cfg.DialTimeout
	if cfg.HandshakeTimeout > 0 && (budget <= 0 || cfg.HandshakeTimeout < budget) {
		budget = cfg.HandshakeTimeout
	}
	if budget > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, budget)
		defer cancel()
	}
	return dialTransport(ctx, cfg)
}

func dialTransport(ctx context.Context, cfg clientParams) (net.Conn, error) {
	if cfg.usesWS() {
		if earlyDataKnown(cfg) {
			return dialWSEarly(ctx, cfg)
		}
		var wsConn *ws.Conn
		var err error
		if cfg.wsDialer != nil {
			wsConn, err = cfg.wsDialer.DialFrames(ctx, cfg.WSMaxFrame)
		} else {
			wsConn, err = ws.DialContext(ctx, cfg.wsOptions())
		}
		if err != nil {
			return nil, fmt.Errorf("failed to dial WS: %w", err)
		}
		if cfg.WSMaxFrame > 0 {
			return ws.NewShapedConn(wsConn, cfg.WSMinFrame, cfg.WSMaxFrame, time.Duration(cfg.WSMaxJitterMs)*time.Millisecond), nil
		}
		return wsConn, nil
	}

	conn, err := dialTCP(ctx, cfg)
	if err != nil {
		return nil, fmt.Errorf("failed to connect to server: %w", err)
	}
	return conn, nil
}

// dialObfsTunnel establishes an obfuscated connection to the server and forwards
// the SOCKS5 handshake through the encrypted tunnel. A setup on a transport
// that may be set up again - a spare, or an early upgrade - and that fails in
// a way that may be repeated (mayRetry) gets one more try on a fresh dial
// that waits for the 101; with a deferred greeting the tunnel is a
// replayConn, which does the same where the greeting is read.
func dialObfsTunnel(cfg clientParams, connectReq []byte) (net.Conn, error) {
	if cfg.requestNativeExtensions {
		if c := cfg.state().spares.takeUDP(cfg, connectReq); c != nil {
			return c, nil
		}
	}
	// Reserve time for checking backup IPs and retrying a silent dial.
	// Only the first attempt uses this local limit.
	if cfg.ingress != nil && !cfg.ingress.rotate {
		if half := cfg.HandshakeTimeout / 2; half > 0 && (cfg.DialTimeout <= 0 || cfg.DialTimeout > half) {
			cfg.DialTimeout = half
		}
	}
	var spare *takenSpare
	conn, again, err := handshakeTunnel(cfg, connectReq, func(cfg clientParams) (net.Conn, bool, error) {
		c, onSpare, err := cfg.state().spares.take(cfg)
		switch {
		case onSpare:
			spare = newTakenSpare(c)
			c = spare
		case isEarly(c), earlyRefused(err):
		default:
			return c, false, err
		}
		if cfg.setup != nil {
			cfg.setup.spare()
		}
		return c, true, err
	})
	if again {
		err = retryFailure(cfg, err, spare)
		switch {
		case mayRetry(err):
			if spare != nil {
				cfg.state().minutes.prewarmWasted.Add(1)
			}
			slog.Debug("Tunnel setup failed before the server got the request; setting it up again",
				"transport", cfg.effectiveTransport(), "spare", spare != nil, "error", err)
			if cfg.setup != nil {
				cfg.setup.restart()
			}
			conn, _, err = handshakeTunnel(waitingForUpgrade(cfg), connectReq, dialFresh)
			again = false
		case spare == nil:
		case !greetingAnswered(err):
			cfg.state().minutes.prewarmWasted.Add(1)
		case err != nil || !cfg.greetingDeferred():
			cfg.state().minutes.prewarmUsed.Add(1)
		}
	}
	if err == nil && again && cfg.greetingDeferred() {
		return newReplayConn(conn, cfg, connectReq, spare), nil
	}
	return conn, err
}

func dialFresh(cfg clientParams) (net.Conn, bool, error) {
	conn, err := dialServer(cfg)
	return conn, false, err
}

// greetingAnswered says whether a setup got as far as the server's answer to
// its greeting: it succeeded, or failed after that answer.
func greetingAnswered(err error) bool {
	if err == nil {
		return true
	}
	phase := tunnelPhaseOf(err)
	return phase != phaseDial && phase != phaseGreeting
}

// handshakeTunnel sets a tunnel up on the transport open returns; onSpare
// says whether that was a spare.
func handshakeTunnel(cfg clientParams, connectReq []byte, open func(clientParams) (net.Conn, bool, error)) (_ net.Conn, onSpare bool, _ error) {
	if err := validateAuthMode(cfg); err != nil {
		return nil, onSpare, &tunnelError{phase: phaseAuthRejected, err: err}
	}
	// Setup includes the outer transport, obfs and SOCKS negotiation.
	setupStart := time.Now()
	serverConn, onSpare, err := open(cfg)
	if err != nil {
		return nil, onSpare, &tunnelError{phase: phaseDial, err: err, beforeRequest: true}
	}
	if cfg.sessionCtx != nil {
		raw := serverConn
		context.AfterFunc(cfg.sessionCtx, func() { _ = raw.Close() })
	}
	// Here, after the spare and the early upgrade are told apart by their
	// type, and before anything is sent.
	spare, _ := serverConn.(*takenSpare)
	serverConn = diagnostics.ObserveConn(serverConn, "outer", string(cfg.effectiveTransport()))

	// Every read below is covered by one deadline. It is cleared by the caller
	// once the CONNECT reply has arrived, so it bounds setup and nothing else.
	if cfg.HandshakeTimeout > 0 {
		deadline := setupStart.Add(cfg.HandshakeTimeout)
		if spare != nil && cfg.ingress != nil && !cfg.ingress.rotate && cfg.HandshakeTimeout > ingressConnectTimeout {
			// A silent spare skipped the TCP connect limit. Bound just its first
			// greeting so a failed path leaves time for the configured backups.
			spare.setupDeadline = deadline
			deadline = setupStart.Add(ingressConnectTimeout)
		}
		if err := serverConn.SetDeadline(deadline); err != nil {
			serverConn.Close()
			return nil, onSpare, &tunnelError{phase: phaseDial, err: fmt.Errorf("failed to set handshake deadline: %w", err)}
		}
	}

	obfsConn, err := wrapTunnel(serverConn, cfg)
	if err != nil {
		serverConn.Close()
		return nil, onSpare, &tunnelError{phase: phaseDial, err: fmt.Errorf("failed to create obfs conn: %w", err)}
	}

	// Send SOCKS5 greeting with supported auth methods.
	// In no-auth mode we can safely pipeline CONNECT behind the greeting
	// and save one WAN RTT.
	if cfg.ProxyUser != "" {
		// Offer both no-auth and user/pass to preserve compatibility with
		// existing server configs.
		if _, err := obfsConn.Write([]byte{socks5Ver, socks5UserPassAuth, 0x00, 0x02}); err != nil {
			obfsConn.Close()
			return nil, onSpare, tunnelFail(phaseGreeting, "failed to send greeting: %w", err)
		}
	} else {
		pipelined := make([]byte, 0, 3+len(connectReq))
		pipelined = append(pipelined, socks5Ver, 0x01, socks5NoAuth)
		pipelined = append(pipelined, connectReq...)
		if _, err := obfsConn.Write(pipelined); err != nil {
			obfsConn.Close()
			return nil, onSpare, tunnelFail(phaseGreeting, "failed to send greeting: %w", err)
		}
		cfg.sentRequest(obfsConn)
		if cfg.greetingDeferred() {
			return obfsConn, onSpare, nil
		}
	}

	method, err := spare.readGreeting(obfsConn)
	if err != nil {
		obfsConn.Close()
		if cfg.ProxyUser != "" && isTimeout(err) {
			// Only the method list was sent. Pipelined requests never qualify.
			if failure, ok := errors.AsType[*tunnelError](err); ok && failure.phase == phaseGreeting {
				failure.beforeRequest = true
			}
		}
		return nil, onSpare, err
	}

	// Handle auth method selected by server
	switch method {
	case 0x00:
		if cfg.ProxyUser == "" {
			return obfsConn, onSpare, nil
		}
		// No auth required - proceed
	case 0x02:
		// User/pass auth (RFC 1929)
		if cfg.ProxyUser == "" {
			obfsConn.Close()
			return nil, onSpare, methodRefused(method)
		}
		authReq := buildUserPassAuthPacket(cfg.ProxyUser, cfg.ProxyPass)
		pipelined := make([]byte, 0, len(authReq)+len(connectReq))
		pipelined = append(pipelined, authReq...)
		pipelined = append(pipelined, connectReq...)
		if _, err := obfsConn.Write(pipelined); err != nil {
			obfsConn.Close()
			return nil, onSpare, tunnelFail(phaseAuth, "failed to send auth: %w", err)
		}
		cfg.sentRequest(obfsConn)
		if err := readUserPassAuthResponse(obfsConn); err != nil {
			obfsConn.Close()
			phase := phaseAuth
			if errors.Is(err, errAuthRejected) {
				phase = phaseAuthRejected
			}
			return nil, onSpare, &tunnelError{phase: phase, err: err}
		}
		return obfsConn, onSpare, nil
	default:
		obfsConn.Close()
		return nil, onSpare, methodRefused(method)
	}

	if len(connectReq) == 0 {
		return obfsConn, onSpare, nil
	}
	// Forward CONNECT request
	if _, err := obfsConn.Write(connectReq); err != nil {
		obfsConn.Close()
		return nil, onSpare, tunnelFail(phaseConnect, "failed to send CONNECT: %w", err)
	}
	cfg.sentRequest(obfsConn)

	return obfsConn, onSpare, nil
}

func (cfg clientParams) sentRequest(c net.Conn) {
	if cfg.requestSent != nil {
		cfg.requestSent(c)
	}
}

// wrapTunnel puts the obfuscation format over the raw transport. It carries
// the client's hello - its build and the transport it arrived on, for the
// server's telemetry - and takes the server's advice back for the policy
// (plan task Ф5-7).
func wrapTunnel(serverConn net.Conn, cfg clientParams) (net.Conn, error) {
	obfsCfg := obfs.Config{
		PSK:              []byte(cfg.PSK),
		MaxPadding:       cfg.MaxPadding,
		MTU:              cfg.MTU,
		KeepaliveMin:     cfg.KeepaliveMin,
		KeepaliveMax:     cfg.KeepaliveMax,
		Scheme:           obfsScheme(cfg),
		PrologueEncoding: obfs.PrologueEncoding(cfg.Prologue),
		SplitOpening:     cfg.SplitOpening,
		Hello: &obfs.Hello{
			Version:   buildinfo.Version(),
			Transport: string(cfg.effectiveTransport()),
		},
	}
	opts := obfs.ConnOptions{OnAdviceDetails: adviceFor(cfg)}
	if cfg.requestNativeExtensions {
		opts.RequestCapabilities = obfs.CapShortUDPQueue | obfs.CapUDPPair
	}
	return obfs.NewClientConnWithOptions(serverConn, obfsCfg, opts)
}

func buildUserPassAuthPacket(user, pass string) []byte {
	// Build auth request: [version(1)] [ulen(1)] [user] [plen(1)] [pass]
	pkt := make([]byte, 0, 3+len(user)+len(pass))
	pkt = append(pkt, 0x01)            // auth sub-negotiation version
	pkt = append(pkt, byte(len(user))) // username length
	pkt = append(pkt, []byte(user)...) // username
	pkt = append(pkt, byte(len(pass))) // password length
	pkt = append(pkt, []byte(pass)...) // password
	return pkt
}

// errAuthRejected marks the one auth failure that came back as an answer
// rather than as silence: the server read the credentials and said no.
var errAuthRejected = errors.New("the server rejected these credentials")

func readUserPassAuthResponse(conn io.Reader) error {
	var resp [2]byte
	if _, err := io.ReadFull(conn, resp[:]); err != nil {
		return fmt.Errorf("failed to read auth response: %w", err)
	}
	if resp[0] != 0x01 {
		return errors.New("invalid proxy auth response version")
	}

	if resp[1] != 0x00 {
		return fmt.Errorf("%w (status: 0x%02x)", errAuthRejected, resp[1])
	}

	return nil
}

func readSocks5Greeting(r io.Reader, method byte) error {
	var header [2]byte
	if _, err := io.ReadFull(r, header[:]); err != nil {
		return err
	}
	if header[0] != 0x05 {
		return fmt.Errorf("unsupported SOCKS version: %d", header[0])
	}

	methodsLen := int(header[1])
	if methodsLen == 0 {
		return fmt.Errorf("no auth methods provided")
	}

	methods := make([]byte, methodsLen)
	if _, err := io.ReadFull(r, methods); err != nil {
		return err
	}
	if bytes.IndexByte(methods, method) < 0 {
		return socks5.ErrNoSupportedAuth
	}
	return nil
}

// logDest is the destination as the log names it: the name when the
// application sent one, otherwise the address. The unspecified address of a
// UDP ASSOCIATE names nothing and stays empty.
func logDest(req []byte, fqdn string) string {
	if fqdn != "" || len(req) < 4 {
		return fqdn
	}
	var addr netip.Addr
	switch {
	case req[3] == 0x01 && len(req) >= 8:
		addr = netip.AddrFrom4([4]byte(req[4:8]))
	case req[3] == 0x04 && len(req) >= 20:
		addr = netip.AddrFrom16([16]byte(req[4:20]))
	}
	if !addr.IsValid() || addr.IsUnspecified() {
		return ""
	}
	return addr.String()
}

func readSocks5Request(r io.Reader) ([]byte, byte, string, error) {
	var header [4]byte
	if _, err := io.ReadFull(r, header[:]); err != nil {
		return nil, 0, "", err
	}
	if header[0] != 0x05 {
		return nil, 0, "", fmt.Errorf("unsupported SOCKS version: %d", header[0])
	}

	req := make([]byte, 0, 4+1+255+2)
	req = append(req, header[:]...)

	var addrPart []byte
	var destFQDN string
	switch header[3] {
	case 0x01:
		addrPart = make([]byte, 4)
		if _, err := io.ReadFull(r, addrPart); err != nil {
			return nil, 0, "", err
		}
	case 0x04:
		addrPart = make([]byte, 16)
		if _, err := io.ReadFull(r, addrPart); err != nil {
			return nil, 0, "", err
		}
	case 0x03:
		var domainLen [1]byte
		if _, err := io.ReadFull(r, domainLen[:]); err != nil {
			return nil, 0, "", err
		}
		if domainLen[0] == 0 {
			return nil, 0, "", errors.New("empty SOCKS5 domain name")
		}
		addrPart = make([]byte, 1+int(domainLen[0]))
		addrPart[0] = domainLen[0]
		if _, err := io.ReadFull(r, addrPart[1:]); err != nil {
			return nil, 0, "", err
		}
		destFQDN = string(addrPart[1:])
	default:
		return nil, 0, "", fmt.Errorf("unsupported address type: %d", header[3])
	}
	req = append(req, addrPart...)

	var port [2]byte
	if _, err := io.ReadFull(r, port[:]); err != nil {
		return nil, 0, "", err
	}
	req = append(req, port[:]...)

	return req, header[1], destFQDN, nil
}

// clientCipher is which AEAD this client asks for. Unset means the one this
// machine's processor is good at: AES where AES instructions exist, ChaCha20
// where they do not. Measured on an aarch64 router: with the instructions AES
// is 3.4 times faster than ChaCha20, without them ChaCha20 is 5.9 times faster
// than AES (plan task Ф5-5, docs/benchmarks/arm-router.md).
//
// The choice is not negotiated: it goes into the prologue MAC, the server
// accepts either and reads which one was taken. So an explicit setting only
// has to be valid, not to match anything on the far end.
func clientCipher(name string) veil.Cipher {
	if name == "" {
		return veil.PreferredCipher()
	}
	return veil.Cipher(name)
}

// memberKey decodes this client's own tunnel key, if it has one. An empty
// setting is not an error: the client then connects over the deployment's
// shared account, the way every client did before plan task Ф5-5.
func memberKey(cfg clientParams) ([]byte, error) {
	if cfg.MemberKey == "" {
		return nil, nil
	}
	key, err := base64.StdEncoding.DecodeString(cfg.MemberKey)
	if err != nil {
		return nil, fmt.Errorf("not valid base64: %w", err)
	}
	if len(key) != veil.MemberKeySize {
		return nil, fmt.Errorf("decodes to %d bytes, need %d", len(key), veil.MemberKeySize)
	}
	return key, nil
}

// obfsScheme is how this client authenticates its first frame: the hour and
// the context always, plus its own identity when it has a key of its own.
//
// With a key, the server resolves the account from the prologue and asks for
// no password - which is both cheaper and stronger than one. Without it,
// nothing changes.
func obfsScheme(cfg clientParams) veil.Scheme {
	ctx := veil.Context{Cipher: clientCipher(cfg.Cipher), NodeID: cfg.NodeID}
	key, err := memberKey(cfg)
	if err != nil || key == nil {
		// A malformed key was already refused at startup; a client that
		// reaches here without one is a client of the shared account.
		return &veil.Clocked{Context: ctx}
	}
	return &veil.Roster{
		Clocked: veil.Clocked{Context: ctx},
		Member:  veil.Member{ID: cfg.MemberID, Key: key},
	}
}
