package socks5

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/mazixs/S5Core/internal/acceptretry"
	"github.com/mazixs/S5Core/internal/quality"
	"github.com/mazixs/S5Core/internal/session"
)

const (
	Socks5Version = uint8(5)
)

// Config is used to setup and configure a Server
type Config struct {
	// AuthMethods can be provided to implement custom authentication
	// By default, "auth-less" mode is enabled.
	// For password-based auth use UserPassAuthenticator.
	AuthMethods []Authenticator

	// If provided, username/password authentication is enabled,
	// by appending a UserPassAuthenticator to AuthMethods. If not provided,
	// and AuthMethods is nil, then "auth-less" mode is enabled.
	Credentials CredentialStore

	// Resolver can be provided to do custom name resolution.
	// Defaults to DNSResolver if not provided.
	Resolver NameResolver

	// Rules is provided to enable custom logic around permitting
	// various commands. If not provided, PermitAll is used.
	Rules RuleSet

	// BindIP is the client-facing address for UDP ASSOCIATE.
	BindIP net.IP
	// EgressIP is the source address for connections and datagrams to targets.
	EgressIP net.IP

	// Logger can be used to provide a custom log target.
	// Defaults to slog.Default().
	Logger *slog.Logger

	// BytesAddIn is an optional high-performance callback to track inbound traffic metrics
	BytesAddIn func(int64)

	// BytesAddOut is an optional high-performance callback to track outbound traffic metrics
	BytesAddOut func(int64)

	// TrafficCounter resolves a username to a raw *atomic.Int64 pointer for
	// lock-free per-user traffic counting. It is called once per connection,
	// at setup, and both the TCP relay and the UDP associations count through
	// the pointer it returns.
	//
	// It is the only billing path. There used to be a second one for UDP - a
	// callback taking a username and a byte count - which meant one of the
	// two could be configured without the other, and one was: the callback
	// was invoked from the metrics code, so a deployment with no telemetry
	// billed no UDP traffic at all (F03 in
	// docs/reports/code-quality-audit-2026-09-20.md).
	TrafficCounter func(username string) *atomic.Int64

	// TunnelIdentity, when set, is asked who the transport underneath has
	// already authenticated, before any SOCKS5 method is negotiated. An
	// empty answer means the transport does not know, which is the case for
	// the plain listener and for a tunnel whose client has no key of its
	// own.
	//
	// A name from here outranks a password: the obfuscation layer checked a
	// MAC under that member's own key before the first frame was decrypted
	// (plan task Ф5-5), which is a stronger statement than a password, and
	// it costs the connection nothing. When it answers, the server offers
	// no-auth and uses the name it was given for quotas and accounting -
	// so Argon2id is left for the control panel, off the connection path
	// entirely.
	TunnelIdentity func(conn net.Conn) string
	// TunnelAccount binds the transport's local member reference to the
	// account incarnation it authenticated. Nil retains the legacy name API.
	TunnelAccount func(reference string) *SessionAccount

	// SessionStatus, when set, is asked whether an authenticated session may
	// continue, and if not, why. It is consulted on the traffic-flush
	// boundary the relay already has - every 64 KiB - and an answer other
	// than SessionAllowed ends the session: at once, or through a drain when
	// the connection's session grants one (plan task Ф6-1).
	//
	// Without it, quotas and expiry dates are checked once, at login: a
	// session that begins one byte under its limit runs to whatever size the
	// client wants. The account's own file then says it is out of quota while
	// it is still transferring.
	SessionStatus func(username string) SessionStatus

	// OnUDPTunnel, when set, is given the client's connection once it
	// becomes a UDP-over-TCP tunnel (0x83 or 0x84), before the reply that opens it.
	// From then on the connection carries the datagrams of a game or a call
	// rather than a transfer, and the socket under it may want to retransmit
	// sooner (internal/tcptune). This package does not know what the
	// connection is made of, so it only says when.
	OnUDPTunnel func(conn net.Conn)
	// ObservePeer receives the TCP peer once, after the configured
	// authentication and request parsing, before destination checks.
	ObservePeer func(context.Context, netip.Addr)
	// ShortUDPQueue reports whether both peers selected a short reply queue.
	ShortUDPQueue func(net.Conn) bool
	// OnAssociationEnd, when set, hears of every UDP association that
	// opened, once, when it ends: its kind (AssociationPlain,
	// AssociationTunnel, AssociationNative) and how it ended (EndedBy...).
	// A game that loses its association in the middle of a match is the
	// one that ended otherwise than by its client.
	OnAssociationEnd func(kind, reason string)
	// OnConnEnd, when set, is given the record of every connection once, after
	// the connection is closed and everything it started has returned. Nil
	// skips the bookkeeping altogether.
	OnConnEnd func(conn net.Conn, end *ConnEnd)
	// WatchRelay starts live measurements after successful authentication.
	WatchRelay func(net.Conn, *ConnEnd, quality.Link) func()
	// NativeUDP opens an authenticated datagram path supplied by the server
	// layer. The SOCKS5 codec does not know the wire transport or its keys.
	// No association and no error means the connection has no native path:
	// the reply carries port 0, and the association goes by 0x83 on the
	// same connection. Nil NativeUDP answers 0x84 with command not supported.
	NativeUDP func(net.Conn) (NativeAssociation, error)
	// NativeCounters, when set, counts where the datagrams of native
	// associations go.
	NativeCounters *NativeCounters
	// OnUDPDrop counts discarded datagrams using the closed UDPDropReasons set.
	OnUDPDrop        func(reason string)
	UDPRelayCounters *UDPRelayCounters
	// UDPDiagnosticsInterval enables temporary Debug reports without addresses.
	// Zero disables reporting; positive intervals must be at least one second.
	UDPDiagnosticsInterval time.Duration
	OnUDPReport            func(net.Conn, UDPRelaySnapshot, UDPRelaySnapshot)

	// DenyPrivateDest refuses a destination that is the server's own machine
	// or the network behind it (see privateDestination), by whatever name or
	// address the client asked: the check is made on the address that is
	// dialled, after the name is resolved, for CONNECT and for every datagram
	// of the UDP commands. The zero value allows everything, as before.
	DenyPrivateDest bool

	// Optional function for dialing out
	Dial func(ctx context.Context, network, addr string) (net.Conn, error)

	// ObservePhase, when set, receives the duration of each finished
	// connection phase. See phase.go: this package measures, the caller
	// decides what a metric is.
	ObservePhase PhaseObserver

	// CountPhase, when set, tracks how many connections are currently in each
	// phase.
	CountPhase PhaseCounter

	// ObserveHalfClose, when set, is called with the outcome of every
	// half-close attempt towards a destination.
	ObserveHalfClose HalfCloseObserver
}

// ErrNativePathGone is what NativeAssociation.Send returns, alone or wrapped,
// when the native path can carry no more answers: the association is closed
// or has no client address yet.
var ErrNativePathGone = errors.New("socks: native UDP path is gone")

// ErrNativePayloadTooLarge sends one oversized answer by TCP without
// withdrawing a still-working native path.
var ErrNativePayloadTooLarge = errors.New("socks: native payload exceeds current limit")

type NativeAssociation interface {
	Port() int
	MaxPayload() int
	// Receive waits for the next datagram of the client and hands it to
	// datagram, valid only until datagram returns: its buffer is reused. A
	// probe of a client that hears the server natively calls heard instead.
	// Both get the client's counter of what they hear of, the highest one
	// where several heard probes came at once: it orders them against the
	// client's loss signals (docs/veil-spec.md, 10.6).
	Receive(ctx context.Context, datagram func(counter uint64, data []byte), heard func(counter uint64)) bool
	// Send writes one answer native. A failed answer goes by the control
	// connection instead. ErrNativePathGone also moves the answers after it
	// there, until the client's next native datagram or heard probe; any
	// ErrNativePayloadTooLarge means a concurrent size change, and any
	// other error is about this datagram alone (a full socket buffer, one
	// failed write), and the next answer goes native again: an application
	// that only listens sends nothing that would bring it back.
	Send([]byte) error
	// Resync takes the client's word for the counter of its next native
	// datagram, which the empty frame carries: past a window of datagrams
	// lost in a row the server would recognise none again. Next is the
	// counter of the server's next one, which the answer to that frame
	// carries for the same reason (docs/veil-spec.md, 10.6).
	Resync(next uint64)
	Next() uint64
	// Loss is what the native path did to the client's datagrams by their
	// counters: lost never came, late came after a later one
	// (docs/veil-spec.md, 10.6). After Close it is final.
	Loss() (lost, late uint64)
	Close()
}

// Server is responsible for accepting connections and handling
// the details of the SOCKS5 protocol
type Server struct {
	config      *Config
	authMethods map[uint8]Authenticator
	dialHistory *dialHistory
	own         *ownAddresses
}

// New creates a new Server and potentially returns an error
func New(conf *Config) (*Server, error) {
	if err := ValidateUDPDiagnosticsInterval(conf.UDPDiagnosticsInterval); err != nil {
		return nil, err
	}
	// Ensure we have at least one authentication method enabled
	if len(conf.AuthMethods) == 0 {
		if conf.Credentials != nil {
			conf.AuthMethods = []Authenticator{&UserPassAuthenticator{Credentials: conf.Credentials}}
		} else {
			conf.AuthMethods = []Authenticator{&NoAuthAuthenticator{}}
		}
	}

	// Ensure we have a DNS resolver
	if conf.Resolver == nil {
		conf.Resolver = DNSResolver{}
	}

	// Ensure we have a rule set
	if conf.Rules == nil {
		conf.Rules = PermitAll()
	}

	// Ensure we have a log target
	if conf.Logger == nil {
		conf.Logger = slog.Default()
	}

	server := &Server{
		config:      conf,
		dialHistory: newDialHistory(),
		own:         newOwnAddresses(),
	}

	server.authMethods = make(map[uint8]Authenticator)

	for _, a := range conf.AuthMethods {
		server.authMethods[a.GetCode()] = a
	}

	return server, nil
}

// handshakeBufferSize holds a whole SOCKS5 handshake: a 257-byte greeting, a
// 513-byte username/password exchange and a 262-byte request, plus room to
// spare. A client that sends them in one piece is then read in one syscall
// instead of eleven (plan task Ф6-5).
//
// The relay reads through the same buffer afterwards and pays nothing for it:
// bufio.Reader reads straight into the caller's slice when its own buffer is
// empty and the caller's is larger, which the relay's 32 KiB always is.
const handshakeBufferSize = 1088

// ServeContext is used to serve connections from a listener with the given context.
func (s *Server) ServeContext(ctx context.Context, l net.Listener) error {
	live := newConnSet()

	// A cancelled context has to reach the connections, not only the
	// listener. Closing the listener stops new connections and does nothing
	// to the established ones: their handlers sit in io.Copy, and the process
	// either hangs waiting for them or exits with them still running, which
	// is the same leak seen from two sides.
	stopped := make(chan struct{})
	defer close(stopped)
	go func() {
		select {
		case <-ctx.Done():
			live.closeAll()
		case <-stopped:
		}
	}()

	var handlers sync.WaitGroup
	// ServeContext does not return until its handlers have: a caller that
	// gets a return value is entitled to assume the work has stopped.
	defer handlers.Wait()

	// How long the loop waits before trying a failure again, doubled on each
	// consecutive failure and reset by the first success.
	retryIn := time.Duration(0)

	for {
		conn, err := l.Accept()
		if err != nil {
			if acceptretry.Recoverable(err) {
				retryIn = acceptretry.Next(retryIn)
				s.config.Logger.Warn("accept failed, listener stays up",
					"error", err, "retry_in", retryIn)
				timer := time.NewTimer(retryIn)
				select {
				case <-timer.C:
					continue
				case <-ctx.Done():
					timer.Stop()
				}
			}
			// The listener is finished, so the connections it produced are
			// finished too. Sessions here can be hours long; waiting for them
			// to end on their own is not shutting down.
			live.closeAll()
			select {
			case <-ctx.Done():
				return ctx.Err()
			default:
				return err
			}
		}
		retryIn = 0

		if !live.add(conn) {
			// Shutdown started while this connection was in the accept queue.
			_ = conn.Close()
			continue
		}

		handlers.Add(1)
		go func(c net.Conn) {
			defer handlers.Done()
			defer live.remove(c)
			defer func() {
				if r := recover(); r != nil {
					s.config.Logger.Error("panic in socks5 handler", "recover", r)
				}
			}()
			_ = s.ServeConnContext(ctx, c)
		}(conn)
	}
}

// connSet holds the connections a listener is currently serving, so that
// shutdown can reach them.
type connSet struct {
	mu      sync.Mutex
	closed  bool
	members map[net.Conn]struct{}
}

func newConnSet() *connSet {
	return &connSet{members: make(map[net.Conn]struct{})}
}

// add registers a connection and reports whether the set is still open. A
// false answer means shutdown has already run, and the caller owns the close.
func (s *connSet) add(c net.Conn) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return false
	}
	s.members[c] = struct{}{}
	return true
}

func (s *connSet) remove(c net.Conn) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.members, c)
}

// closeAll closes every live connection and marks the set closed, so a
// connection accepted after this point is not left behind.
func (s *connSet) closeAll() {
	s.mu.Lock()
	s.closed = true
	members := s.members
	s.members = make(map[net.Conn]struct{})
	s.mu.Unlock()

	for c := range members {
		_ = c.Close()
	}
}

// ServeConnContext is used to serve a single connection with the given context.
func (s *Server) ServeConnContext(ctx context.Context, conn net.Conn) (err error) {
	// Deferred first, so it runs last: after the close below and after the
	// failure has its stage.
	var end *ConnEnd
	if s.config.OnConnEnd != nil {
		end = &ConnEnd{Started: time.Now()}
		defer func() {
			r := recover()
			if r != nil {
				end.Result = ResultError
			}
			end.finish(err)
			s.config.OnConnEnd(conn, end)
			if r != nil {
				panic(r)
			}
		}()
	}
	defer func() { _ = conn.Close() }()

	// An association ends when the client closes its connection, and that is
	// how a healthy one ends: it is not a failed session (docs/plan/draft.md,
	// Ч-17).
	var association bool
	// A peer that never sends the version byte is a probe or an unused spare,
	// not a session: its phases leave the gauge but record no duration, the
	// same rule the journal follows with ConnEnd.Spoke.
	var spoke bool
	sessionPhase := s.startPhase(PhaseSession)
	defer func() {
		if !spoke {
			sessionPhase.abandon()
		}
		sessionPhase.end(err == nil || association && associationEnd(err) == EndedByClient)
	}()

	handshake := s.startPhase(PhaseHandshake)
	defer func() {
		if !spoke {
			handshake.abandon()
		}
		handshake.end(false)
	}()

	// The connection's state machine, if the listener pipeline gave it one.
	// It is closed by the transport wrapper that owns it, on Close above.
	sess := session.Of(conn)
	started := time.Now()
	stage := "greeting"
	defer func() {
		if err == nil {
			return
		}
		err = connFailure(stage, "handle", err)
		var failure *ConnError
		if errors.As(err, &failure) {
			// No raw error: net.OpError may contain the client address.
			s.config.Logger.Debug("SOCKS5 connection failed",
				"stage", failure.Stage, "operation", failure.Op, "kind", failure.Kind,
				"transport", sess.Transport(), "protocol_state", sess.Protocol().String(),
				"handshake_budget", sess.SLA().Handshake, "elapsed", time.Since(started),
				"protocol_reason", protocolReason(err),
				"causes", failureCodes(err))
		}
	}()

	// The handshake is read through a buffer, not field by field off the
	// socket (plan task Ф6-5). A SOCKS5 handshake is a dozen fields of one
	// and two bytes, and reading each of them where it is used cost a read
	// per field - eleven syscalls before the first byte of payload. A client
	// that sends the handshake in one piece, which ours does, now costs one.
	//
	// The buffer outlives the handshake: whatever it read past the request -
	// a pipelining client's first bytes of payload - is handed to the relay
	// as Request.bufConn, so nothing that arrived early is lost.
	// One buffer per connection, and no pool. A pool was tried and is wrong
	// here: this function returns as soon as the context is cancelled, while
	// the relay goroutines are still reading through this buffer, so putting
	// it back would hand a live reader to the next connection. The race
	// detector says so, and a buffer of a kilobyte per connection is a poor
	// reason to invent a lifetime this code does not have.
	br := bufio.NewReaderSize(conn, handshakeBufferSize)

	// Read the version byte
	var version [1]byte
	if _, err := io.ReadFull(br, version[:]); err != nil {
		return connFailure("greeting", "version_read", err)
	}
	// The first byte is in: a peer that speaks. Everything up to the reply
	// to the request is the handshake.
	sess.Enter(session.Handshake)
	spoke = true
	if end != nil {
		end.Spoke = true
	}

	// Ensure we are compatible
	if version[0] != Socks5Version {
		return protocolFailure("greeting", "version_read", fmt.Errorf("unsupported SOCKS version: %v", version))
	}

	// Authenticate the connection. The handshake phase ends where credentials
	// start being read, so that password hashing is attributed to auth.
	stage = "auth"
	authContext, err := s.authenticate(conn, br, sourceOf(conn), s.tunnelIdentity(conn), handshake)
	if err != nil {
		return connFailure("auth", "exchange", err)
	}
	end.authenticated(authContext)

	stage = "request"
	request, err := NewRequest(br)
	if err != nil {
		if errors.Is(err, errEmptyDomain) {
			if replyErr := sendReply(conn, ruleFailure, nil); replyErr != nil {
				return errors.Join(err, connFailure("request", "reply_write", replyErr))
			}
		}
		if errors.Is(err, errUnrecognizedAddrType) {
			if replyErr := sendReply(conn, addrTypeNotSupported, nil); replyErr != nil {
				return errors.Join(err, connFailure("request", "reply_write", replyErr))
			}
		}
		return fmt.Errorf("failed to read destination address: %w", err)
	}
	request.AuthContext = authContext
	request.session = sess
	request.end = end
	association = isAssociation(request.Command)
	if end != nil {
		end.Command = commandName(request.Command)
		end.DstName = request.DestAddr != nil && request.DestAddr.FQDN != ""
	}
	if client, ok := conn.RemoteAddr().(*net.TCPAddr); ok {
		request.RemoteAddr = &AddrSpec{IP: client.IP, Port: client.Port}
		if s.config.ObservePeer != nil {
			s.config.ObservePeer(ctx, client.AddrPort().Addr())
		}
	}

	// Process the client request
	if err := s.handleRequest(ctx, request, conn); err != nil {
		return connFailure("request", "handle", err)
	}

	return nil
}
