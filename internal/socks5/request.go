package socks5

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/mazixs/S5Core/internal/diagnostics"
	"github.com/mazixs/S5Core/internal/quality"
	"github.com/mazixs/S5Core/internal/relay"
	"github.com/mazixs/S5Core/internal/session"
)

const (
	ConnectCommand   = uint8(1)
	BindCommand      = uint8(2)
	AssociateCommand = uint8(3)
	UDPTunnelCommand = uint8(0x83) // Custom custom command for UDP-over-TCP tunneling
	UDPNativeCommand = uint8(0x84) // Native datagrams with the same TCP fallback
	ipv4Address      = uint8(1)
	fqdnAddress      = uint8(3)
	ipv6Address      = uint8(4)
)

const (
	successReply uint8 = iota
	serverFailure
	ruleFailure
	networkUnreachable
	hostUnreachable
	connectionRefused
	ttlExpired
	commandNotSupported
	addrTypeNotSupported
)

var (
	errUnrecognizedAddrType = fmt.Errorf("unrecognized address type")
	errEmptyDomain          = errors.New("empty SOCKS5 domain name")
)

// AddrSpec is used to return the target AddrSpec
// which may be specified as IPv4, IPv6, or a FQDN
type AddrSpec struct {
	FQDN string
	IP   net.IP
	Port int
}

func (a *AddrSpec) String() string {
	if a.FQDN != "" {
		return fmt.Sprintf("%s (%s):%d", a.FQDN, a.IP, a.Port)
	}
	return fmt.Sprintf("%s:%d", a.IP, a.Port)
}

// Address returns a string suitable to dial; prefer returning IP-based
// address, fallback to FQDN
func (a AddrSpec) Address() string {
	if len(a.IP) != 0 {
		return net.JoinHostPort(a.IP.String(), strconv.Itoa(a.Port))
	}
	return net.JoinHostPort(a.FQDN, strconv.Itoa(a.Port))
}

// A Request represents request received by a server
type Request struct {
	// Requested command
	Command uint8
	// AuthContext provided during negotiation
	AuthContext *AuthContext
	// AddrSpec of the the network that sent the request
	RemoteAddr *AddrSpec
	// AddrSpec of the desired destination
	DestAddr *AddrSpec
	// Datagram marks a request that is not a connection setup but one
	// datagram of an established UDP association, put to the rules on its
	// own. DestAddr is then the destination that datagram names, which is
	// the only place a UDP destination appears at all: the address in the
	// ASSOCIATE request that set the association up describes the client
	// side of it and says nothing about where the client will send.
	//
	// A RuleSet that only looks at Command sees no difference and needs
	// none. One that looks at DestAddr has to know which of the two
	// questions it is being asked, or it ends up matching a destination
	// pattern against the client's own address (F02 in
	// docs/reports/code-quality-audit-2026-09-20.md).
	Datagram bool
	// attemptDeadline is when reaching the destination has to have happened.
	// Resolving the name and dialing share it, because the client is waiting
	// for the same reply throughout both, and it is zero when the session has
	// no dial budget.
	attemptDeadline time.Time
	dialCandidates  []dialCandidate
	bufConn         io.Reader
	// session is the connection's state machine (plan task Ф6-1), nil when
	// the connection did not come through a listener pipeline. Every method
	// on a nil session is a no-op, so the handlers below do not check.
	session *session.Session
	// end is the connection's record for Config.OnConnEnd, nil without one.
	end *ConnEnd
}

// conn is what answering a request needs: somewhere to write the reply and
// the address it came from. It is deliberately narrower than net.Conn, so a
// handler can be driven from a buffer in a test.
type conn interface {
	Write([]byte) (int, error)
	RemoteAddr() net.Addr
}

// socketOf hands back the client's socket. The UDP paths need one: an
// association outlives the request that opened it, holds the client's TCP
// connection as its lifetime marker, and takes that connection's local
// address and its deadlines.
//
// They used to assert it three times without checking, which turns a caller
// that passes anything else - a test double, the next wrapper somebody adds
// - into a panic in the middle of an association rather than an error at its
// start. The CONNECT path, which wants a socket only if there is one, keeps
// asking with a comma-ok of its own.
func socketOf(c conn) (net.Conn, error) {
	nc, ok := c.(net.Conn)
	if !ok {
		return nil, fmt.Errorf("socks: a UDP association needs the client's socket, got %T", c)
	}
	return nc, nil
}

// NewRequest creates a new Request from the tcp connection
func NewRequest(conn io.Reader) (*Request, error) {
	// Read the version byte
	var header [3]byte
	if _, err := io.ReadFull(conn, header[:]); err != nil {
		return nil, connFailure("request", "header_read", err)
	}

	// Ensure we are compatible
	if header[0] != Socks5Version {
		return nil, protocolFailure("request", "header_read", fmt.Errorf("unsupported command version: %v", header[0]))
	}

	// Read in the destination address
	dest, err := readAddrSpec(conn)
	if err != nil {
		if errors.Is(err, errUnrecognizedAddrType) || errors.Is(err, errEmptyDomain) {
			return nil, protocolFailure("request", "address_read", err)
		}
		return nil, connFailure("request", "address_read", err)
	}

	request := &Request{
		Command:  header[1],
		DestAddr: dest,
		bufConn:  conn,
	}

	return request, nil
}

// handleRequest is used for request processing after authentication
func (s *Server) handleRequest(ctx context.Context, req *Request, conn conn) error {
	if req.AuthContext != nil && req.AuthContext.Account != nil && req.AuthContext.Account.Status() != SessionAllowed {
		if err := sendReply(conn, ruleFailure, nil); err != nil {
			return errors.Join(ErrSessionNotAllowed, err)
		}
		return ErrSessionNotAllowed
	}
	// The rules are checked before the name is resolved. They used to be
	// checked inside each command handler, after Resolve had already run, so a
	// forbidden destination was still looked up: the DNS query went out, the
	// resolver logged it, and an observer watching the server learned what the
	// client had asked for. A destination that is not allowed should leave no
	// trace outside this process.
	ctx, allowed := s.config.Rules.Allow(ctx, req)
	if !allowed {
		failure := &ConnError{Stage: "request", Op: "rules", Kind: FailurePolicy, Err: errors.New("destination blocked by rules")}
		if err := sendReply(conn, ruleFailure, nil); err != nil {
			return errors.Join(failure, connFailure("request", "reply_write", err))
		}
		return failure
	}

	// A CONNECT is dialing from here on: resolving the name is the first
	// step of reaching the destination, and a client waiting for the reply
	// is waiting for this too. The other commands have nothing to dial.
	if req.Command == ConnectCommand {
		req.session.Enter(session.Dialing)
	}

	// Reaching the destination gets one budget, and looking the name up is
	// the first part of reaching it. The lookup used to run on the
	// connection's own context, which has no deadline of its own: a resolver
	// that never answered held the handler past every timeout the session
	// has, while the client sat waiting for a reply nobody was working on
	// (audit finding F12). The dial below now starts from what the lookup
	// left of the same budget.
	resolveCtx := ctx
	if budget := req.session.SLA().Dial; budget > 0 {
		req.attemptDeadline = time.Now().Add(budget)
		var cancelAttempt context.CancelFunc
		resolveCtx, cancelAttempt = context.WithDeadline(ctx, req.attemptDeadline)
		defer cancelAttempt()
	}

	// Resolve the address if we have a FQDN
	dest := req.DestAddr
	if dest.FQDN != "" {
		dnsPhase := s.startPhase(PhaseDNS)
		var ctx_ context.Context
		var addr net.IP
		var ips []net.IP
		var err error
		if multi, ok := s.config.Resolver.(MultiNameResolver); ok && req.Command == ConnectCommand {
			ctx_, ips, err = multi.ResolveAll(resolveCtx, dest.FQDN)
			if err == nil {
				ips = interleaveIPs(ips)
			}
			if err == nil && len(ips) == 0 {
				err = errors.New("resolver returned no addresses")
			}
			if err == nil {
				addr = ips[0]
			}
		} else {
			ctx_, addr, err = s.config.Resolver.Resolve(resolveCtx, dest.FQDN)
		}
		dnsPhase.end(err == nil)
		if err != nil {
			failure := connFailure("dial", "resolve", err)
			if replyErr := sendReply(conn, hostUnreachable, nil); replyErr != nil {
				return errors.Join(failure, connFailure("request", "reply_write", replyErr))
			}
			return failure
		}
		// A resolver may hand back a context carrying values the rest of the
		// request should see - that is what the interface returns one for.
		// What it must not hand back is the lookup's deadline: everything
		// after this, the relay included, lives as long as the connection
		// does. keepValues takes the one and leaves the other.
		ctx = keepValues(ctx, ctx_)
		dest.IP = addr
		if len(ips) > 0 {
			for _, ip := range ips {
				candidateAddr := *dest
				candidateAddr.IP = append(net.IP(nil), ip...)
				numericAddr := candidateAddr.Address()
				candidateReq := *req
				candidateReq.DestAddr = &candidateAddr
				candidateCtx, allowed := s.config.Rules.Allow(ctx, &candidateReq)
				if allowed {
					req.dialCandidates = append(req.dialCandidates, dialCandidate{ctx: keepValues(ctx, candidateCtx), addr: numericAddr})
				}
			}
			if len(req.dialCandidates) == 0 {
				failure := &ConnError{Stage: "request", Op: "rules", Kind: FailurePolicy, Err: errors.New("resolved addresses blocked by rules")}
				if err := sendReply(conn, ruleFailure, nil); err != nil {
					return errors.Join(failure, connFailure("request", "reply_write", err))
				}
				return failure
			}
		}
	}

	if req.Command == ConnectCommand && s.config.DenyPrivateDest && !s.leavePublicDestinations(req) {
		failure := &ConnError{Stage: "request", Op: "private_dest", Kind: FailurePolicy, Err: errors.New("destination is the server's own network")}
		if err := sendReply(conn, ruleFailure, nil); err != nil {
			return errors.Join(failure, connFailure("request", "reply_write", err))
		}
		return failure
	}

	// Switch on the command
	switch req.Command {
	case ConnectCommand:
		return s.handleConnect(ctx, conn, req)
	case BindCommand:
		return s.handleBind(ctx, conn, req)
	case AssociateCommand:
		return s.handleAssociate(ctx, conn, req)
	case UDPTunnelCommand, UDPNativeCommand:
		return s.handleUDPTcpmux(ctx, conn, req)
	default:
		failure := protocolFailure("request", "command", fmt.Errorf("unsupported command: %v", req.Command))
		if err := sendReply(conn, commandNotSupported, nil); err != nil {
			return errors.Join(failure, connFailure("request", "reply_write", err))
		}
		return failure
	}
}

// leavePublicDestinations drops the private addresses a CONNECT would dial and
// reports whether any is left. A name may resolve to a private address and a
// public one: the public one is dialled, and the request is refused only when
// nothing else remains. An address that cannot be read is not public.
func (s *Server) leavePublicDestinations(req *Request) bool {
	if len(req.dialCandidates) == 0 {
		ip, ok := netip.AddrFromSlice(req.DestAddr.IP)
		return ok && !s.deniedDestination(ip)
	}
	kept := req.dialCandidates[:0]
	for _, c := range req.dialCandidates {
		if ap, err := netip.ParseAddrPort(c.addr); err == nil && !s.deniedDestination(ap.Addr()) {
			kept = append(kept, c)
		}
	}
	req.dialCandidates = kept
	return len(kept) > 0
}

// handleConnect dials the destination, answers the client and relays until
// both halves end.
func (s *Server) handleConnect(ctx context.Context, conn conn, req *Request) error {
	// The rules have already been applied in handleRequest, before the name
	// was resolved.

	// One attempt gets the session's dial budget. Without it the attempt
	// runs on the operating system's own timeout, which is over two minutes
	// on Linux - and every one of those minutes the client sits waiting for
	// its reply, which is the picture the bug report drew.
	//
	// The deadline is the one handleRequest set before resolving the name,
	// not a fresh budget: a slow lookup and a slow dial are the same wait
	// seen by the client, and giving each the full budget doubled it.
	dialCtx := ctx
	if !req.attemptDeadline.IsZero() {
		var cancelDial context.CancelFunc
		dialCtx, cancelDial = context.WithDeadline(ctx, req.attemptDeadline)
		defer cancelDial()
	}
	target, err := s.dialTarget(ctx, dialCtx, req)
	if err != nil {
		failure := connFailure("dial", "connect", err)
		if replyErr := sendReply(conn, dialFailureReply(err), nil); replyErr != nil {
			return errors.Join(failure, connFailure("request", "reply_write", replyErr))
		}
		return failure
	}
	// The destination side of the relay, recorded beside the client's socket
	// when the latency recorder selected that one.
	if nc, ok := conn.(net.Conn); ok {
		target = diagnostics.ObserveRelated(nc, target, "target")
	}
	defer func() {
		_ = target.Close()
	}()

	// Send success
	local, ok := target.LocalAddr().(*net.TCPAddr)
	if !ok {
		local = &net.TCPAddr{IP: net.IPv4zero, Port: 0}
	}
	bind := AddrSpec{IP: local.IP, Port: local.Port}
	if err := sendReply(conn, successReply, &bind); err != nil {
		return connFailure("request", "reply_write", err)
	}

	if nc, ok := conn.(net.Conn); ok && s.config.WatchRelay != nil && req.end != nil {
		defer s.config.WatchRelay(nc, req.end, quality.Link{Leg: "tunnel_tcp", TCP: nc})()
		defer s.config.WatchRelay(nc, req.end, quality.Link{Leg: "target_tcp", TCP: target})()
	}
	return s.relayConnect(ctx, conn, req, target)
}

// dialTarget connects to the request's addresses under dialCtx and writes the
// attempts into the connection's end record.
func (s *Server) dialTarget(ctx, dialCtx context.Context, req *Request) (net.Conn, error) {
	dial := s.config.Dial
	if dial == nil {
		dialer := &net.Dialer{}
		if ip := s.config.EgressIP; ip != nil {
			dialer.LocalAddr = &net.TCPAddr{IP: ip}
		}
		dial = dialer.DialContext
	}
	dialPhase := s.startPhase(PhaseDial)
	candidates := req.dialCandidates
	if len(candidates) == 0 {
		candidates = []dialCandidate{{ctx: ctx, addr: req.DestAddr.Address()}}
	}
	var dials *dialRecorder
	if req.end != nil {
		dials = new(dialRecorder)
		dial = dials.wrap(dial)
	}
	dialStart := time.Now()
	target, err := dialResolved(dialCtx, dial, s.timedByHistory(candidates))
	dialPhase.end(err == nil)
	if dials != nil {
		dials.settle(req.end, target, candidates[0].addr, time.Since(dialStart))
	}
	return target, err
}

// relayConnect copies both ways between the client and the connected
// destination until both halves end, and returns why the relay ended.
func (s *Server) relayConnect(ctx context.Context, conn conn, req *Request, target net.Conn) error {
	sess := req.session

	// The handshake is over. From here the connection is a relay: the
	// transport asks the session for its deadlines, and the relay idle
	// timeout replaces the handshake budget.
	sess.Enter(session.Relay)
	targetBudget := &relayTarget{Conn: target, session: sess}
	defer targetBudget.stopGuard()
	target = targetBudget

	// The wait for the destination's first byte starts once the client has its
	// success reply: from here on, any delay is the destination's or ours.
	var targetSrc io.Reader = target
	if fb := s.startPhase(PhaseFirstByte); fb != nil || req.end != nil {
		targetSrc = &firstByteReader{Reader: target, timer: fb, end: req.end, since: time.Now()}
		defer fb.end(false)
	}

	// Only the destination side is observed here. The client side is closed
	// through the transport stack, which is the only place that knows whether
	// the client arrived over plain TCP, obfs or a WebSocket - and that
	// difference is exactly what is worth counting.
	var targetWriteOnce sync.Once
	closeTargetWrite := func() {
		// Revocation can add an earlier deadline after the client sent FIN.
		targetBudget.boundRemainingRead()
		targetWriteOnce.Do(func() {
			relay.HalfClose(target, s.halfCloseObserver())
		})
	}

	toDestination, toClient := s.connectHalves(conn, req, target, targetSrc, closeTargetWrite)
	// A half passes its end on before it reports it, and the end it passes on
	// can end the other half, whose report then arrives first. Each half marks
	// itself as it ends, before the pass-on: closedBy is named after the half
	// that marked first, not after the first report.
	var endedFirst atomic.Pointer[relay.Half]
	for _, h := range []*relay.Half{toDestination, toClient} {
		closeDst, abortDst := h.CloseDst, h.AbortDst
		h.CloseDst = func() { endedFirst.CompareAndSwap(nil, h); closeDst() }
		h.AbortDst = func() { endedFirst.CompareAndSwap(nil, h); abortDst() }
	}
	// A silent or slow stream must observe account revocation without waiting
	// for the 64 KiB billing boundary. The same exhaustion hook starts grace.
	var accountTick <-chan time.Time
	if toClient.Status != nil {
		ticker := time.NewTicker(time.Second)
		defer ticker.Stop()
		accountTick = ticker.C
	}

	results := make(chan relay.Result, 2)
	go func() { results <- relay.Result{ToDestination: true, Err: toDestination.Run()} }()
	go func() { results <- relay.Result{Err: toClient.Run()} }()

	torn := false
	shutdown := ctx.Done()
	closeBoth := func(abortTarget bool) {
		if torn {
			return
		}
		torn = true
		// Local teardown must still collect the first half's result. Its
		// FIN can trigger a reset whose report arrives before the FIN's.
		shutdown = nil
		// Force-close connections to unblock the other goroutine
		if abortTarget {
			relay.Abort(targetBudget.Conn)
		} else {
			_ = target.Close()
		}
		if nc, ok := conn.(net.Conn); ok {
			_ = nc.Close()
		}
	}

	// Wait for both halves. A half that ends cleanly - its source sent EOF -
	// leaves the other running: that is the half-closed state, and it is how
	// a destination gets to finish its answer after the client is done
	// asking. A half that fails takes the other down with it.
	var firstErr error
	closedBy := ""
	for pending := 2; pending > 0; {
		select {
		case <-accountTick:
			if st := toClient.Status(); st != SessionAllowed {
				accountTick = nil
				toClient.Exhaust(st)
				if firstErr == nil {
					firstErr = ErrSessionNotAllowed
				}
				if !sess.InGrace() {
					closeBoth(false)
				}
			}
		case r := <-results:
			pending--
			if closedBy == "" && (endedFirst.Load() == toDestination) == r.ToDestination {
				closedBy = relayClosedBy(r, sess.InGrace(), false)
				if closedBy == ClosedByReset && req.end != nil {
					req.end.Reset = describeReset(r)
				}
			}
			switch {
			case sess.InGrace():
				// The account ended the session and the drain is running.
				// The half towards the destination is expected to end - its
				// side of the destination is closed - and the end of the
				// drain is the end of the session.
				if firstErr == nil {
					firstErr = ErrSessionNotAllowed
				}
				if !r.ToDestination {
					closeBoth(false)
				}
			case r.Err != nil:
				if firstErr == nil {
					firstErr = r.Err
				}
				if nc, ok := conn.(net.Conn); ok {
					relay.Abort(nc)
				}
				// A backend reading a request to EOF must not accept a
				// truncated upload, even after its own clean half-close.
				closeBoth(r.ToDestination && interruptedRead(r.Err))
			case torn:
				// Both sides and the session are already closed: a half that
				// ends cleanly now saw the teardown, not a half-close.
			default:
				sess.Enter(session.HalfClosed)
			}
		case <-shutdown:
			// The relay was ended by the context rather than by either peer:
			// the server is stopping, or the caller gave up. Both sides are
			// closed so the halves stop copying, and then they are waited
			// for.
			//
			// This branch used to be empty, which meant returning while both
			// halves were still running. The destination stayed open until
			// the deferred close ran - and the halves kept copying through a
			// connection the caller was closing, so a shutdown raced every
			// live relay instead of ending it.
			if firstErr == nil {
				firstErr = ctx.Err()
			}
			if closedBy == "" {
				closedBy = ClosedByShutdown
			}
			closeBoth(false)
			for ; pending > 0; pending-- {
				<-results
			}
		}
	}
	if e := req.end; e != nil {
		e.ClosedBy = closedBy
		e.Up, e.Down = toDestination.Copied, toClient.Copied
	}
	return connFailure("relay", "copy", firstErr)
}

// connectHalves builds the two directions of a CONNECT relay with the
// account's counter, quota check and drain.
func (s *Server) connectHalves(conn conn, req *Request, target net.Conn, targetSrc io.Reader,
	closeTargetWrite func()) (toDestination, toClient *relay.Half) {
	sess := req.session
	closeClientWrite := func() { relay.HalfClose(conn, nil) }

	// Resolved once per connection: the relay asks a closure, not the store.
	counter, status := s.accountFor(req)

	// exhaust is the one place the account region reaches the protocol
	// region. The account can no longer transfer; whether the relay ends
	// here or drains depends on the session's grace budget. During a drain
	// the destination is told that no more requests come and gets until the
	// end of the grace to answer the ones it has, nothing more goes towards
	// it, and what it sends still reaches the client. Without a grace budget
	// - or without a session, as in tests and SDK use - both halves end at
	// once, which is the historical behaviour.
	//
	// It answers whether the calling half keeps copying: only the half
	// towards the client does, and only during a drain.
	exhaust := func(toClient bool) func(SessionStatus) bool {
		return func(st SessionStatus) bool {
			if sess.Exhaust(st.AccountState()) && sess.InGrace() {
				closeTargetWrite()
			}
			return toClient && sess.InGrace()
		}
	}

	toDestination = &relay.Half{
		Dst: target, Src: req.bufConn,
		Counter: counter, Status: status, Exhaust: exhaust(false),
		BytesAdd: s.config.BytesAddIn,
		CloseDst: closeTargetWrite,
		// The coordinator receives the original error before closing both
		// sockets. Closing here could let the resulting net.ErrClosed win
		// the race and erase a destination timeout from the journal.
		AbortDst: func() {},
	}
	toClient = &relay.Half{
		Dst: conn, Src: targetSrc,
		Counter: counter, Status: status, Exhaust: exhaust(true),
		BytesAdd: s.config.BytesAddOut,
		CloseDst: closeClientWrite,
		AbortDst: func() {},
	}
	return toDestination, toClient
}

// timedByHistory gives every address its own history: when its first backup
// opens, and where a clean connect time is recorded.
func (s *Server) timedByHistory(candidates []dialCandidate) []dialCandidate {
	if s.dialHistory == nil {
		return candidates
	}
	timed := make([]dialCandidate, len(candidates))
	for i, c := range candidates {
		c.firstBackup = s.dialHistory.firstBackup(c.addr)
		addr := c.addr
		c.onConnect = func(d time.Duration) { s.dialHistory.record(addr, d) }
		timed[i] = c
	}
	return timed
}

// dialFailureReply picks the reply code of a dial no address answered with a
// connection. The errno decides where there is one: the Winsock message for
// an unreachable network does not say "network is unreachable".
func dialFailureReply(err error) uint8 {
	switch {
	case refused(err), strings.Contains(err.Error(), "refused"):
		return connectionRefused
	case noRoute(err):
		return networkUnreachable
	}
	return hostUnreachable
}

// handleBind answers BIND with "command not supported".
func (s *Server) handleBind(ctx context.Context, conn conn, req *Request) error {
	// BIND is not supported on purpose: the server would have to accept an
	// inbound connection on behalf of the client, which no client of this
	// proxy needs and which opens a listening port per request.
	if req.end != nil {
		req.end.Result, req.end.Stage = ResultError, "request"
	}
	if err := sendReply(conn, commandNotSupported, nil); err != nil {
		return connFailure("request", "reply_write", err)
	}
	return nil
}

// readAddrSpec reads an address type byte followed by the address and port.
func readAddrSpec(r io.Reader) (*AddrSpec, error) {
	d := &AddrSpec{}

	// Get the address type
	var addrType [1]byte
	if _, err := io.ReadFull(r, addrType[:]); err != nil {
		return nil, err
	}

	// Handle on a per type basis
	switch addrType[0] {
	case ipv4Address:
		var addr [4]byte
		if _, err := io.ReadFull(r, addr[:]); err != nil {
			return nil, err
		}
		d.IP = net.IP(addr[:])

	case ipv6Address:
		var addr [16]byte
		if _, err := io.ReadFull(r, addr[:]); err != nil {
			return nil, err
		}
		d.IP = net.IP(addr[:])

	case fqdnAddress:
		if _, err := io.ReadFull(r, addrType[:]); err != nil {
			return nil, err
		}
		addrLen := int(addrType[0])
		if addrLen == 0 {
			return nil, errEmptyDomain
		}
		fqdn := make([]byte, addrLen)
		if _, err := io.ReadFull(r, fqdn); err != nil {
			return nil, err
		}
		d.FQDN = string(fqdn)

	default:
		return nil, errUnrecognizedAddrType
	}

	// Read the port
	var port [2]byte
	if _, err := io.ReadFull(r, port[:]); err != nil {
		return nil, err
	}
	d.Port = (int(port[0]) << 8) | int(port[1])

	return d, nil
}

// sendReply is used to send a reply message
func sendReply(w io.Writer, resp uint8, addr *AddrSpec) error {
	if addr != nil && addr.FQDN == "" && addr.IP.To16() == nil {
		return fmt.Errorf("failed to format address: %v", addr)
	}
	var buf [4 + 1 + 255 + 2]byte
	msg := AppendAddr(append(buf[:0], Socks5Version, resp, 0), addr)
	_, err := w.Write(msg)
	return err
}

// extractUsername returns the authenticated username from the request, if any.
func extractUsername(req *Request) string {
	if req.AuthContext != nil && req.AuthContext.Payload != nil {
		return req.AuthContext.Payload["Username"]
	}
	return ""
}
