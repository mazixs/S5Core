package s5client

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/mazixs/S5Core/internal/redactedurl"
	"github.com/mazixs/S5Core/pkg/transport/ws"
)

const (
	maxIngressFallbacks     = 8
	maxIngressIPs           = 8
	ingressRotationCooldown = 5 * time.Second
	ingressConnectTimeout   = 1500 * time.Millisecond
	ingressProbeConnect     = 500 * time.Millisecond
	ingressProbeTimeout     = 1500 * time.Millisecond
	ingressRetryBudget      = 5 * time.Second
	ingressRetryDelay       = 2 * time.Second
	ingressAuthBackoff      = 10 * time.Minute
)

// Bound only the TCP connect to a literal IP. Two subsequent authenticated
// checks still confirm a failure. WS dialers are built before the pool.
func (cfg clientParams) ingressConnectLimit() time.Duration {
	if cfg.ingressProbe {
		return ingressProbeConnect
	}
	if !cfg.IngressRotation && strings.TrimSpace(cfg.IngressFallbacks) != "" {
		return ingressConnectTimeout
	}
	return 0
}

type ingressEndpoint struct {
	serverAddr string
	wsURL      string
	wsHost     string
	serverName string
	wsDialer   *ws.Dialer
}

// A Dialer.Control callback only runs after address resolution.
func checkControlledIngress(cfg clientParams) error {
	addr, err := netip.ParseAddrPort(cfg.ServerAddr)
	if err != nil || addr.Port() == 0 || !validIngressIP(addr.Addr()) {
		return errors.New("TunnelControl requires a literal IP and port in ServerAddr")
	}
	if cfg.WSUrl == "" || cfg.Transport == string(transportObfs) {
		return nil
	}
	u, err := redactedurl.Parse(cfg.WSUrl)
	if err != nil {
		return fmt.Errorf("invalid WSUrl with TunnelControl: %w", err)
	}
	ip, err := netip.ParseAddr(u.Hostname())
	if err != nil || !validIngressIP(ip) {
		return errors.New("TunnelControl requires a literal IP in WSUrl, set ServerName for TLS")
	}
	return nil
}

func ingressEndpoints(cfg clientParams) ([]ingressEndpoint, error) {
	option, list, limit := "INGRESS_FALLBACKS", strings.TrimSpace(cfg.IngressFallbacks), maxIngressFallbacks
	if cfg.IngressRotation {
		if list != "" {
			return nil, fmt.Errorf("INGRESS_FALLBACKS cannot be combined with INGRESS_CAROUSEL")
		}
		option, list, limit = "INGRESS_IPS", strings.TrimSpace(cfg.IngressIPs), maxIngressIPs
		if list == "" {
			return nil, fmt.Errorf("INGRESS_CAROUSEL requires at least one address in INGRESS_IPS")
		}
	}
	if list == "" {
		return nil, nil
	}
	primary, err := netip.ParseAddrPort(cfg.ServerAddr)
	if err != nil || primary.Port() == 0 || !validIngressIP(primary.Addr()) {
		return nil, fmt.Errorf("%s requires an IP and port in SERVER_ADDR", option)
	}
	numIPs := strings.Count(list, ",") + 1
	if numIPs > limit {
		return nil, fmt.Errorf("%s accepts at most %d addresses", option, limit)
	}
	var wsURL *url.URL
	if cfg.WSUrl != "" && cfg.Transport != string(transportObfs) {
		wsURL, err = redactedurl.Parse(cfg.WSUrl)
		if err != nil {
			return nil, fmt.Errorf("parse WS_URL for ingress selection: %w", err)
		}
		if (wsURL.Scheme != "ws" && wsURL.Scheme != "wss") || wsURL.User != nil || wsURL.Fragment != "" {
			return nil, fmt.Errorf("%s requires a ws or wss endpoint without user info or a fragment", option)
		}
		host, err := netip.ParseAddr(wsURL.Hostname())
		if err != nil || host.Unmap() != primary.Addr().Unmap() {
			return nil, fmt.Errorf("%s requires WS_URL and SERVER_ADDR to use the same IP", option)
		}
	}

	original := ingressEndpoint{
		serverAddr: cfg.ServerAddr, wsURL: cfg.WSUrl, wsDialer: cfg.wsDialer,
		wsHost: cfg.WSHost, serverName: cfg.ServerName,
	}
	primaryIP := primary.Addr().Unmap()
	endpoints := make([]ingressEndpoint, 0, numIPs+1)
	var seen []netip.Addr
	if !cfg.IngressRotation {
		endpoints = append(endpoints, original)
		seen = append(seen, primaryIP)
	}
	for position, entry := range strings.Split(list, ",") {
		ip, err := netip.ParseAddr(strings.TrimSpace(entry))
		if err != nil || !validIngressIP(ip) {
			return nil, fmt.Errorf("invalid IP address in %s at position %d", option, position+1)
		}
		ip = ip.Unmap()
		if slices.Contains(seen, ip) {
			return nil, fmt.Errorf("duplicate IP address in %s: %s", option, ip)
		}
		seen = append(seen, ip)
		endpoint := original
		if ip != primaryIP {
			endpoint = alternateIngress(cfg, wsURL, netip.AddrPortFrom(ip, primary.Port()))
		}
		endpoints = append(endpoints, endpoint)
	}
	return endpoints, nil
}

func alternateIngress(cfg clientParams, wsURL *url.URL, addr netip.AddrPort) ingressEndpoint {
	endpoint := ingressEndpoint{serverAddr: addr.String()}
	if wsURL == nil {
		return endpoint
	}
	ip := addr.Addr()
	alternate := wsURL.Clone()
	switch port := wsURL.Port(); {
	case port != "":
		alternate.Host = net.JoinHostPort(ip.String(), port)
	case ip.Is6():
		alternate.Host = "[" + ip.String() + "]"
	default:
		alternate.Host = ip.String()
	}
	opts := cfg.wsOptions()
	opts.URL = alternate.String()
	// Only the dial address changes. Keep the primary HTTP authority
	// and certificate identity when the profile left them implicit.
	if opts.Host == "" {
		opts.Host = wsURL.Host
		if opts.ServerName == "" {
			opts.ServerName = wsURL.Hostname()
		}
	}
	endpoint.wsURL, endpoint.wsHost, endpoint.serverName = opts.URL, opts.Host, opts.ServerName
	if cfg.WSTLSSessionCache {
		endpoint.wsDialer = ws.NewDialer(opts)
	}
	return endpoint
}

func validIngressIP(ip netip.Addr) bool {
	return ip.Zone() == "" && !ip.Unmap().IsUnspecified() && !ip.Unmap().IsMulticast()
}

type ingressState struct {
	active     int
	checking   chan struct{}
	retryAfter time.Time

	cursor      int
	restUntil   [maxIngressIPs]time.Time
	failedIPs   uint16
	succeededAt [maxIngressIPs]time.Time
	round       uint64
}

// Both transports can require different addresses on the same network.
// Concurrent callers share the one check for the transport they tried.
type ingressPool struct {
	ctx            context.Context
	endpoints      []ingressEndpoint
	probe          func(context.Context, clientParams) error
	rotate         bool
	mu             sync.Mutex
	obfs, wss      ingressState
	authRetryAfter time.Time
}

func newIngressPool(ctx context.Context, endpoints []ingressEndpoint) *ingressPool {
	return &ingressPool{
		ctx: ctx, endpoints: endpoints, probe: probeIngress,
	}
}

func (p *ingressPool) state(cfg clientParams) *ingressState {
	if cfg.usesWS() {
		return &p.wss
	}
	return &p.obfs
}

func (p *ingressPool) apply(cfg clientParams) clientParams {
	p.mu.Lock()
	s := p.state(cfg)
	index := s.active
	if p.rotate {
		cfg.ingressSelectedAt = time.Now()
		cfg.ingressRound = s.round
		index = p.availableIngress(s, s.cursor, -1, cfg.ingressSelectedAt)
		if index < 0 {
			// When every address is resting, give one the next real request.
			index = s.cursor
		}
		s.cursor = (index + 1) % len(p.endpoints)
	}
	p.mu.Unlock()
	return p.withEndpoint(cfg, index)
}

// availableIngress scans the ordered rotation once. The caller holds p.mu.
func (p *ingressPool) availableIngress(state *ingressState, start, skip int, now time.Time) int {
	for offset := range p.endpoints {
		index := (start + offset) % len(p.endpoints)
		if index != skip && !now.Before(state.restUntil[index]) {
			return index
		}
	}
	return -1
}

func (p *ingressPool) rotationRetry(cfg clientParams) clientParams {
	p.mu.Lock()
	selectedAt := time.Now()
	s := p.state(cfg)
	next := p.availableIngress(s, cfg.ingressIndex+1, cfg.ingressIndex, selectedAt)
	round := s.round
	p.mu.Unlock()
	if next < 0 {
		return cfg
	}
	cfg.ingressSelectedAt = selectedAt
	cfg.ingressRound = round
	return p.withEndpoint(cfg, next)
}

func (p *ingressPool) withEndpoint(cfg clientParams, index int) clientParams {
	endpoint := p.endpoints[index]
	cfg.ingressIndex = index
	cfg.ServerAddr, cfg.WSUrl, cfg.wsDialer = endpoint.serverAddr, endpoint.wsURL, endpoint.wsDialer
	cfg.WSHost, cfg.ServerName = endpoint.wsHost, endpoint.serverName
	return cfg
}

func (p *ingressPool) notify(cfg clientParams, err error) {
	if p.rotate {
		if ingressPathFailure(err) {
			p.mu.Lock()
			s := p.state(cfg)
			if cfg.ingressRound != s.round || cfg.ingressSelectedAt.Before(s.succeededAt[cfg.ingressIndex]) {
				p.mu.Unlock()
				return
			}
			// Track failure evidence independently of the short cooldown.
			// Slow dials can outlast the cooldown of the previous address.
			s.failedIPs |= 1 << cfg.ingressIndex
			restUntil := &s.restUntil[cfg.ingressIndex]
			// A connection chosen before this cooldown ended can fail late.
			// Only a selection made after it ended can start a new one.
			if !cfg.ingressSelectedAt.Before(*restUntil) {
				*restUntil = time.Now().Add(ingressRotationCooldown)
			}
			p.mu.Unlock()
		}
		return
	}
	switch {
	case tunnelPhaseOf(err) == phaseAuthRejected:
		p.pauseAfterRejection()
	case ingressPathFailure(err):
		p.startCheck(cfg)
	}
}

// rotationExhausted ends the current round once each address has failed.
// In-flight results from that round cannot immediately rest the transport again.
func (p *ingressPool) rotationExhausted(cfg clientParams) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	s := p.state(cfg)
	if cfg.ingressRound != s.round || s.failedIPs != (1<<len(p.endpoints))-1 {
		return false
	}
	s.failedIPs = 0
	s.round++
	return true
}

func (p *ingressPool) rotationSucceeded(cfg clientParams) {
	p.mu.Lock()
	defer p.mu.Unlock()
	s := p.state(cfg)
	if cfg.ingressRound != s.round || cfg.ingressSelectedAt.Before(s.succeededAt[cfg.ingressIndex]) {
		return
	}
	s.succeededAt[cfg.ingressIndex] = cfg.ingressSelectedAt
	s.failedIPs &^= 1 << cfg.ingressIndex
}

func ingressPathFailure(err error) bool {
	switch tunnelPhaseOf(err) {
	case phaseDial, phaseGreeting, phaseAuth:
		return countsAgainstThePath(err) && !errors.Is(err, context.Canceled)
	}
	return false
}

func (p *ingressPool) refresh(cfg clientParams) {
	p.refreshContext(p.ctx, cfg)
}

func (p *ingressPool) refreshContext(ctx context.Context, cfg clientParams) {
	if ctx.Err() != nil {
		return
	}
	if done := p.startCheck(cfg); done != nil {
		select {
		case <-ctx.Done():
		case <-done:
		}
	}
}

// Each check follows a real setup failure. A caller may stop waiting at its own
// deadline while the shared check continues for later requests.
func (p *ingressPool) startCheck(cfg clientParams) <-chan struct{} {
	s := p.state(cfg)
	p.mu.Lock()
	defer p.mu.Unlock()
	now := time.Now()
	if p.rotate || s.active != cfg.ingressIndex || p.ctx.Err() != nil || now.Before(s.retryAfter) || now.Before(p.authRetryAfter) {
		return nil
	}
	if s.checking == nil {
		s.checking = make(chan struct{})
		go p.check(cfg, s)
	}
	return s.checking
}

func (p *ingressPool) check(cfg clientParams, s *ingressState) {
	next := p.findHealthy(p.ctx, cfg)
	p.mu.Lock()
	now := time.Now()
	switched := p.ctx.Err() == nil && next != s.active && !now.Before(p.authRetryAfter)
	if switched {
		s.active = next
	} else {
		s.retryAfter = now.Add(ingressRetryDelay)
	}
	close(s.checking)
	s.checking = nil
	p.mu.Unlock()
	if switched {
		slog.Info("Ingress switched",
			"transport", cfg.effectiveTransport(), "previous", cfg.ServerAddr, "server", p.endpoints[next].serverAddr)
	}
}

func (p *ingressPool) findHealthy(ctx context.Context, cfg clientParams) int {
	current := cfg.ingressIndex
	// A single failed exchange, including a timeout, does not change the route.
	for range 2 {
		err, stop := p.probeIfAllowed(ctx, cfg)
		if stop || !ingressPathFailure(err) {
			return current
		}
	}
	for step := 1; step < len(p.endpoints); step++ {
		next := (current + step) % len(p.endpoints)
		err, stop := p.probeIfAllowed(ctx, p.withEndpoint(cfg, next))
		if stop {
			return current
		}
		if err == nil {
			return next
		}
	}
	return current
}

// All ingress addresses and transports use the same credentials. An explicit
// rejection pauses checks across them to protect the server's authentication
// failure allowance.
func (p *ingressPool) pauseAfterRejection() {
	p.mu.Lock()
	p.authRetryAfter = time.Now().Add(ingressAuthBackoff)
	p.mu.Unlock()
}

func (p *ingressPool) probeIfAllowed(ctx context.Context, cfg clientParams) (err error, stop bool) {
	p.mu.Lock()
	paused := time.Now().Before(p.authRetryAfter)
	p.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return err, true
	}
	if paused {
		return nil, true
	}
	err = p.probe(ctx, cfg)
	if tunnelPhaseOf(err) == phaseAuthRejected {
		p.pauseAfterRejection()
		return err, true
	}
	return err, false
}

// The check writes this only before it closes checking. The initiating
// request reads it only after that signal. A timeout closes the connection
// even if the request left before the shared check finished.
type checkedIngress struct {
	ctx   context.Context
	index int
	conn  net.Conn
	stop  func() bool
}

// Probe the authenticated tunnel up to its SOCKS greeting and optional auth.
// It sends no CONNECT, so no destination, public service or IP checker votes.
func probeIngress(ctx context.Context, attempt clientParams) error {
	timeout := ingressProbeTimeout
	if attempt.usesWS() {
		// Allow time for TLS and the HTTP upgrade on longer routes.
		// The separate TCP connect limit still catches silent IPs.
		timeout = 2 * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	cfg := waitingForUpgrade(attempt)
	cfg.sessionCtx = nil // The probe owns cancellation until it hands off.
	cfg.noFastOpen = true
	cfg.ingressProbe = true
	if cfg.wsDialer != nil {
		cfg.wsDialer = cfg.wsDialer.WithConnectTimeout(ingressProbeConnect)
	}
	cfg.deferGreeting = false
	cfg.requestSent, cfg.setup, cfg.policy = nil, nil, nil
	cfg.HandshakeTimeout = timeout
	var stop func() bool
	conn, _, err := handshakeTunnel(cfg, nil, func(cfg clientParams) (net.Conn, bool, error) {
		raw, err := dialTransport(ctx, cfg)
		if err == nil {
			stop = context.AfterFunc(ctx, func() { _ = raw.Close() })
		}
		return raw, false, err
	})
	if conn != nil {
		if !stop() {
			return ctx.Err()
		}
		if offer := attempt.probeOffer; offer != nil && offer.index != attempt.ingressIndex {
			offer.index, offer.conn = attempt.ingressIndex, conn
			offer.stop = context.AfterFunc(offer.ctx, func() {
				endWrite(conn)
				_ = conn.Close()
			})
			return nil
		}
		endWrite(conn)
		_ = conn.Close()
	}
	return err
}
