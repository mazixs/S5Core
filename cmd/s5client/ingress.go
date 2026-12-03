package main

import (
	"context"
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
	maxIngressFallbacks = 8
	ingressProbeTimeout = 1500 * time.Millisecond
	ingressRetryBudget  = 5 * time.Second
	ingressRetryDelay   = 2 * time.Second
	ingressAuthBackoff  = 10 * time.Minute
)

type ingressEndpoint struct {
	serverAddr string
	wsURL      string
	wsHost     string
	serverName string
	wsDialer   *ws.Dialer
}

func ingressEndpoints(cfg clientParams) ([]ingressEndpoint, error) {
	if strings.TrimSpace(cfg.IngressFallbacks) == "" {
		return nil, nil
	}
	primary, err := netip.ParseAddrPort(cfg.ServerAddr)
	if err != nil || primary.Port() == 0 || !validIngressIP(primary.Addr()) {
		return nil, fmt.Errorf("INGRESS_FALLBACKS requires an IP and port in SERVER_ADDR")
	}
	if strings.Count(cfg.IngressFallbacks, ",") >= maxIngressFallbacks {
		return nil, fmt.Errorf("INGRESS_FALLBACKS accepts at most %d addresses", maxIngressFallbacks)
	}
	var wsURL *url.URL
	if cfg.WSUrl != "" && cfg.Transport != string(transportObfs) {
		wsURL, err = redactedurl.Parse(cfg.WSUrl)
		if err != nil {
			return nil, fmt.Errorf("parse WS_URL for ingress failover: %w", err)
		}
		if (wsURL.Scheme != "ws" && wsURL.Scheme != "wss") || wsURL.User != nil || wsURL.Fragment != "" {
			return nil, fmt.Errorf("INGRESS_FALLBACKS requires a ws or wss endpoint without user info or a fragment")
		}
		host, err := netip.ParseAddr(wsURL.Hostname())
		if err != nil || host.Unmap() != primary.Addr().Unmap() {
			return nil, fmt.Errorf("INGRESS_FALLBACKS requires WS_URL and SERVER_ADDR to use the same IP")
		}
	}

	endpoints := []ingressEndpoint{{
		serverAddr: cfg.ServerAddr, wsURL: cfg.WSUrl, wsDialer: cfg.wsDialer,
		wsHost: cfg.WSHost, serverName: cfg.ServerName,
	}}
	seen := []netip.Addr{primary.Addr().Unmap()}
	for entry := range strings.SplitSeq(cfg.IngressFallbacks, ",") {
		ip, err := netip.ParseAddr(strings.TrimSpace(entry))
		if err != nil || !validIngressIP(ip) {
			return nil, fmt.Errorf("invalid IP address in INGRESS_FALLBACKS at position %d", len(endpoints))
		}
		ip = ip.Unmap()
		if slices.Contains(seen, ip) {
			return nil, fmt.Errorf("duplicate IP address in INGRESS_FALLBACKS: %s", ip)
		}
		seen = append(seen, ip)
		endpoint := ingressEndpoint{serverAddr: netip.AddrPortFrom(ip, primary.Port()).String()}
		if wsURL != nil {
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
		}
		endpoints = append(endpoints, endpoint)
	}
	return endpoints, nil
}

func validIngressIP(ip netip.Addr) bool {
	return ip.Zone() == "" && !ip.Unmap().IsUnspecified() && !ip.Unmap().IsMulticast()
}

type ingressState struct {
	active     int
	checking   chan struct{}
	retryAfter time.Time
}

// Both transports can require different addresses on the same network.
// Concurrent callers share the one check for the transport they tried.
type ingressPool struct {
	ctx            context.Context
	endpoints      []ingressEndpoint
	probe          func(context.Context, clientParams) error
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
	index := p.state(cfg).active
	p.mu.Unlock()
	return p.withEndpoint(cfg, index)
}

func (p *ingressPool) withEndpoint(cfg clientParams, index int) clientParams {
	endpoint := p.endpoints[index]
	cfg.ingressIndex = index
	cfg.ServerAddr, cfg.WSUrl, cfg.wsDialer = endpoint.serverAddr, endpoint.wsURL, endpoint.wsDialer
	cfg.WSHost, cfg.ServerName = endpoint.wsHost, endpoint.serverName
	return cfg
}

func (p *ingressPool) notify(cfg clientParams, err error) {
	switch {
	case tunnelPhaseOf(err) == phaseAuthRejected:
		p.pauseAfterRejection()
	case ingressPathFailure(err) && countsAgainstThePath(err):
		p.startCheck(cfg)
	}
}

func ingressPathFailure(err error) bool {
	switch tunnelPhaseOf(err) {
	case phaseDial, phaseGreeting, phaseAuth:
		return true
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
	if s.active != cfg.ingressIndex || p.ctx.Err() != nil || now.Before(s.retryAfter) || now.Before(p.authRetryAfter) {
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

// Probe the authenticated tunnel up to its SOCKS greeting and optional auth.
// It sends no CONNECT, so no destination, public service or IP checker votes.
func probeIngress(ctx context.Context, attempt clientParams) error {
	ctx, cancel := context.WithTimeout(ctx, ingressProbeTimeout)
	defer cancel()
	cfg := waitingForUpgrade(attempt)
	cfg.noFastOpen = true
	cfg.deferGreeting = false
	cfg.requestSent, cfg.setup, cfg.policy = nil, nil, nil
	cfg.HandshakeTimeout = ingressProbeTimeout
	stop := func() bool { return false }
	conn, _, err := handshakeTunnel(cfg, nil, func(cfg clientParams) (net.Conn, bool, error) {
		raw, err := dialTransport(ctx, cfg)
		if err != nil {
			return nil, false, err
		}
		stop = context.AfterFunc(ctx, func() { _ = raw.Close() })
		return raw, false, nil
	})
	if conn != nil {
		endWrite(conn)
		_ = conn.Close()
	}
	stop()
	return err
}
