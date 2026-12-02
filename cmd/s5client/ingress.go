package main

import (
	"context"
	"fmt"
	"log/slog"
	"math/rand/v2"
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
	wakeup         chan clientParams
	mu             sync.Mutex
	obfs, wss      ingressState
	authRetryAfter time.Time
}

func newIngressPool(ctx context.Context, endpoints []ingressEndpoint) *ingressPool {
	return &ingressPool{
		ctx: ctx, endpoints: endpoints, probe: probeIngress, wakeup: make(chan clientParams, 2),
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

func (p *ingressPool) monitor(cfg clientParams) {
	p.refresh(cfg.attempt())
	for {
		timer := time.NewTimer(5*time.Second + rand.N(3*time.Second))
		select {
		case <-p.ctx.Done():
			timer.Stop()
			return
		case attempt := <-p.wakeup:
			timer.Stop()
			p.refresh(attempt)
		case <-timer.C:
			p.refresh(cfg.attempt())
		}
	}
}

func (p *ingressPool) notify(cfg clientParams, err error) {
	if !ingressPathFailure(err) || !countsAgainstThePath(err) {
		return
	}
	select {
	case p.wakeup <- cfg:
	default:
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
	s := p.state(cfg)
	p.mu.Lock()
	now := time.Now()
	if s.active != cfg.ingressIndex || ctx.Err() != nil || now.Before(s.retryAfter) || now.Before(p.authRetryAfter) {
		p.mu.Unlock()
		return
	}
	if pending := s.checking; pending != nil {
		p.mu.Unlock()
		select {
		case <-ctx.Done():
		case <-pending:
		}
		return
	}
	s.checking = make(chan struct{})
	p.mu.Unlock()

	next, exhausted := p.findHealthy(ctx, cfg)
	p.mu.Lock()
	switched := ctx.Err() == nil && next != s.active && !time.Now().Before(p.authRetryAfter)
	if switched {
		s.active = next
	}
	if exhausted && ctx.Err() == nil {
		s.retryAfter = time.Now().Add(ingressRetryDelay)
	}
	close(s.checking)
	s.checking = nil
	p.mu.Unlock()
	if switched {
		slog.Info("Ingress switched",
			"transport", cfg.effectiveTransport(), "previous", cfg.ServerAddr, "server", p.endpoints[next].serverAddr)
	}
}

func (p *ingressPool) findHealthy(ctx context.Context, cfg clientParams) (index int, exhausted bool) {
	current := cfg.ingressIndex
	// A single failed exchange, including a timeout, does not change the route.
	for range 2 {
		err, stop := p.probeIfAllowed(ctx, cfg)
		if stop || !ingressPathFailure(err) {
			return current, false
		}
	}
	for step := 1; step < len(p.endpoints); step++ {
		next := (current + step) % len(p.endpoints)
		err, stop := p.probeIfAllowed(ctx, p.withEndpoint(cfg, next))
		if stop {
			return current, false
		}
		if err == nil {
			return next, false
		}
	}
	return current, true
}

// All ingress addresses and transports use the same credentials. An explicit
// rejection pauses probes across them so an idle client with a stale password
// cannot repeatedly consume the server's authentication failure allowance.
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
		p.mu.Lock()
		p.authRetryAfter = time.Now().Add(ingressAuthBackoff)
		p.mu.Unlock()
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
