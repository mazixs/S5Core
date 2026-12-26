package s5client

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"time"

	"github.com/mazixs/S5Core/internal/socks5"
)

type previousHop interface {
	dialNext(context.Context, string, string) (net.Conn, error)
	startIngress(context.Context)
}

func (cfg *clientParams) startIngress(ctx context.Context) {
	if cfg.via != nil {
		cfg.via.startIngress(ctx)
	}
	if len(cfg.ingressEndpoints) > 0 {
		cfg.ingress = newIngressPool(ctx, cfg.ingressEndpoints)
		cfg.ingress.rotate = cfg.IngressRotation
	}
}

// StartChain builds the route in memory. All intermediate requests are
// ordinary authenticated CONNECTs to the next server's numeric endpoint.
// No intermediate listener, client DNS lookup or direct UDP path is needed.
func StartChain(ctx context.Context, hops []Config) (*Client, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if len(hops) < 2 || len(hops) > 4 {
		return nil, errors.New("a chain requires two to four hops")
	}
	var via previousHop
	for i, cfg := range hops {
		exit := i == len(hops)-1
		if !exit && (cfg.LocalAuth != nil || cfg.RouteDomains != "") {
			return nil, errors.New("local authentication and destination routing belong on the exit configuration")
		}
		if i != 0 && cfg.TunnelControl != nil {
			return nil, errors.New("only the first hop opens upstream sockets")
		}
		for _, prior := range hops[:i] {
			if prior.PSK == cfg.PSK || (cfg.MemberKey != "" && cfg.MemberKey == prior.MemberKey) || (cfg.ProxyPass != "" && cfg.ProxyPass == prior.ProxyPass) {
				return nil, errors.New("each hop requires independent credentials")
			}
		}
		cfg.UDPNative = false
		if i != 0 {
			cfg.FastOpen = false
		}
		if err := checkControlledIngress(clientParams{Config: cfg}); err != nil {
			return nil, fmt.Errorf("hop %d: %w", i+1, err)
		}
		if exit {
			if cfg.ListenAddr == "" {
				cfg.ListenAddr = DefaultConfig().ListenAddr
			}
			local, err := netip.ParseAddrPort(cfg.ListenAddr)
			if err != nil || !local.Addr().IsLoopback() {
				return nil, errors.New("a chain requires a loopback listener")
			}
			return start(ctx, cfg, via)
		}
		cfg.Prewarm = false
		cfg.WSPins = slices.Clone(cfg.WSPins)
		params := &clientParams{Config: cfg, instance: new(clientState), via: via}
		if err := prepareConfig(params); err != nil {
			return nil, fmt.Errorf("hop %d: %w", i+1, err)
		}
		via = params
	}
	return nil, errors.New("missing exit")
}

func (cfg clientParams) dialNext(ctx context.Context, network, address string) (net.Conn, error) {
	endpoint, err := netip.ParseAddrPort(address)
	if err != nil || !validIngressIP(endpoint.Addr()) || endpoint.Port() == 0 || network != "tcp" {
		return nil, errors.New("the next hop requires a TCP endpoint with a literal IP")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	req := socks5.AppendAddr([]byte{socks5Ver, socks5.ConnectCommand, 0}, &socks5.AddrSpec{IP: endpoint.Addr().AsSlice(), Port: int(endpoint.Port())})
	// The outer dial context expires once this CONNECT succeeds. Keep the
	// nested connection alive until its owner closes it, while still allowing
	// cancellation to interrupt greeting, authentication and the CONNECT reply.
	life, cancel := context.WithCancel(context.WithoutCancel(ctx))
	stop := context.AfterFunc(ctx, cancel)
	cfg.sessionCtx, cfg.retryDialCtx = life, ctx
	c, used, err := dialAttempt(cfg.attempt(), req)
	if err != nil {
		stop()
		cancel()
		// Intermediate hops have no local SOCKS handler to report failures.
		// Check the route for future requests even when this CONNECT may
		// already have reached the server. Rotation is handled by dialAttempt.
		if used.ingress != nil && !used.ingress.rotate && !errors.Is(ctx.Err(), context.Canceled) {
			used.ingress.notify(used, err)
		}
		if cause := ctx.Err(); cause != nil {
			return nil, cause
		}
		return nil, err
	}
	reply, err := readSOCKSReply(c)
	if err == nil && reply[1] != 0 {
		err = fmt.Errorf("next hop rejected CONNECT (code %d)", reply[1])
	}
	if err == nil {
		err = c.SetDeadline(time.Time{})
	}
	stop()
	if cause := ctx.Err(); cause != nil {
		err = cause
	}
	if err != nil {
		cancel()
		return nil, errors.Join(err, c.Close())
	}
	tuneStream(c, used.TunnelDeadTimeout)
	noteFastOpen(c)
	return &hopConn{Conn: c, cancel: cancel}, nil
}

type hopConn struct {
	net.Conn
	cancel context.CancelFunc
}

func (c *hopConn) Close() error {
	defer c.cancel()
	return c.Conn.Close()
}

func (c *hopConn) CloseWrite() error {
	if w, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return w.CloseWrite()
	}
	return c.Close()
}
