package main

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/netip"
	"sync"
	"time"

	"github.com/mazixs/S5Core/internal/reversepeer"
	"github.com/mazixs/S5Core/pkg/s5session"
)

// Each generation owns its grants, local listeners and outstanding handshakes.
// Only a terminal session expiry replaces the generation.
type peer struct {
	ctx       context.Context
	fail      context.CancelCauseFunc
	session   *s5session.Session
	server    bool
	ready     chan struct{}
	connected sync.Once
	resources []io.Closer
	workers   sync.WaitGroup
}

func run(ctx context.Context, c config) error {
	cfg, pin, err := reversepeer.Load(c.cert, c.key, c.peerCert)
	if err != nil {
		return err
	}
	if c.connect.IsValid() {
		cfg.ServerName = c.connect.Addr().String()
	}
	for ctx.Err() == nil {
		err = runPeer(ctx, c, cfg, pin)
		if !errors.Is(err, s5session.ErrExpired) && ctx.Err() == nil {
			return err
		}
		if ctx.Err() == nil {
			log.Print("Session expired. Starting a fresh session")
		}
	}
	return nil
}

func newPeer(parent context.Context, cfg *tls.Config, pin s5session.Peer, server bool) (*peer, error) {
	newSession := s5session.NewClient
	if server {
		newSession = s5session.NewServer
	}
	// On SIGTERM, detach the session paths before cancelling local relays.
	// Otherwise a relay may send a stream FIN first, making its peer observe
	// a terminal service shutdown instead of a recoverable path failure.
	base := context.WithoutCancel(parent)
	s, err := newSession(base, cfg, pin)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancelCause(base)
	p := &peer{ctx: ctx, session: s, server: server, ready: make(chan struct{})}
	var stop sync.Once
	p.fail = func(err error) {
		stop.Do(func() {
			closeEndpoint(s)
			// A forward can report its own closure before the session
			// watcher runs. Preserve the reason for reopening services.
			if errors.Is(s.Err(), s5session.ErrExpired) {
				err = s5session.ErrExpired
			}
			cancel(err)
		})
	}
	p.workers.Go(func() {
		select {
		case <-parent.Done():
			p.fail(context.Cause(parent))
		case <-s.Done():
			p.fail(s.Err())
		}
	})
	return p, nil
}

func runPeer(parent context.Context, c config, cfg *tls.Config, pin s5session.Peer) error {
	p, err := newPeer(parent, cfg, pin, c.listen.IsValid())
	if err != nil {
		return err
	}
	defer p.close()
	// Publish before the first handshake. A peer may open a service as soon
	// as it receives the final acknowledgement.
	if err := p.start(c); err != nil {
		return err
	}
	if p.server {
		return p.listen(c.listen)
	}
	return p.connect(c.connect)
}

func (p *peer) start(c config) error {
	for _, m := range c.targets {
		fn, err := p.session.PublishTCP(m.name, m.addr)
		if err != nil {
			return fmt.Errorf("publish TCP service %q: %w", m.name, err)
		}
		p.add(revoke(fn))
	}
	for _, m := range c.forwards {
		f, err := p.session.ForwardTCP(p.ctx, m.addr, m.name)
		if err != nil {
			return fmt.Errorf("forward TCP service %q: %w", m.name, err)
		}
		p.add(f)
	}
	if err := c.udp.start(p); err != nil {
		return err
	}
	return c.l3.start(p)
}

type revoke func()

func (fn revoke) Close() error {
	fn()
	return nil
}

func (p *peer) add(c io.Closer) {
	p.resources = append(p.resources, c)
	if f, ok := c.(*s5session.Forward); ok {
		p.workers.Go(func() {
			select {
			case <-p.ctx.Done():
			case <-f.Done():
				p.fail(errors.New("local forward stopped"))
			}
		})
	}
}

func closeEndpoint(c io.Closer) {
	if err := c.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
		log.Print("Endpoint close failed")
	}
}

func (p *peer) close() {
	p.fail(nil)
	for i := len(p.resources) - 1; i >= 0; i-- {
		closeEndpoint(p.resources[i])
	}
	p.workers.Wait()
}

func (p *peer) markReady() {
	p.connected.Do(func() {
		close(p.ready)
		log.Print("Authenticated session established")
	})
}

// The path can disappear between the handshake and OPEN. A burst of local
// forwards can also claim every stream slot. An outstanding OPEN already
// follows the SDK's recovery window.
func (p *peer) openLink(name string) (*s5session.Stream, error) {
	var drainingUntil time.Time
	var timer *time.Timer
	defer func() {
		if timer != nil {
			timer.Stop()
		}
	}()
	for {
		st, err := p.session.Open(p.ctx, name)
		// Reset frees a local slot before the peer's handler has exited.
		// The peer refuses OPEN while all its handlers are still busy.
		// Only tolerate this after observing local capacity exhaustion.
		switch {
		case errors.Is(err, s5session.ErrLimit):
			drainingUntil = time.Now().Add(time.Second)
		case errors.Is(err, s5session.ErrPath):
		case errors.Is(err, s5session.ErrDenied) && time.Now().Before(drainingUntil):
		default:
			return st, err
		}
		if timer == nil {
			timer = time.NewTimer(100 * time.Millisecond)
		} else {
			timer.Reset(100 * time.Millisecond)
		}
		select {
		case <-p.ctx.Done():
			return nil, context.Cause(p.ctx)
		case <-timer.C:
		}
	}
}

func (p *peer) connect(addr netip.AddrPort) error {
	var dialer net.Dialer
	dial := func(ctx context.Context) (net.Conn, error) {
		return dialer.DialContext(ctx, "tcp", addr.String())
	}
	// The SDK owns reconnection once a path has been established. Retry only
	// the initial dial of this generation, including after a remote restart.
	var nextLog time.Time
	var timer *time.Timer
	defer func() {
		if timer != nil {
			timer.Stop()
		}
	}()
	for delay := 250 * time.Millisecond; p.ctx.Err() == nil; delay = min(2*delay, 5*time.Second) {
		if _, err := p.session.Connect(p.ctx, dial); err == nil {
			p.markReady()
			<-p.ctx.Done()
			break
		}
		if now := time.Now(); !now.Before(nextLog) && p.ctx.Err() == nil {
			log.Print("Could not establish an authenticated session. Retrying")
			nextLog = now.Add(time.Minute)
		}
		if timer == nil {
			timer = time.NewTimer(delay)
		} else {
			timer.Reset(delay)
		}
		select {
		case <-p.ctx.Done():
		case <-timer.C:
		}
	}
	return context.Cause(p.ctx)
}

func (p *peer) listen(addr netip.AddrPort) error {
	ln, err := (&net.ListenConfig{}).Listen(p.ctx, "tcp", addr.String())
	if err != nil {
		return fmt.Errorf("listen for session peer: %w", err)
	}
	defer closeEndpoint(ln)
	stop := context.AfterFunc(p.ctx, func() { closeEndpoint(ln) })
	defer stop()
	log.Print("Listening for the session peer")
	// Failed or unauthenticated connections never replace the active peer.
	// A slow handshake also cannot serialize all the other handshakes.
	pending := make(chan struct{}, 4)
	var rejected sync.Once
	for {
		raw, err := ln.Accept()
		if err != nil {
			if p.ctx.Err() != nil {
				return context.Cause(p.ctx)
			}
			return fmt.Errorf("accept session peer: %w", err)
		}
		select {
		case pending <- struct{}{}:
			p.workers.Go(func() {
				defer func() { <-pending }()
				if err := p.session.Accept(p.ctx, raw); err != nil {
					if p.ctx.Err() == nil {
						rejected.Do(func() { log.Print("Rejected a session handshake") })
					}
					return
				}
				p.markReady()
			})
		default:
			closeEndpoint(raw)
		}
	}
}
