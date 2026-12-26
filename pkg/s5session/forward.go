package s5session

import (
	"context"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/mazixs/S5Core/internal/relay"
	"github.com/mazixs/S5Core/internal/socks5"
)

// PublishTCP maps a service to one operator-supplied numeric endpoint.
// The requesting peer cannot change the destination or request DNS.
func (s *Session) PublishTCP(name string, target netip.AddrPort) (func(), error) {
	if strings.HasPrefix(name, "exit/") {
		return nil, ErrDenied
	}
	return s.publishTCP(name, target)
}

func (s *Session) publishTCP(name string, target netip.AddrPort) (func(), error) {
	ip := target.Addr().Unmap()
	if !validName(name) || !target.IsValid() || target.Port() == 0 || ip.Zone() != "" || (!ip.IsGlobalUnicast() && !ip.IsLoopback()) {
		return nil, ErrDenied
	}
	return s.publish("tcp/"+name, func(ctx context.Context, stream net.Conn) {
		d := net.Dialer{Timeout: handshakeBudget}
		dst, err := d.DialContext(ctx, "tcp", target.String())
		if err != nil {
			return
		}
		defer closeEndpoint(dst)
		if writeBytes(stream, []byte{1}) != nil {
			return
		}
		bridge(ctx, stream, dst)
	})
}

// DialTCP succeeds only when the remote service has connected its target.
func (s *Session) DialTCP(ctx context.Context, name string) (*Stream, error) {
	ctx, cancel := context.WithTimeout(ctx, handshakeBudget)
	defer cancel()
	st, err := s.Open(ctx, "tcp/"+name)
	if err != nil {
		return nil, err
	}
	stop := context.AfterFunc(ctx, st.Reset)
	err = expect(st, 1)
	if !stop() || err != nil {
		st.Reset()
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, ErrDenied
	}
	return st, nil
}

// A peer can reset a dialed stream after its FIN. At that point the only
// remaining copy may be blocked reading the local socket. Never do socket
// I/O under the session lock.
func (st *Stream) interruptLocalOnAbort(local net.Conn) error {
	st.s.mu.Lock()
	defer st.s.mu.Unlock()
	if st.err != nil {
		return st.err
	}
	st.onAbort = func() { go relay.Abort(local) }
	return nil
}

func abortEndpoint(c net.Conn) {
	if st, ok := c.(*Stream); ok {
		st.Reset()
		return
	}
	relay.Abort(c)
}

func bridge(ctx context.Context, a, b net.Conn) {
	abort := sync.OnceFunc(func() { abortEndpoint(a); abortEndpoint(b) })
	stop := context.AfterFunc(ctx, abort)
	defer stop()
	var wg sync.WaitGroup
	transfer := func(to, from net.Conn) {
		if _, err := io.Copy(to, from); err != nil {
			abort()
			return
		}
		// Bound both operations of the remaining copy, including a write
		// already blocked on a slow receiver when this EOF arrived.
		deadline := time.Now().Add(30 * time.Second)
		if to.SetReadDeadline(deadline) != nil || from.SetWriteDeadline(deadline) != nil {
			abort()
			return
		}
		relay.HalfClose(to, func(err error) {
			if err != nil {
				abort()
			}
		})
	}
	wg.Go(func() { transfer(a, b) })
	transfer(b, a)
	wg.Wait()
}

// Forward owns one loopback-only listener and its accepted connections.
type Forward struct {
	addr   netip.AddrPort
	cancel context.CancelFunc
	done   chan struct{}
}

func (f *Forward) Addr() netip.AddrPort  { return f.addr }
func (f *Forward) Done() <-chan struct{} { return f.done }
func (f *Forward) Close() error          { f.cancel(); <-f.done; return nil }

// ForwardTCP opens a local listener for a service published by the peer.
// It closes on cancellation or when the logical session ends.
func (s *Session) ForwardTCP(ctx context.Context, bind netip.AddrPort, name string) (*Forward, error) {
	if !validName(name) || len(name) > 251 {
		return nil, ErrDenied
	}
	return listen(ctx, s.ctx, bind, func(ctx context.Context, c net.Conn) {
		st, err := s.DialTCP(ctx, name)
		if err != nil {
			return
		}
		defer closeEndpoint(st)
		if err := st.interruptLocalOnAbort(c); err != nil {
			relay.Abort(c)
			return
		}
		bridge(ctx, c, st)
	})
}

func listen(ctx, lifetime context.Context, bind netip.AddrPort, handle func(context.Context, net.Conn)) (*Forward, error) {
	if !bind.Addr().IsLoopback() || bind.Addr().Zone() != "" {
		return nil, ErrDenied
	}
	if lifetime.Err() != nil {
		return nil, net.ErrClosed
	}
	var lc net.ListenConfig
	ln, err := lc.Listen(ctx, "tcp", bind.String())
	if err != nil {
		return nil, err
	}
	run, cancel := context.WithCancel(ctx)
	f := &Forward{addr: ln.Addr().(*net.TCPAddr).AddrPort(), cancel: cancel, done: make(chan struct{})}
	detach := context.AfterFunc(lifetime, cancel)
	stop := context.AfterFunc(run, func() { closeEndpoint(ln) })
	go func() {
		defer close(f.done)
		defer detach()
		defer stop()
		defer closeEndpoint(ln)
		var wg sync.WaitGroup
		defer wg.Wait()
		defer cancel()
		limit := make(chan struct{}, slots/2)
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			select {
			case limit <- struct{}{}:
				wg.Go(func() {
					defer func() { <-limit }()
					defer closeEndpoint(conn)
					interrupt := context.AfterFunc(run, func() { closeEndpoint(conn) })
					defer interrupt()
					handle(run, conn)
				})
			default:
				closeEndpoint(conn)
			}
		}
	}()
	return f, nil
}

// SelectExit authorizes an authenticated user and exact numeric destination.
// Returning nil denies the request. The selected peer must independently
// permit that destination with AllowExit.
type SelectExit func(user string, target netip.AddrPort) *Session

// AllowExit publishes a single TCP destination, revocable independently.
func (s *Session) AllowExit(target netip.AddrPort) (func(), error) {
	target = netip.AddrPortFrom(target.Addr().Unmap(), target.Port())
	return s.publishTCP("exit/"+target.String(), target)
}

type credentials func(string, string) bool

func (f credentials) Valid(user, pass string) bool { return user != "" && pass != "" && f(user, pass) }

type exitKey struct{}
type localKey struct{}
type exit struct {
	session *Session
	target  netip.AddrPort
}

type exitRule struct{ selectExit SelectExit }

func (f exitRule) Allow(ctx context.Context, req *socks5.Request) (context.Context, bool) {
	if req.Command != socks5.ConnectCommand || req.AuthContext == nil || req.DestAddr == nil || req.DestAddr.FQDN != "" || req.DestAddr.Port <= 0 {
		return ctx, false
	}
	ip, ok := netip.AddrFromSlice(req.DestAddr.IP)
	if !ok {
		return ctx, false
	}
	target := netip.AddrPortFrom(ip.Unmap(), uint16(req.DestAddr.Port))
	chosen := f.selectExit(req.AuthContext.Payload["Username"], target)
	if chosen == nil {
		return ctx, false
	}
	return context.WithValue(ctx, exitKey{}, exit{chosen, target}), true
}

// The session socket belongs to the path. The destination socket lives
// at the peer and its bind address is unavailable to the SOCKS listener.
type exitStream struct{ *Stream }

func (exitStream) LocalAddr() net.Addr { return &net.TCPAddr{IP: net.IPv4zero} }

// ListenSOCKS serves authenticated CONNECT requests on loopback. Names,
// BIND, UDP and unregistered exits are refused before any destination dial.
// Both callbacks must be safe for concurrent calls.
func ListenSOCKS(ctx context.Context, bind netip.AddrPort, verify func(user, password string) bool, selectExit SelectExit) (*Forward, error) {
	if verify == nil || selectExit == nil {
		return nil, ErrDenied
	}
	server, err := socks5.New(&socks5.Config{
		Credentials: credentials(verify), Rules: exitRule{selectExit}, Logger: slog.New(slog.DiscardHandler),
		Dial: func(ctx context.Context, _, addr string) (net.Conn, error) {
			dst, ok := ctx.Value(exitKey{}).(exit)
			if !ok || dst.target.String() != addr {
				return nil, ErrDenied
			}
			local, ok := ctx.Value(localKey{}).(net.Conn)
			if !ok {
				return nil, ErrDenied
			}
			st, err := dst.session.DialTCP(ctx, "exit/"+addr)
			if err != nil {
				return nil, err
			}
			if err = local.SetDeadline(time.Time{}); err != nil {
				st.Reset()
				return nil, err
			}
			if err = st.interruptLocalOnAbort(local); err != nil {
				return nil, err
			}
			return exitStream{st}, nil
		},
	})
	if err != nil {
		return nil, err
	}
	return listen(ctx, ctx, bind, func(ctx context.Context, c net.Conn) {
		if c.SetDeadline(time.Now().Add(handshakeBudget)) == nil {
			if err := server.ServeConnContext(context.WithValue(ctx, localKey{}, c), c); err != nil && ctx.Err() == nil {
				slog.Debug("Session SOCKS request failed")
			}
		}
	})
}
