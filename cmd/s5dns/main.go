// Command s5dns forwards public DNS queries to a pinned DoH endpoint.
// Quad9 is reachable only over a local S5Core SOCKS5 listener.
package main

import (
	"context"
	"encoding/binary"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/mazixs/S5Core/internal/signals"
	"github.com/mazixs/S5Core/internal/sockerr"
	dns "golang.org/x/net/dns/dnsmessage"
)

const maxQuery = 4096

func main() {
	listen := flag.String("listen", "127.0.0.1:5354", "loopback DNS IP:port (UDP and TCP)")
	primaryURL := flag.String("primary", "", "primary DoH URL (required)")
	primaryAddr := flag.String("primary-addr", "", "fixed primary IP:port (required)")
	socks := flag.String("socks", "127.0.0.1:1080", "one or two comma-separated loopback S5Core SOCKS5 endpoints")
	private := flag.String("private-zones", "", "additional comma-separated suffixes to refuse")
	// Allow a cold S5Core ingress switch (default handshake budget 15s)
	// after the primary resolver has used its own 1.5s.
	timeout := flag.Duration("timeout", 17*time.Second, "total upstream budget per lookup")
	flag.Parse()
	ctx, cancel := signal.NotifyContext(context.Background(), signals.Terminate...)
	defer cancel()
	if err := run(ctx, *listen, *primaryURL, *primaryAddr, *socks, *private, *timeout); err != nil {
		slog.Error("DNS forwarder failed", "error", err)
		os.Exit(1)
	}
}

func loopback(address string) bool {
	ap, err := netip.ParseAddrPort(address)
	return err == nil && ap.Addr().IsLoopback() && ap.Addr().Zone() == "" && ap.Port() != 0
}

func sameSocket(a, b string) bool {
	x, err := netip.ParseAddrPort(a)
	y, other := netip.ParseAddrPort(b)
	return err == nil && other == nil && x.Addr().Unmap() == y.Addr().Unmap() && x.Port() == y.Port()
}

func validRelay(socks, listen, addr string) bool {
	return loopback(socks) && !sameSocket(listen, socks) && !sameSocket(socks, addr)
}

func run(ctx context.Context, listen, endpoint, addr, socks, private string, timeout time.Duration) error {
	first, second, pair := strings.Cut(socks, ",")
	first, second = strings.TrimSpace(first), strings.TrimSpace(second)
	if !loopback(listen) || !validRelay(first, listen, addr) || sameSocket(listen, addr) ||
		(pair && (!validRelay(second, listen, addr) || sameSocket(first, second))) {
		return errors.New("use distinct listener, SOCKS and upstream sockets and listen only on loopback")
	}
	if sameSocket(addr, quad9Addr) {
		return errors.New("the Quad9 backup endpoint cannot be the primary")
	}
	if timeout <= primaryBudget || timeout > 30*time.Second {
		return errors.New("lookup timeout must be over 1.5s and at most 30s")
	}
	primary, err := newUpstream(endpoint, addr, &net.Dialer{})
	if err != nil {
		return fmt.Errorf("primary: %w", err)
	}
	defer primary.transport.CloseIdleConnections()
	backup, err := quad9(first)
	if err != nil {
		return err
	}
	defer backup.transport.CloseIdleConnections()
	fallback := backup.exchange
	if pair {
		alt, err := quad9(second)
		if err != nil {
			return err
		}
		defer alt.transport.CloseIdleConnections()
		fallback = alternateRelay(fallback, alt.exchange)
	}
	r := &resolver{primary: primary.exchange, backup: fallback, timeout: timeout}
	r.private = strings.Fields("localhost local localdomain lan internal home arpa onion")
	if private != "" {
		for _, suffix := range strings.Split(private, ",") {
			name := strings.Trim(strings.ToLower(strings.TrimSpace(suffix)), ".")
			if name == "" || strings.ContainsAny(name, "* /\\:") || strings.Contains(name, "..") {
				return errors.New("expected plain DNS suffixes in -private-zones")
			}
			r.private = append(r.private, name)
		}
	}
	if r.refused("example.org.") {
		return errors.New("private zone overlaps the health probe example.org")
	}
	var lc net.ListenConfig
	tcp, err := lc.Listen(ctx, "tcp", listen)
	if err != nil {
		return err
	}
	defer tcp.Close()
	udp, err := lc.ListenPacket(ctx, "udp", listen)
	if err != nil {
		return err
	}
	defer udp.Close()
	slog.Info("Local DNS ready", "listen", listen)
	return r.serve(ctx, tcp, udp)
}

func (r *resolver) refused(name string) bool {
	name = strings.TrimSuffix(strings.ToLower(name), ".")
	if !strings.Contains(name, ".") {
		return true
	}
	for _, s := range r.private {
		if name == s || strings.HasSuffix(name, "."+s) {
			return true
		}
	}
	return false
}

func (r *resolver) answer(ctx context.Context, packet []byte, udp bool) []byte {
	var q dns.Message
	if len(packet) > maxQuery || q.Unpack(packet) != nil || q.Response {
		return nil
	}
	id := q.ID
	fail := func(code dns.RCode, truncate bool) []byte {
		m := dns.Message{Header: dns.Header{ID: id, Response: true, RecursionDesired: q.RecursionDesired,
			RecursionAvailable: true, RCode: code, Truncated: truncate}}
		if len(q.Questions) == 1 {
			m.Questions = q.Questions
		}
		raw, err := m.Pack()
		if err != nil {
			return nil
		}
		return raw
	}
	if q.OpCode != 0 || len(q.Questions) != 1 || len(q.Answers)+len(q.Authorities) != 0 || len(q.Additionals) > 1 {
		return fail(dns.RCodeFormatError, false)
	}
	question := q.Questions[0]
	if question.Class != dns.ClassINET || question.Type == dns.TypeAXFR || question.Type == 251 || r.refused(question.Name.String()) {
		return fail(dns.RCodeRefused, false)
	}
	maxSize := 512
	if len(q.Additionals) == 1 {
		opt := &q.Additionals[0]
		if opt.Header.Type != dns.TypeOPT || opt.Header.Name.String() != "." || opt.Header.TTL>>16 != 0 {
			return fail(dns.RCodeFormatError, false)
		}
		maxSize = max(512, min(1232, int(opt.Header.Class)))
		// Drop client-identifying options, including ECS and cookies.
		opt.Body = &dns.OPTResource{}
		if err := opt.Header.SetEDNS0(1232, 0, opt.Header.DNSSECAllowed()); err != nil {
			return fail(dns.RCodeFormatError, false)
		}
	}
	q.ID = 0
	wire, err := q.Pack()
	if err != nil {
		return fail(dns.RCodeFormatError, false)
	}
	out := r.lookup(ctx, wire, question)
	if len(out) < 12 {
		return fail(dns.RCodeServerFailure, false)
	}
	if udp && len(out) > maxSize {
		return fail(dns.RCodeSuccess, true)
	}
	binary.BigEndian.PutUint16(out, id)
	return out
}

func (r *resolver) serve(ctx context.Context, tcp net.Listener, udp net.PacketConn) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	stop := context.AfterFunc(ctx, func() {
		_ = tcp.Close()
		_ = udp.Close()
	})
	defer stop()
	var wg sync.WaitGroup
	wg.Go(func() { r.watch(ctx) })
	errs := make(chan error, 2)
	wg.Go(func() { errs <- r.serveTCP(ctx, tcp, &wg) })
	wg.Go(func() { errs <- r.serveUDP(ctx, udp, &wg) })
	err := <-errs
	if ctx.Err() != nil {
		err = nil
	}
	cancel()
	wg.Wait()
	return err
}

func (r *resolver) serveUDP(ctx context.Context, c net.PacketConn, wg *sync.WaitGroup) error {
	slots := make(chan struct{}, 64)
	for {
		buf := make([]byte, maxQuery+1)
		n, peer, err := c.ReadFrom(buf)
		if err != nil {
			// Winsock reports a truncated datagram as WSAEMSGSIZE.
			// Discard this query and keep both DNS listeners running.
			if sockerr.Is(err, syscall.EMSGSIZE) {
				continue
			}
			return err
		}
		if n > maxQuery {
			continue
		}
		select {
		case slots <- struct{}{}:
		default:
			continue
		}
		wg.Go(func() {
			defer func() { <-slots }()
			if out := r.answer(ctx, buf[:n], true); out != nil {
				if _, err := c.WriteTo(out, peer); err != nil && ctx.Err() == nil {
					slog.Debug("UDP DNS reply failed", "error", err)
				}
			}
		})
	}
}

func (r *resolver) serveTCP(ctx context.Context, l net.Listener, wg *sync.WaitGroup) error {
	slots := make(chan struct{}, 32)
	for {
		c, err := l.Accept()
		if err != nil {
			return err
		}
		select {
		case slots <- struct{}{}:
		default:
			_ = c.Close()
			continue
		}
		wg.Go(func() {
			defer func() { <-slots }()
			defer c.Close()
			stop := context.AfterFunc(ctx, func() { _ = c.Close() })
			defer stop()
			var buf [maxQuery]byte
			for {
				if err := c.SetDeadline(time.Now().Add(10 * time.Second)); err != nil {
					return
				}
				if _, err := io.ReadFull(c, buf[:2]); err != nil {
					return
				}
				n := int(binary.BigEndian.Uint16(buf[:2]))
				if n > len(buf) || n < 12 {
					return
				}
				if _, err := io.ReadFull(c, buf[:n]); err != nil {
					return
				}
				out := r.answer(ctx, buf[:n], false)
				if out == nil {
					return
				}
				if err := c.SetWriteDeadline(time.Now().Add(2 * time.Second)); err != nil {
					return
				}
				binary.BigEndian.PutUint16(buf[:2], uint16(len(out)))
				frame := net.Buffers{buf[:2], out}
				if _, err := frame.WriteTo(c); err != nil {
					return
				}
			}
		})
	}
}
