package s5session

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"strings"
	"testing"
	"testing/synctest"
	"time"
)

var udpLoopback = netip.MustParseAddrPort("127.0.0.1:0")

func udpSocket(t *testing.T) *net.UDPConn {
	t.Helper()
	c, err := net.ListenUDP("udp4", net.UDPAddrFromAddrPort(udpLoopback))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	return c
}

func localUDP(c *net.UDPConn) netip.AddrPort { return c.LocalAddr().(*net.UDPAddr).AddrPort() }

func sendUDP(t *testing.T, c *net.UDPConn, dst netip.AddrPort, b []byte) {
	t.Helper()
	if n, err := c.WriteToUDPAddrPort(b, dst); err != nil || n != len(b) {
		t.Fatalf("UDP write %d/%d: %v", n, len(b), err)
	}
}

func wantUDP(t *testing.T, c *net.UDPConn, want []byte) netip.AddrPort {
	t.Helper()
	if err := c.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 65535)
	n, src, err := c.ReadFromUDPAddrPort(buf)
	if err != nil || !bytes.Equal(buf[:n], want) {
		t.Fatalf("UDP read %d bytes, want %d matching bytes: %v", n, len(want), err)
	}
	return src
}

func TestReverseUDPSourceIsolationAndOrder(t *testing.T) {
	c, s, route := pair(t)
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	p, err := c.Connect(ctx, route)
	if err != nil {
		t.Fatal(err)
	}
	target, other := udpSocket(t), udpSocket(t)
	start := func(name string, dst *net.UDPConn) netip.AddrPort {
		t.Helper()
		revoke, err := c.PublishUDP(name, localUDP(dst))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(revoke)
		f, err := s.ForwardUDP(ctx, udpLoopback, name)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = f.Close() })
		return f.Addr()
	}
	first := start("game/one", target)
	second := start("game/two", other)
	a, b := udpSocket(t), udpSocket(t)
	sendUDP(t, a, first, []byte("a"))
	left := wantUDP(t, target, []byte("a"))
	sendUDP(t, b, first, []byte("b"))
	right := wantUDP(t, target, []byte("b"))
	if left == right {
		t.Fatal("two sources shared a destination socket")
	}
	sendUDP(t, a, second, []byte("other"))
	third := wantUDP(t, other, []byte("other"))
	// A packet from the wrong target must not reach a, even if it knows
	// the address of a's connected socket. Reply to b before a.
	sendUDP(t, other, left, []byte("unexpected"))
	sendUDP(t, target, right, []byte("for b"))
	sendUDP(t, other, third, []byte("second"))
	if wantUDP(t, b, []byte("for b")) != first || wantUDP(t, a, []byte("second")) != second {
		t.Fatal("reply returned through the wrong listener")
	}
	sendUDP(t, target, left, []byte("for a"))
	if wantUDP(t, a, []byte("for a")) != first {
		t.Fatal("reply returned through the wrong listener")
	}
	if err = p.Rotate(ctx); err != nil {
		t.Fatal(err)
	}
	for i := range 8 {
		sendUDP(t, a, first, []byte{byte(i)})
	}
	for i := range 8 {
		if wantUDP(t, target, []byte{byte(i)}) != left {
			t.Fatal("path rotation changed the destination socket")
		}
		sendUDP(t, target, left, []byte{byte(i)})
	}
	for i := range 8 {
		wantUDP(t, a, []byte{byte(i)})
	}
	for _, n := range []int{0, chunk + 1, 65507} {
		d := bytes.Repeat([]byte{0x5a}, n)
		sendUDP(t, a, first, d)
		if wantUDP(t, target, d) != left {
			t.Fatal("source changed")
		}
		sendUDP(t, target, left, d)
		wantUDP(t, a, d)
	}
}

func TestReverseUDPAddressesAndServiceNames(t *testing.T) {
	c, s, _ := pair(t)
	target := netip.MustParseAddrPort("127.0.0.1:1234")
	for _, addr := range []string{"0.0.0.0:53", "[::]:53", "192.0.2.1:53", "10.0.0.1:53", "[::1%lo]:53"} {
		bad := netip.MustParseAddrPort(addr)
		if _, err := c.PublishUDP("svc", bad); !errors.Is(err, ErrDenied) {
			t.Fatalf("target %s: %v", addr, err)
		}
		if _, err := s.ForwardUDP(t.Context(), bad, "svc"); !errors.Is(err, ErrDenied) {
			t.Fatalf("bind %s: %v", addr, err)
		}
	}
	if _, err := c.PublishUDP("svc", udpLoopback); !errors.Is(err, ErrDenied) {
		t.Fatal("accepted a port-zero target")
	}
	for _, name := range []string{"", "white space", "exit/local", strings.Repeat("x", 252)} {
		if _, err := c.PublishUDP(name, target); !errors.Is(err, ErrDenied) {
			t.Fatalf("published invalid name %q", name)
		}
		if _, err := s.ForwardUDP(t.Context(), udpLoopback, name); !errors.Is(err, ErrDenied) {
			t.Fatalf("forwarded invalid name %q", name)
		}
	}
	if _, err := c.Publish("udp/svc", echoService); !errors.Is(err, ErrDenied) {
		t.Fatal("ordinary service shadowed a UDP service")
	}
	if _, err := c.PublishUDP(strings.Repeat("x", 251), target); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := s.ForwardUDP(ctx, udpLoopback, "svc"); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled bind: %v", err)
	}
}

func TestReverseUDPTruncationAndRevocation(t *testing.T) {
	c, s, route := pair(t)
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	if _, err := c.Connect(ctx, route); err != nil {
		t.Fatal(err)
	}
	dst := udpSocket(t)
	revoke, err := c.PublishUDP("svc", localUDP(dst))
	if err != nil {
		t.Fatal(err)
	}
	for _, frame := range [][]byte{{0xff, 0xff}, {0, 3, 1, 2}} {
		st, err := s.Open(ctx, "udp/svc")
		if err != nil {
			t.Fatal(err)
		}
		if err := writeBytes(st, frame); err != nil {
			t.Fatal(err)
		}
		if err := st.CloseWrite(); err != nil {
			t.Fatal(err)
		}
		if err := st.SetReadDeadline(time.Now().Add(4 * time.Second)); err != nil {
			t.Fatal(err)
		}
		if _, err := st.Read(make([]byte, 1)); !errors.Is(err, ErrDenied) {
			t.Fatalf("bad frame did not reset the stream: %v", err)
		}
	}
	f, err := s.ForwardUDP(ctx, udpLoopback, "svc")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	app := udpSocket(t)
	sendUDP(t, app, f.Addr(), []byte("complete"))
	wantUDP(t, dst, []byte("complete"))
	revoke()
	revoke()
	if _, err := s.Open(ctx, "udp/svc"); !errors.Is(err, ErrDenied) {
		t.Fatalf("opened revoked service: %v", err)
	}
	// A reset also has to release the stream already in use by app.
	s.mu.Lock()
	for _, st := range s.streams {
		if st != nil {
			s.mu.Unlock()
			t.Fatal("active stream survived revocation")
		}
	}
	s.mu.Unlock()
}

func TestReverseUDPForwardLifetime(t *testing.T) {
	for _, action := range []string{"cancel", "session", "close"} {
		t.Run(action, func(t *testing.T) {
			c, s, route := pair(t)
			ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
			defer cancel()
			target := udpSocket(t)
			if _, err := c.PublishUDP("svc", localUDP(target)); err != nil {
				t.Fatal(err)
			}
			if _, err := c.Connect(ctx, route); err != nil {
				t.Fatal(err)
			}
			f, err := s.ForwardUDP(ctx, udpLoopback, "svc")
			if err != nil {
				t.Fatal(err)
			}
			sendUDP(t, udpSocket(t), f.Addr(), []byte("active"))
			wantUDP(t, target, []byte("active"))
			switch action {
			case "cancel":
				cancel()
			case "session":
				_ = s.Close()
			case "close":
				_ = f.Close()
			}
			select {
			case <-f.Done():
			case <-time.After(4 * time.Second):
				t.Fatal("forward stuck with active source")
			}
			_ = f.Close()
			ln, err := net.ListenUDP("udp", net.UDPAddrFromAddrPort(f.Addr()))
			if err != nil {
				t.Fatalf("forward left socket bound: %v", err)
			}
			_ = ln.Close()
		})
	}
}

// Exercise the real TCP transport with every source slot occupied. A new
// source cannot take over an existing stream or block its next datagram.
func TestReverseUDPSourceLimit(t *testing.T) {
	c, s, _ := pair(t)
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	ln, err := net.ListenTCP("tcp4", net.TCPAddrFromAddrPort(udpLoopback))
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	accepted := make(chan error, 1)
	go func() {
		conn, err := ln.Accept()
		if err == nil {
			err = s.Accept(ctx, conn)
		}
		accepted <- err
	}()
	dial := func(ctx context.Context) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "tcp", ln.Addr().String())
	}
	if _, err := c.Connect(ctx, dial); err != nil {
		t.Fatal(err)
	}
	if err := <-accepted; err != nil {
		t.Fatal(err)
	}
	dst := udpSocket(t)
	if _, err := c.PublishUDP("svc", localUDP(dst)); err != nil {
		t.Fatal(err)
	}
	f, err := s.ForwardUDP(ctx, udpLoopback, "svc")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	first := udpSocket(t)
	sendUDP(t, first, f.Addr(), []byte("first"))
	back := wantUDP(t, dst, []byte("first"))
	for i := range slots/2 - 1 {
		sendUDP(t, udpSocket(t), f.Addr(), []byte{byte(i)})
		wantUDP(t, dst, []byte{byte(i)})
	}
	if _, err := s.Open(ctx, "udp/svc"); !errors.Is(err, ErrLimit) {
		t.Fatalf("full stream table returned %v", err)
	}
	sendUDP(t, udpSocket(t), f.Addr(), []byte("over capacity"))
	sendUDP(t, first, f.Addr(), []byte("still here"))
	if wantUDP(t, dst, []byte("still here")) != back {
		t.Fatal("original source lost its mapping")
	}
	sendUDP(t, dst, back, []byte("still yours"))
	wantUDP(t, first, []byte("still yours"))
}

func TestReverseUDPIndependentIdleExpiry(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c, s, route := pair(t)
		if _, err := c.Publish("sink", func(_ context.Context, conn net.Conn) {
			_, _ = io.Copy(io.Discard, conn)
		}); err != nil {
			t.Fatal(err)
		}
		if _, err := c.Connect(t.Context(), route); err != nil {
			t.Fatal(err)
		}
		start := func(q chan []byte) <-chan struct{} {
			st, err := s.Open(t.Context(), "sink")
			if err != nil {
				t.Fatal(err)
			}
			done := make(chan struct{})
			go func() {
				defer close(done)
				udpPeer{queue: q}.relay(t.Context(), st)
			}()
			return done
		}
		q := make(chan []byte)
		idle, active := start(make(chan []byte)), start(q)
		synctest.Wait()
		time.Sleep(udpIdle / 2)
		q <- []byte{0, 1, 42}
		synctest.Wait()
		time.Sleep(udpIdle/2 + time.Second)
		synctest.Wait()
		select {
		case <-idle:
		default:
			t.Fatal("idle source kept its stream")
		}
		select {
		case <-active:
			t.Fatal("another source expired the active stream")
		default:
		}
		time.Sleep(udpIdle / 2)
		synctest.Wait()
		select {
		case <-active:
		default:
			t.Fatal("traffic prevented subsequent idle expiry")
		}
	})
}
