package s5session

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"testing"
	"time"

	"golang.org/x/net/proxy"
)

// Use a TCP-shaped transport address so the proxy's success reply can be
// checked without reserving any external ports.
type addressedPipe struct{ net.Conn }

func (addressedPipe) LocalAddr() net.Addr {
	return &net.TCPAddr{IP: net.IPv4(192, 0, 2, 1), Port: 23456}
}

func TestReverseListenerAndExitAuthorization(t *testing.T) {
	c, s, _ := pair(t)
	route := func(context.Context) (net.Conn, error) {
		client, peer := net.Pipe()
		go func() { _ = s.Accept(s.ctx, addressedPipe{peer}) }()
		return client, nil
	}
	ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
	defer cancel()
	if _, err := c.Connect(ctx, route); err != nil {
		t.Fatal(err)
	}
	bind := netip.MustParseAddrPort("127.0.0.1:0")
	ln, err := net.ListenTCP("tcp4", net.TCPAddrFromAddrPort(bind))
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	target := ln.Addr().(*net.TCPAddr).AddrPort()
	go func() {
		for {
			conn, e := ln.Accept()
			if e != nil {
				return
			}
			go func() { defer conn.Close(); _, _ = io.Copy(conn, conn) }()
		}
	}()
	if _, err = c.Publish("tcp/exit/"+target.String(), echoService); !errors.Is(err, ErrDenied) {
		t.Fatal("custom handler shadowed an exit")
	}
	if _, err = c.PublishTCP("exit/192.0.2.1:8080", target); !errors.Is(err, ErrDenied) {
		t.Fatal("service name changed an exit destination")
	}
	remove, err := c.PublishTCP("origin", target)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = s.ForwardTCP(ctx, netip.MustParseAddrPort("0.0.0.0:0"), "origin"); err == nil {
		t.Fatal("public listener")
	}
	f, err := s.ForwardTCP(ctx, bind, "origin")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	direct, err := (&net.Dialer{}).DialContext(ctx, "tcp", f.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer direct.Close()
	echo(t, direct, []byte("forwarded"))
	remove()
	_ = direct.SetReadDeadline(time.Now().Add(time.Second))
	if _, err = direct.Read(make([]byte, 1)); err == nil || isTimeout(err) {
		t.Fatalf("revoked service stayed open: %v", err)
	}
	permit, err := c.AllowExit(target)
	if err != nil {
		t.Fatal(err)
	}
	via, err := ListenSOCKS(ctx, bind, func(user, pass string) bool { return pass == "fixture" && (user == "a" || user == "b") }, func(user string, dst netip.AddrPort) *Session {
		if user != "a" {
			return nil
		}
		return s
	})
	if err != nil {
		t.Fatal(err)
	}
	defer via.Close()
	dial := func(user, pass, endpoint string) (net.Conn, error) {
		d, err := proxy.SOCKS5("tcp", via.Addr().String(), &proxy.Auth{User: user, Password: pass}, proxy.Direct)
		if err != nil {
			t.Fatal(err)
		}
		return d.(proxy.ContextDialer).DialContext(ctx, "tcp", endpoint)
	}
	for _, v := range [][3]string{{"b", "fixture", target.String()}, {"a", "wrong", target.String()}, {"a", "fixture", "localhost:80"}, {"a", "fixture", "192.0.2.1:8080"}} {
		if conn, err := dial(v[0], v[1], v[2]); err == nil {
			_ = conn.Close()
			t.Fatal("unapproved SOCKS exit")
		}
	}
	app, err := dial("a", "fixture", target.String())
	if err != nil {
		t.Fatal(err)
	}
	defer app.Close()
	if bound := app.(interface{ BoundAddr() net.Addr }).BoundAddr(); bound.String() != "0.0.0.0:0" {
		t.Fatalf("unexpected SOCKS bind address: %s", bound)
	}
	echo(t, app, []byte("selected exit"))
	permit()
	if conn, err := dial("a", "fixture", target.String()); err == nil {
		_ = conn.Close()
		t.Fatal("revoked destination")
	}
	permit, err = c.AllowExit(target)
	if err != nil {
		t.Fatal(err)
	}
	defer permit()
	other, err := dial("a", "fixture", target.String())
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	echo(t, other, []byte("before loss"))
	_ = s.Close()
	_ = other.SetReadDeadline(time.Now().Add(time.Second))
	if _, err = other.Read(make([]byte, 1)); err == nil || isTimeout(err) {
		t.Fatalf("SOCKS exit remained active: %v", err)
	}
	if conn, err := dial("a", "fixture", target.String()); err == nil {
		_ = conn.Close()
		t.Fatal("lost exit dialed directly")
	}
	select {
	case <-f.Done():
	case <-time.After(time.Second):
		t.Fatal("forward survived session shutdown")
	}
}

func isTimeout(err error) bool { var e net.Error; return errors.As(err, &e) && e.Timeout() }
