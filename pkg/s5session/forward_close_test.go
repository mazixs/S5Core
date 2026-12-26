package s5session

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"testing"
	"testing/synctest"
	"time"

	"golang.org/x/net/proxy"
)

// The service has sent its FIN. Its receive side is a synchronous pipe,
// so the last write cannot complete until the test explicitly reads it.
type halfClosedService struct{ net.Conn }

func (halfClosedService) Read([]byte) (int, error) { return 0, io.EOF }
func (halfClosedService) CloseWrite() error        { return nil }

func TestReverseTCPDrain(t *testing.T) {
	for _, action := range []string{"read", "revoke", "timeout", "idle"} {
		t.Run(action, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				c, s, route := pair(t)
				a, b := net.Pipe()
				defer a.Close()
				defer b.Close()
				done := make(chan struct{})
				revoke, err := c.Publish("push", func(ctx context.Context, conn net.Conn) {
					defer close(done)
					defer a.Close()
					bridge(ctx, conn, halfClosedService{a})
				})
				if err != nil {
					t.Fatal(err)
				}
				if _, err = c.Connect(t.Context(), route); err != nil {
					t.Fatal(err)
				}
				st, err := s.Open(t.Context(), "push")
				if err != nil {
					t.Fatal(err)
				}
				if _, err = st.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
					t.Fatalf("expected service FIN, got %v", err)
				}
				// An idle peer leaves the remaining copy blocked on Read.
				// Sending the last bytes instead blocks it on the service Write.
				if action != "idle" {
					if _, err = st.Write([]byte("final")); err != nil {
						t.Fatal(err)
					}
					if err = st.CloseWrite(); err != nil {
						t.Fatal(err)
					}
				}
				synctest.Wait()
				if action == "timeout" || action == "idle" {
					time.Sleep(29 * time.Second)
					synctest.Wait()
				}
				select {
				case <-done:
					t.Fatal("bridge closed before the drain deadline")
				default:
				}
				switch action {
				case "read":
					body, err := io.ReadAll(b)
					if err != nil || string(body) != "final" {
						t.Fatalf("destination got %q, err=%v", body, err)
					}
				case "revoke":
					revoke()
				case "timeout", "idle":
					time.Sleep(2 * time.Second)
				}
				synctest.Wait()
				select {
				case <-done:
				default:
					t.Fatal("bridge still owns the service socket")
				}
			})
		})
	}
}

func TestReverseTCPPropagatesTargetReset(t *testing.T) {
	c, s, route := pair(t)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	ln, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	if _, err = c.PublishTCP("service", ln.Addr().(*net.TCPAddr).AddrPort()); err != nil {
		t.Fatal(err)
	}
	if _, err = c.Connect(ctx, route); err != nil {
		t.Fatal(err)
	}
	f, err := s.ForwardTCP(ctx, netip.MustParseAddrPort("127.0.0.1:0"), "service")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	app, err := (&net.Dialer{}).DialContext(ctx, "tcp", f.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer app.Close()
	deadline, _ := ctx.Deadline()
	_ = ln.SetDeadline(deadline)
	_ = app.SetDeadline(deadline)
	tcp, err := ln.AcceptTCP()
	if err != nil {
		t.Fatal(err)
	}
	defer tcp.Close()
	if _, err = tcp.Write([]byte("partial")); err != nil {
		t.Fatal(err)
	}
	if _, err = io.ReadFull(app, make([]byte, 7)); err != nil {
		t.Fatal(err)
	}
	if err = tcp.SetLinger(0); err != nil {
		t.Fatal(err)
	}
	if err = tcp.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err = app.Read(make([]byte, 1)); err == nil || errors.Is(err, io.EOF) || isTimeout(err) {
		t.Fatalf("truncated stream ended with %v", err)
	}
}

func TestReverseSOCKSRevokeAfterFIN(t *testing.T) {
	testReverseRevokeAfterFIN(t, true)
}

func TestReverseTCPRevokeAfterFIN(t *testing.T) {
	testReverseRevokeAfterFIN(t, false)
}

func testReverseRevokeAfterFIN(t *testing.T, socks bool) {
	c, s, route := pair(t)
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	ln, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	deadline, _ := ctx.Deadline()
	_ = ln.SetDeadline(deadline)
	target := ln.Addr().(*net.TCPAddr).AddrPort()
	publish := func() (func(), error) {
		if socks {
			return c.AllowExit(target)
		}
		return c.PublishTCP("service", target)
	}
	revoke, err := publish()
	if err != nil {
		t.Fatal(err)
	}
	if _, err = c.Connect(ctx, route); err != nil {
		t.Fatal(err)
	}
	bind := netip.MustParseAddrPort("127.0.0.1:0")
	var dial func() (net.Conn, error)
	if socks {
		via, err := ListenSOCKS(ctx, bind,
			func(user, pass string) bool { return user == "a" && pass == "test" },
			func(_ string, dst netip.AddrPort) *Session {
				if dst != target {
					return nil
				}
				return s
			})
		if err != nil {
			t.Fatal(err)
		}
		defer via.Close()
		d, err := proxy.SOCKS5("tcp", via.Addr().String(), &proxy.Auth{User: "a", Password: "test"}, proxy.Direct)
		if err != nil {
			t.Fatal(err)
		}
		dial = func() (net.Conn, error) {
			return d.(proxy.ContextDialer).DialContext(ctx, "tcp", target.String())
		}
	} else {
		via, err := s.ForwardTCP(ctx, bind, "service")
		if err != nil {
			t.Fatal(err)
		}
		defer via.Close()
		dial = func() (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "tcp", via.Addr().String())
		}
	}
	// Every local reader has seen EOF but can still send more data.
	for range slots / 2 {
		app, err := dial()
		if err != nil {
			t.Fatal(err)
		}
		defer app.Close()
		tcp, err := ln.AcceptTCP()
		if err != nil {
			t.Fatal(err)
		}
		defer tcp.Close()
		if err = tcp.CloseWrite(); err != nil {
			t.Fatal(err)
		}
		_ = app.SetReadDeadline(deadline)
		if _, err = app.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
			t.Fatalf("expected target half-close, got %v", err)
		}
	}
	revoke()
	if _, err = publish(); err != nil {
		t.Fatal(err)
	}
	// A local TCP handshake can succeed even when all forward slots are
	// occupied. Require a byte from the newly published target.
	go func() {
		tcp, err := ln.AcceptTCP()
		if err != nil {
			return
		}
		defer tcp.Close()
		_ = tcp.SetWriteDeadline(deadline)
		_, _ = tcp.Write([]byte("!"))
	}()
	for {
		app, err := dial()
		if err == nil {
			_ = app.SetReadDeadline(deadline)
			var b [1]byte
			_, err = io.ReadFull(app, b[:])
			app.Close()
			if err == nil && b[0] == '!' {
				return
			}
		}
		if ctx.Err() != nil {
			t.Fatalf("no response from target after revoke: %v", err)
		}
		time.Sleep(10 * time.Millisecond)
	}
}
