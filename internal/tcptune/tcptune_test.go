package tcptune

import (
	"bytes"
	"errors"
	"log/slog"
	"net"
	"strings"
	"syscall"
	"testing"
	"time"
)

type netConnWrapper struct{ net.Conn }

func (w netConnWrapper) NetConn() net.Conn { return w.Conn }

type unwrapWrapper struct{ net.Conn }

func (w unwrapWrapper) Unwrap() net.Conn { return w.Conn }

// syscallOnly is a socket the walk finds only as a syscall.Conn.
type syscallOnly struct {
	net.Conn
	sc syscall.Conn
}

func (s syscallOnly) SyscallConn() (syscall.RawConn, error) { return s.sc.SyscallConn() }

func tcpPair(t testing.TB) (*net.TCPConn, *net.TCPConn) {
	t.Helper()
	return tcpPairWithDialer(t, &net.Dialer{})
}

func tunnelDialer(t *testing.T) *net.Dialer {
	return &net.Dialer{Control: LimitTunnelTCP(nil, func(err error) { t.Error(err) })}
}

func tcpPairWithDialer(t testing.TB, dialer *net.Dialer) (*net.TCPConn, *net.TCPConn) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	accepted := make(chan net.Conn, 1)
	go func() {
		c, _ := ln.Accept()
		accepted <- c
	}()
	c, err := dialer.DialContext(t.Context(), "tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	s := <-accepted
	if s == nil {
		t.Fatal("accept failed")
	}
	t.Cleanup(func() { _ = c.Close(); _ = s.Close() })
	return c.(*net.TCPConn), s.(*net.TCPConn)
}

func TestTheWalkReachesTheSocketThroughEveryWrapper(t *testing.T) {
	c, _ := tcpPair(t)
	wrapped := netConnWrapper{unwrapWrapper{netConnWrapper{c}}}
	sc, err := Socket(wrapped)
	if err != nil {
		t.Fatal(err)
	}
	if sc != c {
		t.Fatalf("walk stopped at %T, not at the socket", sc)
	}
}

func TestAPipeHasNoSocket(t *testing.T) {
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	if _, err := ForDatagrams(netConnWrapper{a}); !errors.Is(err, ErrNoSocket) {
		t.Fatalf("got %v, want ErrNoSocket", err)
	}
}

func debugLogger(w *bytes.Buffer) *slog.Logger {
	return slog.New(slog.NewTextHandler(w, &slog.HandlerOptions{Level: slog.LevelDebug}))
}

func TestTheTunerSaysThereIsNoSocket(t *testing.T) {
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	var log bytes.Buffer
	Tuner(debugLogger(&log))(a)
	if out := log.String(); !strings.Contains(out, "no socket to tune") {
		t.Fatalf("log: %q", out)
	}
}

func TestAWrapperCycleEnds(t *testing.T) {
	var loop cycle
	loop.next = &loop
	if _, err := Socket(&loop); !errors.Is(err, ErrNoSocket) {
		t.Fatalf("got %v, want ErrNoSocket", err)
	}
}

type cycle struct {
	net.Conn
	next *cycle
}

func (c *cycle) NetConn() net.Conn { return c.next }

func TestAStreamBoundNeedsASocketOnlyWhenAskedFor(t *testing.T) {
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	if err := ForStream(a, 0); err != nil {
		t.Fatalf("zero leaves the kernel's rule and asks nothing of the connection: %v", err)
	}
	if err := ForStream(netConnWrapper{a}, time.Second); !errors.Is(err, ErrNoSocket) {
		t.Fatalf("a pipe has no socket: %v", err)
	}
}
