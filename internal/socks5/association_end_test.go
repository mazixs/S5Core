package socks5

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"sync"
	"syscall"
	"testing"
	"time"
)

type rejectDeadlineClear struct {
	net.Conn
	err error
}

func (c rejectDeadlineClear) SetDeadline(t time.Time) error {
	if t.IsZero() {
		return c.err
	}
	return c.Conn.SetDeadline(t)
}

func TestUDPDoesNotInheritAnUnclearableHandshakeDeadline(t *testing.T) {
	for _, cmd := range []byte{AssociateCommand, UDPTunnelCommand} {
		s, err := New(&Config{BindIP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		client, server := net.Pipe()
		t.Cleanup(func() { _ = client.Close() })
		want := errors.New("cannot clear deadline")
		finished := make(chan error, 1)
		go func() { finished <- s.ServeConnContext(t.Context(), rejectDeadlineClear{server, want}) }()
		if err := client.SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
			t.Fatal(err)
		}
		// Send each request only after the method selection reply.
		for _, data := range [][]byte{{5, 1, 0}, {5, cmd, 0, 1, 0, 0, 0, 0, 0, 0}} {
			if _, err := client.Write(data); err != nil {
				t.Fatal(err)
			}
			n := 10
			if len(data) == 3 {
				n = 2
			}
			if _, err := io.ReadFull(client, make([]byte, n)); err != nil {
				t.Fatal(err)
			}
		}
		select {
		case err := <-finished:
			if !errors.Is(err, want) {
				t.Fatalf("command %x returned %v", cmd, err)
			}
		case <-time.After(3 * time.Second):
			t.Fatalf("command %x started workers with a stale deadline", cmd)
		}
	}
}

func TestAnAssociationEndIsNamedByItsCause(t *testing.T) {
	for _, c := range []struct {
		err  error
		want string
	}{
		{nil, EndedByClient},
		{fmt.Errorf("tcp read length error: %w", io.EOF), EndedByClient},
		{fmt.Errorf("tcp read frame error: %w", io.ErrUnexpectedEOF), EndedByClient},
		{ErrSessionNotAllowed, EndedByAccount},
		{context.Canceled, EndedByShutdown},
		{fmt.Errorf("tcp read length error: %w", &net.OpError{Op: "read", Net: "tcp",
			Err: os.NewSyscallError("read", syscall.ECONNRESET)}), EndedByReset},
		{fmt.Errorf("tcp write error: %w", &net.OpError{Op: "write", Net: "tcp",
			Err: os.NewSyscallError("write", syscall.EPIPE)}), EndedByReset},
		{fmt.Errorf("tcp read frame error: %w", os.ErrDeadlineExceeded), EndedByTimeout},
		{fmt.Errorf("udp socket read error: %w", net.ErrClosed), EndedByError},
		{errors.New("tunnel write: broken"), EndedByError},
	} {
		if got := associationEnd(c.err); got != c.want {
			t.Errorf("associationEnd(%v) = %q, want %q", c.err, got, c.want)
		}
	}
}

func TestAssociationTimeoutSource(t *testing.T) {
	s, err := New(&Config{})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		err  error
		want string
	}{
		{os.NewSyscallError("read", syscall.ETIMEDOUT), "kernel"},
		{os.ErrDeadlineExceeded, "deadline"},
		{context.DeadlineExceeded, "context"},
		{io.EOF, ""},
	} {
		req := &Request{end: &ConnEnd{}}
		wrapped := fmt.Errorf("control: %w", &net.OpError{Op: "read", Net: "tcp", Err: tc.err})
		s.associationEnded(req, AssociationNative, wrapped, nil)
		if got := req.end.TimeoutSource; got != tc.want || (req.end.ClosedBy == EndedByTimeout) != (tc.want != "") {
			t.Errorf("%v: end=%s source=%q, want %q", tc.err, req.end.ClosedBy, got, tc.want)
		}
	}
}

type associationEnds struct {
	mu   sync.Mutex
	ends [][2]string
	seen chan struct{}
}

func (a *associationEnds) record(kind, reason string) {
	a.mu.Lock()
	a.ends = append(a.ends, [2]string{kind, reason})
	a.mu.Unlock()
	a.seen <- struct{}{}
}

func (a *associationEnds) next(t *testing.T) [2]string {
	t.Helper()
	select {
	case <-a.seen:
	case <-time.After(5 * time.Second):
		t.Fatal("no association end was reported")
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.ends[len(a.ends)-1]
}

func associationEndServer(t *testing.T) (string, *associationEnds, context.CancelFunc) {
	t.Helper()
	ends := &associationEnds{seen: make(chan struct{}, 8)}
	server, err := New(&Config{
		BindIP:           net.ParseIP("127.0.0.1"),
		Logger:           slog.New(slog.NewTextHandler(io.Discard, nil)),
		OnAssociationEnd: ends.record,
	})
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(func() { cancel(); _ = ln.Close() })
	go func() { _ = server.ServeContext(ctx, ln) }()
	return ln.Addr().String(), ends, cancel
}

// Every association that opened is reported once, by its kind and by who
// ended it, and a CONNECT is not an association at all.
func TestTheEndOfEveryAssociationIsReported(t *testing.T) {
	addr, ends, _ := associationEndServer(t)
	anywhere := []byte{0x01, 0, 0, 0, 0, 0, 0}

	for _, c := range []struct {
		command byte
		kind    string
	}{
		{AssociateCommand, AssociationPlain},
		{UDPTunnelCommand, AssociationTunnel},
	} {
		conn, _ := associateThrough(t, addr, c.command, anywhere)
		_ = conn.Close()
		if got, want := ends.next(t), [2]string{c.kind, EndedByClient}; got != want {
			t.Errorf("command 0x%02x ended as %v, want %v", c.command, got, want)
		}
	}

	// A reset is not a close: an association that lost its connection in the
	// middle of a match says so.
	conn, _ := associateThrough(t, addr, UDPTunnelCommand, anywhere)
	_ = conn.(*net.TCPConn).SetLinger(0)
	_ = conn.Close()
	if got, want := ends.next(t), [2]string{AssociationTunnel, EndedByReset}; got != want {
		t.Errorf("a reset tunnel ended as %v, want %v", got, want)
	}
	conn, _ = associateThrough(t, addr, AssociateCommand, anywhere)
	_ = conn.(*net.TCPConn).SetLinger(0)
	_ = conn.Close()
	if got, want := ends.next(t), [2]string{AssociationPlain, EndedByReset}; got != want {
		t.Errorf("a reset association ended as %v, want %v", got, want)
	}
}

func TestAnAssociationTheServerStoppedEndedByShutdown(t *testing.T) {
	addr, ends, stop := associationEndServer(t)
	associateThrough(t, addr, UDPTunnelCommand, []byte{0x01, 0, 0, 0, 0, 0, 0})
	stop()
	if got, want := ends.next(t), [2]string{AssociationTunnel, EndedByShutdown}; got != want {
		t.Errorf("a tunnel of a stopped server ended as %v, want %v", got, want)
	}
}
