package socks5

import (
	"bytes"
	"context"
	"log/slog"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestDelayedAnswersStayWithTheOriginalAssociation(t *testing.T) {
	listen := func() *net.UDPConn {
		c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = c.Close() })
		return c
	}
	target, other := listen(), listen()
	e, err := newRotatingUDP(net.IPv4(127, 0, 0, 1))
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close()
	old := e.current()
	addr := target.LocalAddr().(*net.UDPAddr).AddrPort()
	e.retryFirstPort(addr, time.Now())
	for range 3 {
		e.sentToTarget(old)
	}
	if !e.retryFirstPort(addr, e.firstSend.Add(700*time.Millisecond)) {
		t.Fatal("missed early retry")
	}
	var readers sync.WaitGroup
	var answer string
	e.drainPrevious(&readers, func(data []byte, _ netip.AddrPort) bool {
		answer = string(data)
		return false
	})
	for _, c := range []*net.UDPConn{other, target} {
		if _, err := c.WriteToUDP([]byte(c.LocalAddr().String()), old.LocalAddr().(*net.UDPAddr)); err != nil {
			t.Fatal(err)
		}
	}
	readers.Wait()
	if answer != target.LocalAddr().String() || e.recvCount() != 0 {
		t.Fatalf("wrong reply %q or pinned the silent port", answer)
	}
}

func TestARotatingSocketOpensAndCloses(t *testing.T) {
	e, err := newRotatingUDP(net.IPv4zero)
	if err != nil {
		t.Fatal(err)
	}
	c := e.current()
	if c == nil {
		t.Fatal("no socket")
	}
	if c.LocalAddr().(*net.UDPAddr).Port == 0 {
		t.Fatal("socket has no port")
	}
	if err := e.Close(); err != nil {
		t.Fatal(err)
	}
	if err := e.Close(); err != nil {
		t.Fatalf("second Close: %v", err)
	}
}

func TestEarlyEgressRetry(t *testing.T) {
	target := netip.MustParseAddrPort("192.0.2.1:1234")
	other := netip.MustParseAddrPort("192.0.2.2:1234")
	for _, tt := range []struct {
		name    string
		next    netip.AddrPort
		replied bool
		want    bool
	}{
		{"silent", target, false, true},
		{"shared", other, false, false},
		{"answered", target, true, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			e, err := newRotatingUDP(net.IPv4zero)
			if err != nil {
				t.Fatal(err)
			}
			defer e.Close()
			old := e.current()
			if e.retryFirstPort(target, time.Now()) {
				t.Fatal("rotated before the first send")
			}
			e.sentToTarget(old)
			e.sentToTarget(old)
			late := e.firstSend.Add(650 * time.Millisecond)
			if e.retryFirstPort(tt.next, late) {
				t.Fatal("rotated after just two sends")
			}
			e.sentToTarget(old)
			if e.retryFirstPort(target, late.Add(-time.Nanosecond)) {
				t.Fatal("rotated before the reply window")
			}
			if tt.replied {
				e.gotReply(old)
			}
			if ok := e.retryFirstPort(target, late); ok != tt.want {
				t.Fatalf("rotation %v, want %v", ok, tt.want)
			}
			if !tt.want {
				return
			}
			if e.current() == old || e.gotReply(old) || e.recvCount() != 0 {
				t.Fatal("late packet from the retired socket pinned a silent replacement")
			}
			for range 3 {
				e.sentToTarget(e.current())
			}
			if e.retryFirstPort(target, e.firstSend.Add(time.Second)) {
				t.Fatal("took more than one early retry")
			}
			if !e.gotReply(e.current()) || e.rotations() != 1 {
				t.Fatal("did not preserve the new socket")
			}
		})
	}
}

// Rotation only arms when nothing has answered, enough has been sent, and the
// socket has sent long enough to see a reply.
func TestTheRotationGate(t *testing.T) {
	e, err := newRotatingUDP(net.IPv4zero)
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close()

	now := time.Now()

	if e.deadLongEnough(now) {
		t.Fatal("armed with nothing sent")
	}
	e.sentToTarget(e.current())
	if e.deadLongEnough(now) {
		t.Fatal("armed below the minimum sent")
	}
	e.sentToTarget(e.current())
	if e.deadLongEnough(e.firstSend.Add(udpRotateWindow - time.Nanosecond)) {
		t.Fatal("first sends did not get a reply window")
	}
	now = e.firstSend.Add(udpRotateWindow)
	if !e.deadLongEnough(now) {
		t.Fatal("did not arm although dead")
	}
	// A single reply disarms it for good.
	e.gotReply(e.current())
	if e.deadLongEnough(now) {
		t.Fatal("still armed after a reply")
	}
}

// A socket that just sent its first datagrams must wait for replies.
func TestAFreshSocketDoesNotRotate(t *testing.T) {
	e, err := newRotatingUDP(net.IPv4zero)
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close()
	e.sentToTarget(e.current())
	e.sentToTarget(e.current())
	if e.deadLongEnough(time.Now()) {
		t.Fatal("armed within the window")
	}
}

// rotate replaces the socket with a new one, counts the rotation, resets the
// sent count and closes the old socket; replaced tells the old socket from the
// current one.
func TestRotateReplacesTheSocket(t *testing.T) {
	e, err := newRotatingUDP(net.IPv4zero)
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close()
	old := e.current()
	e.sentToTarget(e.current())
	e.sentToTarget(e.current())

	ok, err := e.rotate(e.firstSend.Add(udpRotateWindow))
	if err != nil || !ok {
		t.Fatalf("rotate: ok=%v err=%v", ok, err)
	}
	now := e.current()
	if now == old {
		t.Fatal("socket was not replaced")
	}
	if e.rotations() != 1 {
		t.Fatalf("rotations %d, want 1", e.rotations())
	}
	if e.tx != 0 {
		t.Fatalf("sent count %d, want 0 after rotation", e.tx)
	}
	e.sentToTarget(old)
	if e.tx != 0 || !e.firstSend.IsZero() {
		t.Fatal("late send on replaced socket started the new socket reply window")
	}
	if !e.replaced(old) {
		t.Fatal("replaced should see the old socket as replaced")
	}
	if e.replaced(now) {
		t.Fatal("replaced should not see the current socket as replaced")
	}
	// The old socket is closed: a read returns at once with an error.
	_ = old.SetReadDeadline(time.Now().Add(time.Second))
	if _, _, err := old.ReadFromUDPAddrPort(make([]byte, 1)); err == nil {
		t.Fatal("old socket was left open")
	}
}

// Only the first reply is reported as such, so the reader logs a revival once.
func TestOnlyTheFirstReplyIsTheFirst(t *testing.T) {
	e, err := newRotatingUDP(net.IPv4zero)
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close()
	if !e.gotReply(e.current()) {
		t.Fatal("the first reply was not reported as the first")
	}
	if e.gotReply(e.current()) {
		t.Fatal("the second reply was reported as the first")
	}
	if e.recvCount() != 2 {
		t.Fatalf("replies %d, want 2", e.recvCount())
	}
}

// A closed association does not rotate, and replaced reports no rotation, so
// the reader takes the closed socket's error as the end it is.
func TestAClosedEgressDoesNotRotate(t *testing.T) {
	e, err := newRotatingUDP(net.IPv4zero)
	if err != nil {
		t.Fatal(err)
	}
	c := e.current()
	_ = e.Close()
	if ok, err := e.rotate(time.Now()); ok || err != nil {
		t.Fatalf("rotate after close: ok=%v err=%v", ok, err)
	}
	if e.replaced(c) {
		t.Fatal("a closed association is not a rotation")
	}
}

// The watcher rotates a dead socket and stops once a reply comes.
func TestTheWatcherRotatesUntilAReplyComes(t *testing.T) {
	e, err := newRotatingUDP(net.IPv4zero)
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close()
	// Give the first sends an expired reply window so the first tick arms.
	e.sentToTarget(e.current())
	e.sentToTarget(e.current())
	e.firstSend = time.Now().Add(-2 * time.Second)

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	var rotations atomic.Int64
	done := make(chan struct{})
	go func() {
		watchDeadEgress(ctx, e, func(int) {
			// Simulate a reply arriving on the fresh socket, which must stop
			// the watcher after this one rotation.
			rotations.Add(1)
			e.gotReply(e.current())
		})
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("watcher did not return")
	}
	if got := rotations.Load(); got != 1 {
		t.Fatalf("rotated %d times, want exactly 1 before the reply stopped it", got)
	}
	if e.rotations() != 1 {
		t.Fatalf("rotations %d, want 1", e.rotations())
	}
}

// A destination that never answers gets exactly udpRotateMax draws, no more.
func TestTheWatcherGivesUpAfterTheLastDraw(t *testing.T) {
	e, err := newRotatingUDP(net.IPv4zero)
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close()
	arm := func() {
		e.sentToTarget(e.current())
		e.sentToTarget(e.current())
		e.firstSend = time.Now().Add(-2 * time.Second)
	}
	arm()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	var rotations atomic.Int64
	done := make(chan struct{})
	go func() {
		watchDeadEgress(ctx, e, func(int) {
			rotations.Add(1)
			// The application keeps retrying on the new socket, and it stays
			// as silent as the last.
			arm()
		})
		close(done)
	}()
	select {
	case <-done:
	case <-ctx.Done():
		t.Fatal("watcher did not give up before the context ended")
	}
	if got := rotations.Load(); got != udpRotateMax {
		t.Fatalf("rotated %d times, want %d", got, udpRotateMax)
	}
	if e.rotations() != udpRotateMax {
		t.Fatalf("rotations %d, want %d", e.rotations(), udpRotateMax)
	}
}

// The first reply after a rotation is one Info line with the count; a reply
// without a rotation and every later reply log nothing.
func TestTheFirstReplyAfterARotationIsOneInfoLine(t *testing.T) {
	var buf bytes.Buffer
	log := slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelInfo}))

	quiet, err := newRotatingUDP(net.IPv4zero)
	if err != nil {
		t.Fatal(err)
	}
	defer quiet.Close()
	quiet.replied(quiet.current(), log)
	if buf.Len() != 0 {
		t.Fatalf("a reply without a rotation logged: %s", buf.String())
	}

	e, err := newRotatingUDP(net.IPv4zero)
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close()
	e.sentToTarget(e.current())
	e.sentToTarget(e.current())
	if ok, err := e.rotate(e.firstSend.Add(udpRotateWindow)); !ok || err != nil {
		t.Fatalf("rotate: ok=%v err=%v", ok, err)
	}
	e.replied(e.current(), log)
	e.replied(e.current(), log)
	lines := strings.Split(strings.TrimSpace(buf.String()), "\n")
	if len(lines) != 1 {
		t.Fatalf("got %d lines, want 1: %s", len(lines), buf.String())
	}
	if !strings.Contains(lines[0], "level=INFO") || !strings.Contains(lines[0], "answered after rotation") || !strings.Contains(lines[0], "rotations=1") {
		t.Fatalf("unexpected line: %s", lines[0])
	}
}
