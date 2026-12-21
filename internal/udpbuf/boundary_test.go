package udpbuf

import (
	"context"
	"errors"
	"net"
	"syscall"
	"testing"
)

func TestInvalidSocketRequestsReturnErrorsWithoutLiveSockets(t *testing.T) {
	if c, err := ListenUnicast("invalid-network", &net.UDPAddr{}); err == nil || c != nil {
		t.Fatal("invalid relay socket accepted")
	}
	if c, err := DialUDP("invalid-network", nil, &net.UDPAddr{}); err == nil || c != nil {
		t.Fatal("invalid dial accepted")
	}
}

func TestDialRouteHonorsControlAndCancellation(t *testing.T) {
	remote := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 9}
	denied := errors.New("route unavailable")
	var calls int
	control := func(network, address string, raw syscall.RawConn) error {
		calls++
		if network != "udp4" || address != remote.String() || raw == nil {
			t.Errorf("unexpected route %s %s, socket present %t", network, address, raw != nil)
		}
		if calls == 1 {
			return denied
		}
		return nil
	}
	if c, err := DialRoute(t.Context(), remote, control); c != nil || !errors.Is(err, denied) {
		t.Fatalf("rejected socket: %v, %v", c, err)
	}
	c, err := DialRoute(t.Context(), remote, control)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	if calls != 2 || c.RemoteAddr().String() != remote.String() {
		t.Fatalf("control calls %d, peer %v", calls, c.RemoteAddr())
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if c, err := DialRoute(ctx, remote, nil); c != nil || !errors.Is(err, context.Canceled) {
		if c != nil {
			_ = c.Close()
		}
		t.Fatalf("canceled route returned a socket or unexpected error: %v", err)
	}
}
