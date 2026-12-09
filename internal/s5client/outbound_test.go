package s5client

import (
	"context"
	"errors"
	"net"
	"sync"
	"testing"
)

// dialLog records every outbound connection the client attempts. Because the
// binary has exactly one dialler, an empty log is proof that nothing went out
// - not merely that the one call the test knew about was skipped.
type dialLog struct {
	mu    sync.Mutex
	addrs []string
}

func (l *dialLog) record(addr string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.addrs = append(l.addrs, addr)
}

func (l *dialLog) seen() []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return append([]string(nil), l.addrs...)
}

var errHookedDial = errors.New("dial blocked by the test hook")

// hookDials replaces the client's only outbound dialler for the duration of
// one test.
func hookDials(t *testing.T) *dialLog {
	t.Helper()
	log := &dialLog{}
	original := dialOutbound
	dialOutbound = func(ctx context.Context, network, addr string) (net.Conn, error) {
		log.record(addr)
		return nil, errHookedDial
	}
	t.Cleanup(func() { dialOutbound = original })
	return log
}

// The upstream address comes from the caller.
func TestTheTunnelUsesTheSameDialler(t *testing.T) {
	log := hookDials(t)

	if _, err := dialServer(clientParams{ServerAddr: "198.51.100.7:1443"}); !errors.Is(err, errHookedDial) {
		t.Fatalf("dialServer bypassed the hook: %v", err)
	}
	if addrs := log.seen(); len(addrs) != 1 || addrs[0] != "198.51.100.7:1443" {
		t.Fatalf("dialServer dialled %v, want the server address once", addrs)
	}
}
