package s5client

import (
	"bytes"
	"fmt"
	"io"
	"net"
	"testing"
	"time"

	"github.com/mazixs/S5Core/internal/socks5"
	"github.com/mazixs/S5Core/pkg/nativeudp"
	"github.com/mazixs/S5Core/pkg/veil"
)

func TestNativeSocketDropsSurviveRouteChange(t *testing.T) {
	logs := captureLogs(t)
	keys, err := veil.DeriveDatagram(bytes.Repeat([]byte{7}, 32), bytes.Repeat([]byte{9}, 40), veil.Context{}, veil.RoleClient)
	if err != nil {
		t.Fatal(err)
	}
	sender, old, next := appSocket(t), appSocket(t), appSocket(t)
	n := newNativeClient(old, nativeudp.NewSession(keys), nil)
	defer n.close()
	n.writer = socks5.NewTunnelWriter(io.Discard, nil, nil)
	defer n.writer.Stop()
	key := "native_socket_drops"
	if d := statsOf(n.logStats(false))[key]; d != uint64(0) {
		t.Fatalf("fresh socket: %v", d)
	}
	burst := func(c *net.UDPConn) {
		t.Helper()
		if err := c.SetReadBuffer(1024); err != nil {
			t.Fatal(err)
		}
		var b [1200]byte
		for range 64 {
			if _, err := sender.WriteToUDP(b[:], c.LocalAddr().(*net.UDPAddr)); err != nil {
				t.Fatal(err)
			}
		}
	}
	burst(old)
	first, ok := n.socketDrops(true)
	if !ok || first == 0 {
		t.Fatalf("first socket: %d %v", first, ok)
	}
	candidate := &nativeSocket{datagramConn: next}
	n.sockets = append(n.sockets, candidate)
	n.retire(n.conn.Swap(candidate))
	if d := statsOf(n.logStats(false))[key]; d != first {
		t.Fatalf("after move: %v, want %d", d, first)
	}
	burst(next)
	total, ok := n.socketDrops(true)
	if !ok || total <= first {
		t.Fatalf("cumulative total: %d %v, first %d", total, ok, first)
	}
	control, peer := net.Pipe()
	defer control.Close()
	defer peer.Close()
	stop := (clientParams{}).watchUDP(control, &assocStats{}, n)
	defer stop()
	n.fallbacks.Add(1)
	if !eventually(func() bool {
		return logged(logs, "event=link_quality", "reason=path_fallback", fmt.Sprintf("%s=%d", key, total)) == 1
	}) {
		t.Fatalf("no matching live drop counter: %s", logs.String())
	}
	stop()
	logAssocClosed(assocEnd{by: endApplication}, time.Now(), assocTotals{}, n.logStats)
	if logged(logs, "UDP Tunnel closed", fmt.Sprintf("%s=%d", key, total)) != 1 {
		t.Fatalf("wrong closing count: %s", logs.String())
	}
	// If even one retired socket could not be measured, a partial sum is
	// misleading. Omit the field for the remainder of this association.
	missing := &nativeSocket{datagramConn: &failingProbeSocket{}}
	n.sockets = append(n.sockets, missing)
	n.retire(missing)
	if _, ok := statsOf(n.logStats(true))[key]; ok {
		t.Fatal("partial total reported as measured")
	}
}
