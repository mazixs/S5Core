package udpbuf

import (
	"bytes"
	"fmt"
	"log/slog"
	"net"
	"strings"
	"testing"
)

func TestMonitorAccountsForOnlyItsOwnSocket(t *testing.T) {
	var out bytes.Buffer
	log := slog.New(slog.NewTextHandler(&out, nil))
	listen := func() *net.UDPConn {
		c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = c.Close() })
		return c
	}
	sink, peer := listen(), listen()
	if err := sink.SetReadBuffer(4096); err != nil {
		t.Fatal(err)
	}
	if _, ok := memory(sink); !ok {
		t.Skip("socket memory accounting unavailable")
	}
	var payload [1200]byte
	burst := func() socketMemory {
		for range 64 {
			if _, err := peer.WriteToUDP(payload[:], sink.LocalAddr().(*net.UDPAddr)); err != nil {
				t.Fatal(err)
			}
		}
		info, ok := memory(sink)
		if !ok || info.queued == 0 || info.drops == 0 {
			t.Fatalf("expected a full local receive queue, got %+v", info)
		}
		return info
	}
	m := NewMonitor(log, "target")
	clean := NewMonitor(log, "native_ingress")
	first := burst()
	clean.Finish(peer)
	for range 128 {
		m.Read(sink)
	}
	second := burst()
	for range 128 {
		m.Read(sink)
	}
	if strings.Count(out.String(), "role=target") != 1 {
		t.Fatalf("first report or rate limit: %s", out.String())
	}
	m.Finish(sink)
	m.Finish(sink)
	got := out.String()
	if strings.Contains(got, "native_ingress") || strings.Contains(got, "127.0.") || strings.Count(got, "role=target") != 2 ||
		!strings.Contains(got, fmt.Sprintf("drops=%d ", first.drops)) || !strings.Contains(got, fmt.Sprintf("drops=%d ", second.drops-first.drops)) || m.raised {
		t.Fatalf("unexpected socket reports: %s", got)
	}
}
