package udpbuf

import (
	"bytes"
	"fmt"
	"log/slog"
	"net"
	"strings"
	"testing"
)

func TestServerQueuesStartAtEightMiBOrKernelLimit(t *testing.T) {
	if serverWant != 4<<20 {
		t.Fatalf("unexpected request %d", serverWant)
	}
	initial, err := probe(serverWant)
	if err != nil {
		t.Fatal(err)
	}
	// Keep a third socket open to cover the former two-socket expansion limit.
	for _, listen := range []func(string, *net.UDPAddr) (*net.UDPConn, error){ListenServerUDP, ListenUnicast, ListenUnicast} {
		c, err := listen("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = c.Close() })
		mem, ok := memory(c)
		if !ok {
			t.Skip("socket memory accounting unavailable")
		}
		if int(mem.capacity) != initial.Bytes || (initial.Bytes != 8<<20 && initial.Bytes != 2*min(serverWant, initial.Limit)) {
			t.Fatalf("initial capacity %d, probe %+v", mem.capacity, initial)
		}
		t.Logf("initial capacity %d, queued %d", mem.capacity, mem.queued)
	}
}

func TestMonitorFinishOnClosedSocket(t *testing.T) {
	c, err := ListenUnicast("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	m := NewMonitor(nil, "target")
	if err := c.Close(); err != nil {
		t.Fatal(err)
	}
	m.Finish(c)
	m.Finish(c)
	if _, ok := memory(c); ok {
		t.Fatal("read counters on a closed descriptor")
	}
}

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
		!strings.Contains(got, fmt.Sprintf("drops=%d ", first.drops)) || !strings.Contains(got, fmt.Sprintf("drops=%d ", second.drops-first.drops)) {
		t.Fatalf("unexpected socket reports: %s", got)
	}
}
