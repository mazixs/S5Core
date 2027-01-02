package main

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestEchoSourceAllowlist(t *testing.T) {
	sources := allowed{netip.MustParsePrefix("192.0.2.1/32"), netip.MustParsePrefix("2001:db8::1/128")}
	for ip, want := range map[string]bool{
		"127.0.0.1": true, "::1": true, "192.0.2.1": true, "::ffff:192.0.2.1": true,
		"192.0.2.2": false, "2001:db8::1": true, "2001:db8::2": false,
	} {
		if got := sources.ok(&net.UDPAddr{IP: net.ParseIP(ip), Port: 6789}); got != want {
			t.Errorf("allow(%s) = %v, want %v", ip, got, want)
		}
	}
}

// Feed the real echo loop two remote addresses without relying on an
// external interface or a timeout to establish that no reply was sent.
type scriptedEchoSocket struct {
	sources []netip.AddrPort
	replies []netip.AddrPort
	done    chan struct{}
}

func (*scriptedEchoSocket) LocalAddr() net.Addr { return &net.UDPAddr{} }

func (s *scriptedEchoSocket) ReadFromUDPAddrPort(b []byte) (int, netip.AddrPort, error) {
	if len(s.sources) == 0 {
		close(s.done)
		return 0, netip.AddrPort{}, net.ErrClosed
	}
	from := s.sources[0]
	s.sources = s.sources[1:]
	copy(b[16:], tickMarker)
	return 120, from, nil
}

func (s *scriptedEchoSocket) WriteToUDPAddrPort(b []byte, to netip.AddrPort) (int, error) {
	s.replies = append(s.replies, to)
	return len(b), nil
}

func TestUDPEchoFiltersEachSourceBeforeReply(t *testing.T) {
	denied := netip.MustParseAddrPort("192.0.2.2:40000")
	permitted := netip.MustParseAddrPort("192.0.2.1:40001")
	for _, timed := range []bool{false, true} {
		socket := &scriptedEchoSocket{sources: []netip.AddrPort{denied, permitted}, done: make(chan struct{})}
		startUDPEcho(socket, allowed{netip.PrefixFrom(permitted.Addr(), 32)}, timed)
		select {
		case <-socket.done:
		case <-time.After(2 * time.Second):
			t.Fatalf("timed=%t: echo loop stopped consuming packets", timed)
		}
		if len(socket.replies) != 1 || socket.replies[0] != permitted {
			t.Errorf("timed=%t: replies sent to %v, want only %v", timed, socket.replies, permitted)
		}
	}
}

func TestTimedUDPEcho(t *testing.T) {
	server, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	o := origin{UDPEcho: startUDPEcho(server, nil, true), UDPOnly: true}
	b, err := json.Marshal(o)
	if err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(t.TempDir(), "origin.json")
	if err := os.WriteFile(file, b, 0o600); err != nil {
		t.Fatal(err)
	}
	remote := loadOrigin(file)
	if !remote.UDPOnly || remote.TCPEcho != "" || remote.CertPEM != "" || remote.roots != nil {
		t.Fatalf("unexpected UDP descriptor %s", b)
	}
	c, err := net.DialTimeout("udp4", remote.UDPEcho, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if err := c.SetDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	for _, size := range []int{120, 200, 31, 64} {
		request := make([]byte, size)
		binary.BigEndian.PutUint64(request[8:], 123)
		if size != 64 {
			copy(request[16:], tickMarker)
		}
		if _, err := c.Write(request); err != nil {
			t.Fatal(err)
		}
		buf := make([]byte, size+1)
		n, err := c.Read(buf)
		if err != nil || n != size {
			t.Fatalf("echo size %d, want %d, err=%v", n, size, err)
		}
		if size == 120 || size == 200 {
			if binary.BigEndian.Uint64(buf[24:]) == 0 {
				t.Fatal("origin did not record the tick")
			}
			clear(buf[24:32])
		}
		if !bytes.Equal(buf[:n], request) {
			t.Fatalf("UDP echo changed the payload of %d-byte packet", size)
		}
	}
}

func TestOriginAndClientArrivalOrder(t *testing.T) {
	g := newGameStream(&prober{}, "", 5, 64, 200, gameShape{})
	g.originAt = make([]time.Duration, g.n)
	g.offered = g.n
	r := new(tickReplies)
	// The origin saw 0, 2, 1, 3. Replies reached the client in order.
	// The duplicate of tick 1 must not replace its initial timestamp.
	for _, tick := range [][2]int{{0, 10}, {1, 32}, {1, 11}, {2, 20}, {3, 40}} {
		seq, at := tick[0], tick[1]
		sent := g.epoch.UnixNano()
		g.sentAt[seq].Store(sent)
		buf := make([]byte, g.size)
		binary.BigEndian.PutUint64(buf, uint64(seq))
		binary.BigEndian.PutUint64(buf[8:], uint64(sent))
		copy(buf[16:], tickMarker)
		stampTick(buf, time.Duration(at)*time.Millisecond)
		r.packets = append(r.packets, tickReply{wire: buf})
	}
	g.receive(r)
	st, _ := g.summary()
	for key, want := range map[string]float64{
		"origin_ticks": 4, "origin_reordered_pct": 25, "reordered_pct": 0,
		"origin_gap_p95_ms": 10, "origin_gap_p99_ms": 10, "loss_pct": 20,
	} {
		if v, ok := st.Extra[key]; !ok || v != want {
			t.Errorf("%s=%v, want %v", key, v, want)
		}
	}
}

func TestUDPOnlyScenarios(t *testing.T) {
	games := []scenario{{name: "game/64hz-200b"}, {name: "game/voice-50hz-120b"}}
	if !udpGamesOnly(games) || udpGamesOnly(nil) {
		t.Fatal("wrong UDP game selection")
	}
	for _, name := range []string{"http/large", "game/tcp-64hz-200b", quicTicksName, "game/64hz-200b-upload", "game/64hz-200b-wake"} {
		if udpGamesOnly(append(games, scenario{name: name})) {
			t.Errorf("UDP-only origin allowed %s", name)
		}
	}
}
