package s5server

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/mazixs/S5Core/internal/quality"
	"github.com/mazixs/S5Core/internal/socks5"
	"github.com/mazixs/S5Core/internal/udpframe"
	"github.com/mazixs/S5Core/pkg/nativeudp"
	"github.com/mazixs/S5Core/pkg/obfs"
	"github.com/mazixs/S5Core/pkg/veil"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"
)

func TestNativeUDPAndTCPFallbackShareAnAssociation(t *testing.T) {
	t.Run("system egress", func(t *testing.T) {
		testNativeUDPAndTCPFallback(t, nil)
	})
	t.Run("fixed egress", func(t *testing.T) {
		testNativeUDPAndTCPFallback(t, secondLoopbackIP(t))
	})
}

func testNativeUDPAndTCPFallback(t *testing.T, egress net.IP) {
	t.Helper()
	reader := sdkmetric.NewManualReader()
	tel, err := InitTelemetry(sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader)))
	if err != nil {
		t.Fatal(err)
	}
	cfg := Config{
		Telemetry: tel,
		Port:      anyPort, ListenIP: "127.0.0.1", RequireAuth: false,
		ReadTimeout: 30 * time.Second, WriteTimeout: 30 * time.Second,
		ObfsEnabled: true, ObfsPort: anyPort, ObfsPSK: testPSK,
		ObfsMaxPadding: 32, ObfsMTU: 1400, UDPPort: reserveUDPPort(t),
	}
	var opts ServerOptions
	if egress != nil {
		opts.EgressIP = egress.String()
	}
	srv := startServerWithOptions(t, cfg, opts)
	obfsPort := obfsPortOf(t, srv)
	echo, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
	if err != nil {
		t.Fatal(err)
	}
	defer echo.Close()
	sources := make(chan netip.Addr, 2)
	go func() {
		var b [2048]byte
		for {
			n, peer, err := echo.ReadFromUDPAddrPort(b[:])
			if err != nil {
				return
			}
			select {
			case sources <- peer.Addr().Unmap():
			default:
			}
			_, _ = echo.WriteToUDPAddrPort(b[:n], peer)
		}
	}()

	stream, err := dialObfs(t, "127.0.0.1:"+obfsPort)
	if err != nil {
		t.Fatal(err)
	}
	defer stream.Close()
	if code := socksOver(t, stream, socks5.UDPNativeCommand, []byte{1, 0, 0, 0, 0, 0, 0}); code != 0 {
		t.Fatalf("native reply code %d", code)
	}
	streamBefore := counterValue(t, reader, "s5core_tcp_stream_bytes_in")
	_ = stream.SetDeadline(time.Time{})
	keys, err := obfs.DatagramKeysOf(stream)
	if err != nil {
		t.Fatal(err)
	}
	client := nativeudp.NewSession(keys)
	hub := srv.nativeHub.Load()
	if hub == nil {
		t.Fatal("native hub missing")
	}
	udp, err := net.DialUDP("udp", nil, &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: hub.Port()})
	if err != nil {
		t.Fatal(err)
	}
	defer udp.Close()
	_ = udp.SetDeadline(time.Now().Add(3 * time.Second))
	wire, err := client.Seal(nil, nativeudp.KindProbe, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := udp.Write(wire); err != nil {
		t.Fatal(err)
	}
	var b [2048]byte
	n, err := udp.Read(b[:])
	if err != nil {
		t.Fatal(err)
	}
	p, err := client.Open(b[:n])
	if err != nil || p.Kind != nativeudp.KindProbeAck {
		t.Fatalf("probe: %v %+v", err, p)
	}
	want := bytes.Repeat([]byte{'g'}, 100)
	body := socksDatagram(&socks5.AddrSpec{IP: net.ParseIP("127.0.0.1"), Port: echo.LocalAddr().(*net.UDPAddr).Port}, want)
	wire, err = client.Seal(nil, nativeudp.KindData, body)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := udp.Write(wire); err != nil {
		t.Fatal(err)
	}
	n, err = udp.Read(b[:])
	if err != nil {
		t.Fatal(err)
	}
	p, err = client.Open(b[:n])
	if err != nil || p.Kind != nativeudp.KindData || !bytes.HasSuffix(p.Data, want) {
		t.Fatalf("native response: %v %+v", err, p)
	}
	// A datagram by 0x83 on the same association reaches its target, and the
	// answer stays native: the client sends by 0x83 what is too big for
	// native, and the answers used to follow it to TCP for as long as the
	// client sent nothing native (finding 1 of the third review).
	want = bytes.Repeat([]byte{'t'}, 100)
	body = socksDatagram(&socks5.AddrSpec{IP: net.ParseIP("127.0.0.1"), Port: echo.LocalAddr().(*net.UDPAddr).Port}, want)
	frame := make([]byte, 2+len(body))
	binary.BigEndian.PutUint16(frame[:2], uint16(len(body)))
	copy(frame[2:], body)
	if _, err := stream.Write(frame); err != nil {
		t.Fatal(err)
	}
	_ = udp.SetReadDeadline(time.Now().Add(3 * time.Second))
	n, err = udp.Read(b[:])
	if err != nil {
		t.Fatalf("the answer to a datagram by 0x83 did not come native: %v", err)
	}
	if p, err = client.Open(b[:n]); err != nil || p.Kind != nativeudp.KindData || !bytes.HasSuffix(p.Data, want) {
		t.Fatalf("native answer: %v %+v", err, p)
	}
	for range 2 {
		if got := <-sources; egress != nil && !egress.Equal(got.AsSlice()) {
			t.Errorf("target saw UDP source %s, want %s", got, egress)
		}
	}
	_ = stream.Close()
	for until := time.Now().Add(3 * time.Second); srv.connsEnded.Load() == 0 && time.Now().Before(until); {
		time.Sleep(time.Millisecond)
	}
	for _, metric := range []string{"s5core_traffic_bytes_in", "s5core_traffic_bytes_out"} {
		if got := counterValue(t, reader, metric); got != 200 {
			t.Fatalf("%s=%d, want 200", metric, got)
		}
	}
	if got := counterValue(t, reader, "s5core_tcp_stream_bytes_in") - streamBefore; got != 112 {
		t.Fatalf("TCP stream delta=%d, want one fallback frame of 112 bytes", got)
	}
}

func TestNativeUDPMetricsHaveOnlyFixedOutcomes(t *testing.T) {
	reader := sdkmetric.NewManualReader()
	tel, err := InitTelemetry(sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader)))
	if err != nil {
		t.Fatal(err)
	}
	hub, err := nativeudp.Listen("127.0.0.1:0", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer hub.Close()
	registration, err := registerNativeMetrics(tel, hub, new(socks5.NativeCounters))
	if err != nil {
		t.Fatal(err)
	}
	defer registration.Unregister()
	var rm metricdata.ResourceMetrics
	if err := reader.Collect(context.Background(), &rm); err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	outcomes := []string{"accepted", "tag", "replay", "auth", "read_error", "data_enqueued", "probe_ack_write_error"}
	for _, sm := range rm.ScopeMetrics {
		for _, m := range sm.Metrics {
			switch m.Name {
			case "s5core_native_udp_packets_total":
				sum, ok := m.Data.(metricdata.Sum[int64])
				if !ok || len(sum.DataPoints) != len(outcomes) {
					t.Fatalf("packet metric: %T %+v", m.Data, m.Data)
				}
				for _, p := range sum.DataPoints {
					if p.Attributes.Len() != 1 || p.Value != 0 {
						t.Fatalf("packet labels or value: %+v", p)
					}
					value, ok := p.Attributes.Value("outcome")
					if !ok {
						t.Fatalf("missing outcome: %+v", p)
					}
					seen[value.AsString()] = true
				}
			case "s5core_native_udp_sessions":
				gauge, ok := m.Data.(metricdata.Gauge[int64])
				if !ok || len(gauge.DataPoints) != 1 || gauge.DataPoints[0].Attributes.Len() != 0 {
					t.Fatalf("sessions metric: %T %+v", m.Data, m.Data)
				}
			case "s5core_native_udp_lost_total", "s5core_native_udp_late_total":
				sum, ok := m.Data.(metricdata.Sum[int64])
				if !ok || !sum.IsMonotonic || len(sum.DataPoints) != 1 || sum.DataPoints[0].Attributes.Len() != 0 || sum.DataPoints[0].Value != 0 {
					t.Fatalf("%s: %T %+v", m.Name, m.Data, m.Data)
				}
				seen[m.Name] = true
			case "s5core_native_udp_datagrams_total", "s5core_native_udp_route_events_total", "s5core_native_udp_stream_drops_total", "s5core_native_udp_queue_drops_total":
				sum, ok := m.Data.(metricdata.Sum[int64])
				if !ok {
					t.Fatalf("%s: %T", m.Name, m.Data)
				}
				for _, p := range sum.DataPoints {
					if p.Value != 0 {
						t.Fatalf("%s value: %+v", m.Name, p)
					}
					var labels []string
					for _, kv := range p.Attributes.ToSlice() {
						labels = append(labels, string(kv.Key)+"="+kv.Value.AsString())
					}
					seen[m.Name+" "+strings.Join(labels, ",")] = true
				}
			}
		}
	}
	for _, label := range outcomes {
		if !seen[label] {
			t.Fatalf("outcome %q missing: %+v", label, seen)
		}
	}
	fixed := []string{
		"s5core_native_udp_datagrams_total direction=to_client,path=native",
		"s5core_native_udp_datagrams_total direction=to_client,path=tcp_oversize",
		"s5core_native_udp_datagrams_total direction=to_client,path=tcp_route",
		"s5core_native_udp_datagrams_total direction=to_client,path=tcp_failed",
		"s5core_native_udp_datagrams_total direction=from_client,path=native",
		"s5core_native_udp_datagrams_total direction=from_client,path=tcp_oversize",
		"s5core_native_udp_datagrams_total direction=from_client,path=tcp_route",
		"s5core_native_udp_route_events_total event=to_native",
		"s5core_native_udp_route_events_total event=to_tcp",
		"s5core_native_udp_route_events_total event=stale_loss",
		"s5core_native_udp_route_events_total event=stale_heard",
		"s5core_native_udp_stream_drops_total reason=queue",
		"s5core_native_udp_stream_drops_total reason=age",
		"s5core_native_udp_queue_drops_total queue=data",
		"s5core_native_udp_queue_drops_total queue=probe_ack",
		"s5core_native_udp_lost_total",
		"s5core_native_udp_late_total",
	}
	for _, series := range fixed {
		if !seen[series] {
			t.Fatalf("series %q missing: %+v", series, seen)
		}
	}
	if len(seen) != len(outcomes)+len(fixed) {
		t.Fatalf("series beyond the fixed sets: %+v", seen)
	}
}

// nativeFixture is one 0x84 association on a server with native UDP, and a
// target that has heard from it natively once, so the target knows where to
// answer.
type nativeFixture struct {
	stream net.Conn
	client *nativeudp.Session
	udp    *net.UDPConn
	target *net.UDPConn
	relay  netip.AddrPort
}

func newNativeFixture(t *testing.T) *nativeFixture {
	t.Helper()
	f, _ := newNativeFixtureWith(t, nil)
	return f
}

// newNativeFixtureWith lets adjust change the server's config.
func newNativeFixtureWith(t *testing.T, adjust func(*Config)) (*nativeFixture, *Server) {
	t.Helper()
	cfg := Config{
		Port: anyPort, ListenIP: "127.0.0.1", RequireAuth: false,
		ReadTimeout: 30 * time.Second, WriteTimeout: 30 * time.Second,
		ObfsEnabled: true, ObfsPort: anyPort, ObfsPSK: testPSK,
		ObfsMaxPadding: 32, ObfsMTU: 1400, UDPPort: reserveUDPPort(t),
	}
	if adjust != nil {
		adjust(&cfg)
	}
	srv := startServer(t, cfg)
	obfsPort := obfsPortOf(t, srv)
	f := &nativeFixture{}
	var err error
	if f.target, err = net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.target.Close() })
	if f.stream, err = dialObfs(t, "127.0.0.1:"+obfsPort); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.stream.Close() })
	if code := socksOver(t, f.stream, socks5.UDPNativeCommand, []byte{1, 0, 0, 0, 0, 0, 0}); code != 0 {
		t.Fatalf("native reply code %d", code)
	}
	_ = f.stream.SetDeadline(time.Time{})
	keys, err := obfs.DatagramKeysOf(f.stream)
	if err != nil {
		t.Fatal(err)
	}
	f.client = nativeudp.NewSession(keys)
	if f.udp, err = net.DialUDP("udp", nil, &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: srv.nativeHub.Load().Port()}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.udp.Close() })

	f.send(t, nativeudp.KindData, socksDatagram(&socks5.AddrSpec{IP: net.ParseIP("127.0.0.1"), Port: f.target.LocalAddr().(*net.UDPAddr).Port}, []byte("hello")))
	_ = f.target.SetReadDeadline(time.Now().Add(3 * time.Second))
	var b [2048]byte
	if _, f.relay, err = f.target.ReadFromUDPAddrPort(b[:]); err != nil {
		t.Fatalf("the datagram did not reach the target: %v", err)
	}
	return f, srv
}

func (f *nativeFixture) send(t *testing.T, kind byte, payload []byte) {
	t.Helper()
	wire, err := f.client.Seal(nil, kind, payload)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.udp.Write(wire); err != nil {
		t.Fatal(err)
	}
}

// signal is the client's empty frame: it does not hear the server natively,
// and this is the counter of its next datagram. The server answers with the
// counter of its own, which the client takes as a real one does.
func (f *nativeFixture) signal(t *testing.T) {
	t.Helper()
	if _, err := f.stream.Write(binary.BigEndian.AppendUint64([]byte{0, 0}, f.client.Next())); err != nil {
		t.Fatal(err)
	}
	_ = f.stream.SetReadDeadline(time.Now().Add(3 * time.Second))
	for {
		var length [2]byte
		if _, err := io.ReadFull(f.stream, length[:]); err != nil {
			t.Fatalf("no answer to the empty frame: %v", err)
		}
		if n := binary.BigEndian.Uint16(length[:]); n != 0 {
			if _, err := io.CopyN(io.Discard, f.stream, int64(n)); err != nil {
				t.Fatal(err)
			}
			continue
		}
		var next [8]byte
		if _, err := io.ReadFull(f.stream, next[:]); err != nil {
			t.Fatal(err)
		}
		f.client.Resync(binary.BigEndian.Uint64(next[:]))
		return
	}
}

// native reads the next packet of the given kind the server sends natively.
func (f *nativeFixture) native(t *testing.T, kind byte) (nativeudp.Packet, error) {
	t.Helper()
	var b [2048]byte
	_ = f.udp.SetReadDeadline(time.Now().Add(3 * time.Second))
	for {
		n, err := f.udp.Read(b[:])
		if err != nil {
			return nativeudp.Packet{}, err
		}
		if p, err := f.client.Open(b[:n]); err == nil && p.Kind == kind {
			return p, nil
		}
	}
}

// byNative has the target answer every 20 ms until one answer comes
// natively: the probe ack and the switch of the answers to native are two
// steps inside the server, and an answer sent once between them goes by TCP.
func (f *nativeFixture) byNative(t *testing.T, word string) (nativeudp.Packet, error) {
	t.Helper()
	stop := make(chan struct{})
	defer close(stop)
	go func() {
		for {
			select {
			case <-stop:
				return
			case <-time.After(20 * time.Millisecond):
				_, _ = f.target.WriteToUDPAddrPort([]byte(word), f.relay)
			}
		}
	}()
	return f.native(t, nativeudp.KindData)
}

// byTCP has the target answer every 20 ms until one answer comes by the
// control connection, and returns it: a frame on the connection and the
// target's datagrams race inside the server.
func (f *nativeFixture) byTCP(t *testing.T, word string) []byte {
	t.Helper()
	stop := make(chan struct{})
	defer close(stop)
	go func() {
		for {
			select {
			case <-stop:
				return
			case <-time.After(20 * time.Millisecond):
				_, _ = f.target.WriteToUDPAddrPort([]byte(word), f.relay)
			}
		}
	}()
	_ = f.stream.SetReadDeadline(time.Now().Add(3 * time.Second))
	var length [2]byte
	if _, err := io.ReadFull(f.stream, length[:]); err != nil {
		t.Fatalf("no answer by TCP: %v", err)
	}
	answer := make([]byte, binary.BigEndian.Uint16(length[:]))
	if _, err := io.ReadFull(f.stream, answer); err != nil {
		t.Fatal(err)
	}
	return answer
}

// The client says it does not hear the server natively with a frame of zero
// length on the control connection. It has to be a frame of its own: an
// application that only listens sends no datagram that could carry the news,
// and the server would go on answering into a path nobody hears (finding 1 of
// the 2.3 review).
func TestAnEmptyFrameMovesTheAnswersToTCP(t *testing.T) {
	f := newNativeFixture(t)
	if _, err := f.target.WriteToUDPAddrPort([]byte("native"), f.relay); err != nil {
		t.Fatal(err)
	}
	if p, err := f.native(t, nativeudp.KindData); err != nil || !bytes.HasSuffix(p.Data, []byte("native")) {
		t.Fatalf("native answer: %v %+v", err, p)
	}
	f.signal(t)
	if answer := f.byTCP(t, "by tcp"); !bytes.HasSuffix(answer, []byte("by tcp")) {
		t.Fatalf("TCP answer %x", answer)
	}
}

// Past a window of datagrams lost in a row in either direction neither side
// recognises the other's again, and the path would stay dead until a new
// association. The empty frame carries the client's next counter and its
// answer the server's, and the path comes back (finding 3 of review 3 in
// docs/plan/native-udp-review.md).
func TestTheCountersResyncAfterMoreLostThanTheWindow(t *testing.T) {
	f := newNativeFixture(t)
	const lost = 1200
	for i := 0; i < lost; i++ {
		if _, err := f.client.Seal(nil, nativeudp.KindData, nil); err != nil {
			t.Fatal(err)
		}
	}
	// The server's answers reach the client's socket and not its window.
	drained := make(chan int)
	go func() {
		var b [2048]byte
		got := 0
		for {
			_ = f.udp.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
			if _, err := f.udp.Read(b[:]); err != nil {
				drained <- got
				return
			}
			got++
		}
	}()
	for i := 0; i < lost; i++ {
		if _, err := f.target.WriteToUDPAddrPort([]byte("unheard"), f.relay); err != nil {
			t.Fatal(err)
		}
		if i%50 == 49 {
			time.Sleep(time.Millisecond)
		}
	}
	if got := <-drained; got < 600 {
		t.Fatalf("only %d of %d answers went native; the window was not passed", got, lost)
	}

	f.signal(t)
	f.send(t, nativeudp.KindProbe, []byte{nativeudp.ProbeHeard})
	if _, err := f.native(t, nativeudp.KindProbeAck); err != nil {
		t.Fatalf("the probe after the resync was not answered: %v", err)
	}
	if p, err := f.byNative(t, "back"); err != nil || !bytes.HasSuffix(p.Data, []byte("back")) {
		t.Fatalf("native answer after the resync: %v %+v", err, p)
	}
}

// Once the client has said it does not hear the server, only a probe saying
// it hears it again brings the answers back native. A bare probe does not:
// the client probes the path it lost, and the probe arrives right after the
// signal, while the answers would still go nowhere. An application that only
// listens has no datagram to bring them back, so without the heard probe it
// stayed on TCP until the association ended (finding 2 of the third review).
func TestOnlyAProbeThatHearsTheServerBringsTheAnswersBack(t *testing.T) {
	f := newNativeFixture(t)
	f.signal(t)
	f.byTCP(t, "lost")

	f.send(t, nativeudp.KindProbe, nil)
	if _, err := f.native(t, nativeudp.KindProbeAck); err != nil {
		t.Fatalf("no answer to the bare probe: %v", err)
	}
	if answer := f.byTCP(t, "after bare"); !bytes.HasSuffix(answer, []byte("after bare")) {
		t.Fatalf("TCP answer %q after a bare probe", answer)
	}

	f.send(t, nativeudp.KindProbe, []byte{nativeudp.ProbeHeard})
	if p, err := f.byNative(t, "heard"); err != nil || !bytes.HasSuffix(p.Data, []byte("heard")) {
		t.Fatalf("the answers did not come back native after a heard probe: %v %+v", err, p)
	}
}

// The counters and the journal's line of a native association say what the
// path did to the client's datagrams: three sealed and never sent, and two
// sent the wrong way round. While the association lives the three may still
// come; once it ends they are lost.
func TestTheEndOfANativeAssociationSaysWhatThePathLost(t *testing.T) {
	reader := sdkmetric.NewManualReader()
	tel, err := InitTelemetry(sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader)))
	if err != nil {
		t.Fatal(err)
	}
	journal := filepath.Join(t.TempDir(), "sessions.jsonl")
	f, srv := newNativeFixtureWith(t, func(c *Config) {
		c.Telemetry = tel
		c.SessionLog, c.SessionLogFile = SessionLogAll, journal
	})
	target := &socks5.AddrSpec{IP: net.ParseIP("127.0.0.1"), Port: f.target.LocalAddr().(*net.UDPAddr).Port}
	for range 3 {
		if _, err := f.client.Seal(nil, nativeudp.KindData, socksDatagram(target, []byte("lost"))); err != nil {
			t.Fatal(err)
		}
	}
	first, err := f.client.Seal(nil, nativeudp.KindData, socksDatagram(target, []byte("first")))
	if err != nil {
		t.Fatal(err)
	}
	second, err := f.client.Seal(nil, nativeudp.KindData, socksDatagram(target, []byte("second")))
	if err != nil {
		t.Fatal(err)
	}
	for _, wire := range [][]byte{second, first} {
		if _, err := f.udp.Write(wire); err != nil {
			t.Fatal(err)
		}
	}
	var b [2048]byte
	for range 2 {
		if _, _, err := f.target.ReadFromUDPAddrPort(b[:]); err != nil {
			t.Fatalf("a datagram did not reach the target: %v", err)
		}
	}
	if lost, late := counterValue(t, reader, "s5core_native_udp_lost_total"), counterValue(t, reader, "s5core_native_udp_late_total"); lost != 0 || late != 1 {
		t.Fatalf("while the association lives: lost %d, late %d; want 0, 1", lost, late)
	}

	_ = f.stream.Close()
	for until := time.Now().Add(3 * time.Second); srv.connsEnded.Load() == 0 && time.Now().Before(until); {
		time.Sleep(time.Millisecond)
	}
	if lost, late := counterValue(t, reader, "s5core_native_udp_lost_total"), counterValue(t, reader, "s5core_native_udp_late_total"); lost != 3 || late != 1 {
		t.Fatalf("once it ended: lost %d, late %d; want 3, 1", lost, late)
	}
	if err := srv.Stop(); err != nil {
		t.Fatal(err)
	}
	ends := eventsOf(readJournal(t, journal), "assoc_end")
	if len(ends) != 1 || ends[0]["native_lost"] != float64(3) || ends[0]["native_late"] != float64(1) {
		t.Fatalf("assoc_end lines %v, want one with native_lost 3 and native_late 1", ends)
	}
}

func nativePeerPair(t *testing.T) (*nativeAssociation, *nativeudp.Session, *net.UDPConn) {
	t.Helper()
	psk, secret := bytes.Repeat([]byte{7}, 32), []byte("secret")
	serverKeys, err := veil.DeriveDatagram(psk, secret, veil.Context{}, veil.RoleServer)
	if err != nil {
		t.Fatal(err)
	}
	clientKeys, err := veil.DeriveDatagram(psk, secret, veil.Context{}, veil.RoleClient)
	if err != nil {
		t.Fatal(err)
	}
	hub, err := nativeudp.Listen("127.0.0.1:0", nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = hub.Close() })
	a := &nativeAssociation{hub: hub, session: hub.RegisterPeer(serverKeys, netip.MustParseAddr("127.0.0.1"))}
	t.Cleanup(a.Close)
	udp, err := net.DialUDP("udp", nil, &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: hub.Port()})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = udp.Close() })
	_ = udp.SetDeadline(time.Now().Add(3 * time.Second))
	return a, nativeudp.NewSession(clientKeys), udp
}

func TestNativeInputQueueDropsReachLiveQualityAndAssociationEnd(t *testing.T) {
	a, client, udp := nativePeerPair(t)
	a.pairs = new(udpframe.Pairs)
	target, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer target.Close()
	dst := &socks5.AddrSpec{IP: net.IPv4(127, 0, 0, 1), Port: target.LocalAddr().(*net.UDPAddr).Port}
	body := socksDatagram(dst, []byte("tick"))
	large := socksDatagram(dst, make([]byte, 1440))
	write := func(piece []byte) error {
		return client.SealWrite(nativeudp.KindData, piece, func(b []byte) error { _, err := udp.Write(b); return err })
	}
	// Fill the real queue before starting the relay so no scheduler timing
	// determines how many packets are discarded.
	capacity := cap(a.session.Packets())
	// Deliver just one piece. A sender can abandon the second write and
	// retry over the stream without creating a packet sequence gap.
	var tx udpframe.Pairs
	second := false
	if err := tx.Send(large, client.MaxPayload(), func(piece []byte) error {
		if second {
			return io.ErrShortWrite
		}
		second = true
		return write(piece)
	}); !errors.Is(err, io.ErrShortWrite) {
		t.Fatalf("second write: %v", err)
	}
	var sent int64
	send := func(d []byte) {
		t.Helper()
		if err := tx.Send(d, client.MaxPayload(), write); err != nil {
			t.Fatal(err)
		}
		sent++
	}
	for range capacity - 1 {
		send(body)
	}
	// Refuse a whole pair and a single packet. Both halves are dropped
	// before reassembly, so only the earlier abandoned pair is incomplete.
	send(large)
	send(body)
	for until := time.Now().Add(3 * time.Second); a.hub.ExtendedStats().DataQueueDrops != 3; {
		if time.Now().After(until) {
			t.Fatalf("native input: %+v", a.hub.ExtendedStats())
		}
		time.Sleep(time.Millisecond)
	}
	var live quality.UDP
	ended := make(chan *socks5.ConnEnd, 1)
	relay, err := socks5.New(&socks5.Config{
		NativeUDP: func(net.Conn) (socks5.NativeAssociation, error) { return a, nil },
		WatchRelay: func(_ net.Conn, _ *socks5.ConnEnd, link quality.Link) func() {
			if link.UDP != nil {
				live = link.UDP()
			}
			return func() {}
		},
		OnConnEnd: func(_ net.Conn, end *socks5.ConnEnd) { ended <- end },
	})
	if err != nil {
		t.Fatal(err)
	}
	conn, peer := net.Pipe()
	defer conn.Close()
	go func() { _ = relay.ServeConnContext(t.Context(), peer) }()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	if code := socksOver(t, conn, socks5.UDPNativeCommand, []byte{1, 0, 0, 0, 0, 0, 0}); code != 0 {
		t.Fatalf("native reply code %d", code)
	}
	_ = target.SetReadDeadline(time.Now().Add(3 * time.Second))
	var b [16]byte
	for range capacity - 1 {
		if n, _, err := target.ReadFromUDPAddrPort(b[:]); err != nil || string(b[:n]) != "tick" {
			t.Fatalf("target received %q: %v", b[:n], err)
		}
	}
	_ = conn.Close()
	select {
	case e := <-ended:
		if sent-e.NativeUp != 2 || sent-e.DatagramsUp != 2 {
			t.Fatalf("sent %d datagrams, native_up=%d dgram_up=%d, want two missing", sent, e.NativeUp, e.DatagramsUp)
		}
		if e.NativeIncompletePairs != 1 {
			t.Fatalf("got %d incomplete pairs, want the abandoned message", e.NativeIncompletePairs)
		}
		if live.Drops != 3 || live.Lost != 0 || e.NativeQueueDrops != 3 || e.NativeLost != 0 || e.TunnelDrops != 0 || e.UDPRelay.Drops != 0 {
			t.Fatalf("live=%+v queue=%d lost=%d tunnel=%d relay=%d", live, e.NativeQueueDrops, e.NativeLost, e.TunnelDrops, e.UDPRelay.Drops)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("association did not close")
	}
}

// The relay takes the answers to TCP for good only when the path is gone
// (decision 18 of docs/plan/native-udp-review.md): a session with no peer
// yet, a removed one, a closed hub. One failed write is not that.
func TestANativeSendSaysWhenThePathIsGone(t *testing.T) {
	a, client, udp := nativePeerPair(t)
	gone := func(stage string, err error, cause error) {
		t.Helper()
		if !errors.Is(err, socks5.ErrNativePathGone) || !errors.Is(err, cause) {
			t.Fatalf("%s: %v, want the path gone because of %v", stage, err, cause)
		}
	}
	gone("no peer yet", a.Send([]byte("x")), nativeudp.ErrPacket)

	wire, err := client.Seal(nil, nativeudp.KindProbe, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := udp.Write(wire); err != nil {
		t.Fatal(err)
	}
	var b [2048]byte
	if _, err := udp.Read(b[:]); err != nil {
		t.Fatalf("no probe ack: %v", err)
	}
	if err := a.Send([]byte("x")); err != nil {
		t.Fatalf("a session with a peer: %v", err)
	}

	_ = a.hub.Close()
	gone("closed hub", a.Send([]byte("x")), net.ErrClosed)
	a.Close()
	gone("removed session", a.Send([]byte("x")), nativeudp.ErrPacket)

	enobufs := &net.OpError{Op: "write", Net: "udp", Err: os.NewSyscallError("sendmsg", syscall.ENOBUFS)}
	if err := nativeSendError(enobufs); !errors.Is(err, syscall.ENOBUFS) || errors.Is(err, socks5.ErrNativePathGone) {
		t.Fatalf("one failed write came back as %v, want it without the path gone", err)
	}
	if err := nativeSendError(nil); err != nil {
		t.Fatalf("no error came back as %v", err)
	}
	if err := nativeSendError(nativeudp.ErrPayloadTooLarge); !errors.Is(err, socks5.ErrNativePayloadTooLarge) || errors.Is(err, socks5.ErrNativePathGone) {
		t.Fatalf("size-limit race killed the path: %v", err)
	}
}

// socksOver runs the no-auth greeting and one request over c and returns the
// reply code.
func socksOver(t *testing.T, c net.Conn, command byte, addr []byte) byte {
	t.Helper()
	if _, err := c.Write(append([]byte{0x05, 0x01, 0x00, 0x05, command, 0x00}, addr...)); err != nil {
		t.Fatal(err)
	}
	reply := make([]byte, 12)
	if _, err := io.ReadFull(c, reply); err != nil {
		t.Fatal(err)
	}
	return reply[3]
}

// socksDatagram is a datagram as the client writes it: the SOCKS5 UDP header
// for dst, then data.
func socksDatagram(dst *socks5.AddrSpec, data []byte) []byte {
	return append(socks5.AppendUDPHeader(nil, dst), data...)
}
