package s5server

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"io"
	"log/slog"
	"maps"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"testing"
	"time"

	"github.com/mazixs/S5Core/internal/testcert"
	"github.com/mazixs/S5Core/pkg/obfs"
	"github.com/mazixs/S5Core/pkg/transport/ws"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
)

func TestOuterTLSFailuresAtInfo(t *testing.T) {
	if tlsHandshakeFailureHook(nil) != nil || tlsHandshakeFailureHook(&Telemetry{}) != nil {
		t.Fatal("configured a failure hook without a metric")
	}
	certFile, keyFile, err := testcert.Generate(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	reader := sdkmetric.NewManualReader()
	provider := sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader))
	t.Cleanup(func() { _ = provider.Shutdown(context.Background()) })
	telemetry, err := InitTelemetry(provider)
	if err != nil {
		t.Fatal(err)
	}
	srv := startServer(t, Config{
		Port: anyPort, ListenIP: "127.0.0.1", WSEnabled: true, WSAddr: "127.0.0.1:0",
		WSCertFile: certFile, WSKeyFile: keyFile, WSPath: "/ws", ObfsPSK: testPSK,
		Telemetry: telemetry, Logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	addr := waitForWSAddr(t, srv)
	client := decoyClient()
	defer client.CloseIdleConnections()
	resp, err := client.Get("https://" + addr + "/")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("ordinary HTTPS request returned %s", resp.Status)
	}
	conn, err := ws.Dial(ws.DialOpts{
		URL: "wss://" + addr + "/ws", TLSConfig: client.Transport.(*http.Transport).TLSClientConfig,
	})
	if err != nil {
		t.Fatal(err)
	}
	conn.Close()
	const metricName = "s5core_tls_handshake_failures_total"
	if series := endedSeries(t, reader, metricName); !maps.Equal(series, map[string]int64{"": 0}) {
		t.Fatalf("after successful TLS: got %v, want one unlabeled zero", series)
	}

	// A peer may close its sending side before the handshake. Reading until
	// the server closes synchronizes with its failure report.
	raw, err := net.DialTimeout("tcp", addr, 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	_ = raw.SetDeadline(time.Now().Add(3 * time.Second))
	if err := raw.(*net.TCPConn).CloseWrite(); err != nil {
		t.Fatal(err)
	}
	if _, err := io.Copy(io.Discard, raw); err != nil {
		t.Fatal(err)
	}
	if series := endedSeries(t, reader, metricName); !maps.Equal(series, map[string]int64{"": 1}) {
		t.Fatalf("after incomplete TLS: got %v, want one unlabeled failure", series)
	}
	if n := counterValue(t, reader, "s5core_obfs_handshake_failures_total"); n != 0 {
		t.Fatalf("outer TLS failure reached the Veil counter: %d", n)
	}
}

func TestWSStealth_EndToEnd(t *testing.T) {
	tmpDir := t.TempDir()
	certFile, keyFile, err := testcert.Generate(tmpDir)
	if err != nil {
		t.Fatalf("generate cert: %v", err)
	}

	// Start an echo target server
	echoAddr := startEchoServer(t)

	// Start s5server with WS stealth transport (OS-assigned port)
	cfg := Config{
		Port:           "0",
		RequireAuth:    false,
		ReadTimeout:    30 * time.Second,
		WriteTimeout:   30 * time.Second,
		ObfsEnabled:    true,
		ObfsPSK:        testPSK,
		ObfsMaxPadding: 32,
		ObfsMTU:        1400,
		WSEnabled:      true,
		WSAddr:         "127.0.0.1:0",
		WSCertFile:     certFile,
		WSKeyFile:      keyFile,
		WSPath:         "/ws",
	}

	srv, err := NewServer(cfg)
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	defer srv.Stop()

	go func() {
		if err := srv.Start(ctx); err != nil && ctx.Err() == nil && !errors.Is(err, net.ErrClosed) {
			t.Errorf("server error: %v", err)
		}
	}()

	// Wait for WS listener to be ready
	var wsAddr string
	for i := 0; i < 300; i++ {
		wsAddr = srv.WSAddr()
		if wsAddr != "" {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if wsAddr == "" {
		t.Fatalf("WS listener not ready after 3s (wsListen=%v)", srv.wsListen)
	}

	wsURL := "wss://" + wsAddr + "/ws"

	// 1. Verify decoy endpoint
	tr := &http.Transport{
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
	}
	defer tr.CloseIdleConnections()
	httpClient := &http.Client{Transport: tr, Timeout: 5 * time.Second}
	resp, err := httpClient.Get("https://" + wsAddr + "/")
	if err != nil {
		t.Fatalf("decoy get: %v", err)
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("decoy status: %d", resp.StatusCode)
	}
	resp.Body.Close()

	// 2. Verify unknown path -> 404
	resp2, err := httpClient.Get("https://" + wsAddr + "/admin")
	if err != nil {
		t.Fatalf("unknown path get: %v", err)
	}
	if resp2.StatusCode != http.StatusNotFound {
		t.Fatalf("unknown path status: %d", resp2.StatusCode)
	}
	resp2.Body.Close()

	// 3. Connect via WS + obfs + SOCKS5
	verifyWSSEcho(t, ws.DialOpts{
		URL:       wsURL,
		TLSConfig: &tls.Config{InsecureSkipVerify: true},
	}, echoAddr)
}

func TestWSSBehindLoopbackProxy(t *testing.T) {
	cfg := Config{
		Port: anyPort, ListenIP: "127.0.0.1", WSEnabled: true, WSPath: "/ws",
		ObfsPSK: testPSK, ObfsMaxPadding: 32, ObfsMTU: 1400,
	}
	for _, addr := range []string{"", ":80", "0.0.0.0:80", "[::]:80", "localhost:80", "192.0.2.1:80", "[::1%lo]:80"} {
		cfg.WSAddr = addr
		if err := ValidateConfig(cfg); err == nil {
			t.Errorf("allowed certificate-free listener on %q", addr)
		}
	}
	cfg.WSAddr = "127.0.0.1:0"
	srv := startServer(t, cfg)
	target := &url.URL{Scheme: "http", Host: waitForWSAddr(t, srv)}
	front := httptest.NewTLSServer(httputil.NewSingleHostReverseProxy(target))
	defer front.Close()
	verifyWSSEcho(t, ws.DialOpts{
		URL:       "wss://" + front.Listener.Addr().String() + cfg.WSPath,
		TLSConfig: front.Client().Transport.(*http.Transport).TLSClientConfig,
	}, startEchoServer(t))
}

func verifyWSSEcho(t *testing.T, opts ws.DialOpts, echoAddr string) {
	t.Helper()
	wsConn, err := ws.Dial(opts)
	if err != nil {
		t.Fatalf("ws dial: %v", err)
	}
	defer wsConn.Close()
	_ = wsConn.SetDeadline(time.Now().Add(10 * time.Second))

	shaped := ws.NewShapedConn(wsConn, ws.DefaultMinFrame, ws.DefaultMaxFrame, 0)
	obfsConn, err := obfs.NewClientConn(shaped, obfs.Config{
		PSK:        []byte(testPSK),
		MaxPadding: 32,
		MTU:        1400,
	})
	if err != nil {
		t.Fatalf("obfs wrap: %v", err)
	}
	defer obfsConn.Close()

	// SOCKS5 handshake (no auth)
	if _, err := obfsConn.Write([]byte{0x05, 0x01, 0x00}); err != nil {
		t.Fatalf("greeting write: %v", err)
	}
	var greetResp [2]byte
	if _, err := io.ReadFull(obfsConn, greetResp[:]); err != nil {
		t.Fatalf("greeting read: %v", err)
	}
	if greetResp[0] != 0x05 || greetResp[1] != 0x00 {
		t.Fatalf("bad greeting response: %v", greetResp)
	}

	// CONNECT to echo server
	host, portStr, err := net.SplitHostPort(echoAddr)
	if err != nil {
		t.Fatal(err)
	}
	port, _ := net.LookupPort("tcp", portStr)
	ip := net.ParseIP(host)
	req := []byte{0x05, 0x01, 0x00, 0x01}
	req = append(req, ip.To4()...)
	portBytes := make([]byte, 2)
	binary.BigEndian.PutUint16(portBytes, uint16(port))
	req = append(req, portBytes...)

	if _, err := obfsConn.Write(req); err != nil {
		t.Fatalf("connect write: %v", err)
	}
	respBuf := make([]byte, 10)
	if _, err := io.ReadFull(obfsConn, respBuf); err != nil {
		t.Fatalf("connect read: %v", err)
	}
	if respBuf[1] != 0x00 {
		t.Fatalf("connect failed: %d", respBuf[1])
	}

	// Verify actual delivery through shaping + TLS + obfs + SOCKS5 in both
	// directions. No induced network delay and no send-only success count.
	const chunk = 16 * 1024
	want := make([]byte, 1024*1024)
	if _, err := rand.Read(want); err != nil {
		t.Fatal(err)
	}
	back := make([]byte, chunk)
	for offset := 0; offset < len(want); offset += chunk {
		msg := want[offset : offset+chunk]
		if n, err := obfsConn.Write(msg); err != nil || n != len(msg) {
			t.Fatalf("echo write at %d: n=%d err=%v", offset, n, err)
		}
		if _, err := io.ReadFull(obfsConn, back); err != nil {
			t.Fatalf("echo read at %d: %v", offset, err)
		}
		if !bytes.Equal(back, msg) {
			t.Fatalf("echo mismatch at %d", offset)
		}
	}
	t.Logf("verified %d bytes each direction over shaped WSS + obfs + SOCKS5", len(want))
}
