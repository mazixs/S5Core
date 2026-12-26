package main

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/mazixs/S5Core/internal/reversepeer"
	"github.com/mazixs/S5Core/internal/testcert"
	"github.com/mazixs/S5Core/pkg/s5session"
)

func cliConfig(t *testing.T, args ...string) config {
	t.Helper()
	c, err := parseConfig(args, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestCLIRejectsUnsafeOrAmbiguousMappings(t *testing.T) {
	listen := []string{"-listen", "127.0.0.1:7443"}
	for _, args := range [][]string{
		{},
		{"-connect", "127.0.0.1:7444", "-target", "app=127.0.0.1:8080"},
		{"-forward", "0.0.0.0:80"},
		{"-forward", "web=0.0.0.0:80"},
		{"-forward", "web=[::]:8080"},
		{"-target", "web=192.0.2.1:8080"},
		{"-target", "web=localhost:8080"},
		{"-target", "web=127.0.0.1:0"},
		{"-target", "exit/web=127.0.0.1:80"},
		{"-target", "web=127.0.0.1:7443"},
		{"-forward", "one=127.0.0.1:80", "-forward", "one=127.0.0.1:81"},
		{"-forward", "one=127.0.0.1:80", "-forward", "two=[::ffff:127.0.0.1]:80"},
		{"-forward", "one=127.0.0.1:80", "-target", "two=127.0.0.1:80"},
	} {
		if _, err := parseConfig(append(listen, args...), io.Discard); err == nil {
			t.Errorf("accepted %q", args)
		}
	}
	for _, endpoint := range []string{"0.0.0.0:1", "localhost:1", "224.0.0.1:1", "[::1%lo]:1", "192.0.2.1:0"} {
		if _, err := parseConfig([]string{"-connect", endpoint, "-target", "web=127.0.0.1:80"}, io.Discard); err == nil {
			t.Errorf("accepted endpoint %q", endpoint)
		}
	}
	cliConfig(t, "-connect", "[::1]:7443", "-target", "admin.1=[::1]:8080")
}

// Hold all port reservations until they have distinct numbers.
func cliPorts(t *testing.T, n int) []string {
	t.Helper()
	addrs := make([]string, n)
	for i := range addrs {
		ln, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()
		addrs[i] = ln.Addr().String()
	}
	return addrs
}

func cliOrigin(t *testing.T, body string) string {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, body)
	}))
	t.Cleanup(srv.Close)
	return srv.Listener.Addr().String()
}

func cliIdentities(t *testing.T, endpoint string) ([]string, []string) {
	t.Helper()
	a, ak, err := testcert.Generate(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	b, bk, err := testcert.GenerateClient(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return []string{"-listen", endpoint, "-cert", a, "-key", ak, "-peer-cert", b},
		[]string{"-connect", endpoint, "-cert", b, "-key", bk, "-peer-cert", a}
}

func startCLI(t *testing.T, c config) func() {
	t.Helper()
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- run(ctx, c) }()
	stop := sync.OnceFunc(func() {
		cancel()
		select {
		case err := <-done:
			if err != nil {
				t.Error(err)
			}
		case <-time.After(3 * time.Second):
			t.Error("peer did not stop on cancellation")
		}
	})
	t.Cleanup(stop)
	return stop
}

func waitForHTTP(t *testing.T, addr, body string, budget time.Duration) {
	t.Helper()
	h := &http.Client{Timeout: time.Second, Transport: &http.Transport{DisableKeepAlives: true}}
	ctx, cancel := context.WithTimeout(t.Context(), budget)
	defer cancel()
	for {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+addr, nil)
		if err != nil {
			t.Fatal(err)
		}
		res, err := h.Do(req)
		if err == nil {
			buf, readErr := io.ReadAll(res.Body)
			res.Body.Close()
			if readErr != nil || res.StatusCode != http.StatusOK || string(buf) != body {
				t.Fatalf("unexpected service response %d %q: %v", res.StatusCode, buf, readErr)
			}
			return
		}
		select {
		case <-ctx.Done():
			t.Fatalf("service %q did not recover: %v", body, err)
		case <-time.After(100 * time.Millisecond):
		}
	}
}

func TestCLIRetriesFirstDialAndKeepsAuthenticatedPeer(t *testing.T) {
	web, api, status := cliOrigin(t, "web"), cliOrigin(t, "api"), cliOrigin(t, "status")
	target, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer target.Close()
	reserved, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	bind := reserved.LocalAddr().(*net.UDPAddr)
	reserved.Close()
	cold, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer cold.Close()
	ports := cliPorts(t, 3)
	listen, connect := cliIdentities(t, cold.Addr().String())
	server := cliConfig(t, append(listen, "-forward", "web="+ports[0], "-forward", "api="+ports[1], "-target", "status="+status,
		"-udp-forward", "web="+bind.String())...)
	client := cliConfig(t, append(connect, "-target", "api="+api, "-target", "web="+web, "-forward", "status="+ports[2],
		"-udp-target", "web="+target.LocalAddr().String())...)
	startCLI(t, client)
	// Fail the first handshake before the real accepting process starts.
	_ = cold.SetDeadline(time.Now().Add(4 * time.Second))
	initial, err := cold.Accept()
	if err != nil {
		t.Fatal(err)
	}
	initial.Close()
	cold.Close()
	startCLI(t, server)
	waitForHTTP(t, ports[0], "web", 5*time.Second)
	waitForHTTP(t, ports[1], "api", 3*time.Second)
	waitForHTTP(t, ports[2], "status", 3*time.Second)
	// The UDP and TCP services share a name and a session. Check the
	// actual payload at both ends after the TCP exchange succeeds.
	app, err := net.DialUDP("udp4", nil, bind)
	if err != nil {
		t.Fatal(err)
	}
	defer app.Close()
	deadline := time.Now().Add(3 * time.Second)
	_ = app.SetDeadline(deadline)
	_ = target.SetDeadline(deadline)
	request, reply := []byte{0, 1, 0xff, 0x7f}, []byte{0x41, 0, 0, 0x42, 0xff}
	if _, err := app.Write(request); err != nil {
		t.Fatal(err)
	}
	var data [32]byte
	n, source, err := target.ReadFromUDPAddrPort(data[:])
	if err != nil || !bytes.Equal(data[:n], request) {
		t.Fatalf("UDP target received %x: %v", data[:n], err)
	}
	if _, err := target.WriteToUDPAddrPort(reply, source); err != nil {
		t.Fatal(err)
	}
	if n, err := app.Read(data[:]); err != nil || !bytes.Equal(data[:n], reply) {
		t.Fatalf("UDP app received %x: %v", data[:n], err)
	}

	// The listening peer must reject an unrelated identity without replacing
	// the active session, even when the certificate has the right usage.
	other, key, err := testcert.GenerateClient(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	cfg, pin, err := reversepeer.Load(other, key, server.cert)
	if err != nil {
		t.Fatal(err)
	}
	cfg.ServerName = client.connect.Addr().String()
	wrong, err := s5session.NewClient(t.Context(), cfg, pin)
	if err != nil {
		t.Fatal(err)
	}
	defer closeEndpoint(wrong)
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	if _, err = wrong.Connect(ctx, func(ctx context.Context) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "tcp", client.connect.String())
	}); err == nil || ctx.Err() != nil {
		t.Fatalf("unexpected handshake outcome: %v", err)
	}
	waitForHTTP(t, ports[0], "web", 3*time.Second)
}

func TestCLIUnwindsAnIncompleteStartup(t *testing.T) {
	busy, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer busy.Close()
	ports := cliPorts(t, 2)
	listen, _ := cliIdentities(t, ports[0])
	c := cliConfig(t, append(listen, "-forward", "first="+ports[1], "-forward", "second="+busy.Addr().String())...)
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	if err := run(ctx, c); err == nil || errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected a local bind failure: %v", err)
	}
	again, err := net.Listen("tcp4", ports[1])
	if err != nil {
		t.Fatalf("first forward still held after startup failed: %v", err)
	}
	again.Close()
}

func cliSessionPeers(t *testing.T, clientCtx context.Context) (*peer, *peer) {
	t.Helper()
	listen, connect := cliIdentities(t, "127.0.0.1:7443")
	a := cliConfig(t, append(listen, "-forward", "app=127.0.0.1:8081")...)
	b := cliConfig(t, append(connect, "-target", "app=127.0.0.1:8080")...)
	cfg, pin, err := reversepeer.Load(a.cert, a.key, a.peerCert)
	if err != nil {
		t.Fatal(err)
	}
	server, err := newPeer(t.Context(), cfg, pin, true)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(server.close)
	cfg, pin, err = reversepeer.Load(b.cert, b.key, b.peerCert)
	if err != nil {
		t.Fatal(err)
	}
	cfg.ServerName = b.connect.Addr().String()
	client, err := newPeer(clientCtx, cfg, pin, false)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(client.close)
	return server, client
}

func TestCLIShutdownDetachesThePathBeforeClosingTUN(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		parent, terminate := context.WithCancel(t.Context())
		defer terminate()
		server, client := cliSessionPeers(t, parent)
		remote := make(chan net.Conn, 1)
		if _, err := server.session.Publish("ip/1/1400", func(ctx context.Context, c net.Conn) {
			remote <- c
			<-ctx.Done()
		}); err != nil {
			t.Fatal(err)
		}
		if _, err := client.session.Connect(parent, func(context.Context) (net.Conn, error) {
			c, s := net.Pipe()
			go func() { _ = server.session.Accept(server.ctx, s) }()
			return c, nil
		}); err != nil {
			t.Fatal(err)
		}
		st, err := client.session.Open(parent, "ip/1/1400")
		if err != nil {
			t.Fatal(err)
		}
		link := <-remote
		// Exercise the real relay with a pipe in place of a privileged device.
		dev, app := net.Pipe()
		defer app.Close()
		client.workers.Go(func() {
			_ = (l3Config{}).relay(client.ctx, dev, func() { closeEndpoint(dev) }, st, 1400)
		})
		synctest.Wait()
		terminate()
		synctest.Wait()
		_ = link.SetReadDeadline(time.Now().Add(time.Second))
		var timeout net.Error
		if _, err := link.Read(make([]byte, 1)); !errors.As(err, &timeout) || !timeout.Timeout() {
			t.Fatalf("TUN received a terminal stream event before path expiry: %v", err)
		}
		time.Sleep(21 * time.Second)
		if !errors.Is(server.session.Err(), s5session.ErrExpired) || !errors.Is(context.Cause(server.ctx), s5session.ErrExpired) {
			t.Fatalf("peer did not reach reconnect: session=%v owner=%v", server.session.Err(), context.Cause(server.ctx))
		}
	})
}

func TestCLIReopensServicesAfterPeerRestart(t *testing.T) {
	for _, side := range []string{"connect", "listen"} {
		t.Run(side, func(t *testing.T) {
			t.Parallel()
			origin := cliOrigin(t, "recovered")
			ports := cliPorts(t, 2)
			listen, connect := cliIdentities(t, ports[0])
			server := cliConfig(t, append(listen, "-forward", "app="+ports[1])...)
			client := cliConfig(t, append(connect, "-target", "app="+origin)...)
			stopServer := startCLI(t, server)
			stopClient := startCLI(t, client)
			waitForHTTP(t, ports[1], "recovered", 5*time.Second)
			if side == "listen" {
				// Leave the peer offline beyond the SDK's real 20-second
				// resume window. A fresh process has no previous state.
				stopServer()
				time.Sleep(22 * time.Second)
				startCLI(t, server)
				waitForHTTP(t, ports[1], "recovered", 15*time.Second)
			} else {
				// A restarted client has a fresh session ID. The server
				// retains its old state until that generation expires.
				stopClient()
				startCLI(t, client)
				waitForHTTP(t, ports[1], "recovered", 35*time.Second)
			}
		})
	}
}
