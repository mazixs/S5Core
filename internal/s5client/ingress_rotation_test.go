package s5client

import (
	"context"
	"errors"
	"io"
	"net"
	"net/url"
	"slices"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/caarlos0/env/v11"
)

func rotationConfig(t *testing.T, cfg clientParams) clientParams {
	t.Helper()
	cfg.IngressRotation = true
	points, err := ingressEndpoints(cfg)
	if err != nil {
		t.Fatal(err)
	}
	cfg.ingress = newIngressPool(t.Context(), points)
	cfg.ingress.rotate = true
	return cfg
}

func TestIngressRotationValidatesCompletePool(t *testing.T) {
	t.Parallel()
	cfg := clientParams{ServerAddr: "192.0.2.1:28479", IngressRotation: true}
	eight := "192.0.2.8,192.0.2.7,192.0.2.6,192.0.2.5,192.0.2.4,192.0.2.3,192.0.2.2,192.0.2.1"
	for _, tc := range []struct {
		name, ips string
		count     int
		first     string
	}{
		{name: "missing"},
		{name: "blank", ips: " \t"},
		{name: "single different address", ips: " 192.0.2.2 ", count: 1, first: "192.0.2.2:28479"},
		{name: "single baseline", ips: "192.0.2.1", count: 1, first: "192.0.2.1:28479"},
		{name: "maximum", ips: eight, count: 8, first: "192.0.2.8:28479"},
		{name: "above maximum", ips: eight + ",192.0.2.9"},
		{name: "duplicate", ips: "192.0.2.2,192.0.2.2"},
		{name: "mapped duplicate", ips: "192.0.2.2,::ffff:192.0.2.2"},
		{name: "hostname", ips: "proxy.example.test"},
		{name: "port", ips: "192.0.2.2:28479"},
		{name: "empty entry", ips: "192.0.2.2,"},
		{name: "scoped address", ips: "fe80::1%test"},
		{name: "multicast", ips: "224.0.0.1"},
		{name: "unspecified", ips: "0.0.0.0"},
		{name: "ipv6", ips: "2001:db8::1", count: 1, first: "[2001:db8::1]:28479"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := cfg
			cfg.IngressIPs = tc.ips
			endpoints, err := ingressEndpoints(cfg)
			if tc.count == 0 {
				if err == nil {
					t.Fatal("invalid configuration was accepted")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if len(endpoints) != tc.count {
				t.Fatalf("got %d endpoints, want %d", len(endpoints), tc.count)
			}
			if endpoints[0].serverAddr != tc.first {
				t.Fatalf("first endpoint %q, want %q", endpoints[0].serverAddr, tc.first)
			}
		})
	}
	cfg.IngressIPs = "192.0.2.2"
	cfg.IngressFallbacks = "192.0.2.3"
	if _, err := ingressEndpoints(cfg); err == nil {
		t.Fatal("rotation and legacy failover enabled together")
	}
	cfg.IngressRotation = false
	cfg.IngressIPs = "unused and invalid"
	points, err := ingressEndpoints(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if len(points) != 2 || points[0].serverAddr != cfg.ServerAddr || points[1].serverAddr != "192.0.2.3:28479" {
		t.Fatalf("legacy failover changed: %v", points)
	}
}

func TestIngressRotationSharesHostAndTLSServerName(t *testing.T) {
	t.Parallel()
	cfg := rotationConfig(t, clientParams{
		ServerAddr: "192.0.2.1:28479",
		WSUrl:      "wss://192.0.2.1:443/path%2Fmore?token=x%2By",
		IngressIPs: "192.0.2.2",
	})
	next := cfg.attempt()
	if next.ServerAddr != "192.0.2.2:28479" || next.WSUrl != "wss://192.0.2.2:443/path%2Fmore?token=x%2By" ||
		next.WSHost != "192.0.2.1:443" || next.ServerName != "192.0.2.1" || next.wsDialer != nil {
		t.Fatalf("unexpected selected dial target or TLS policy: %s %s %s %s", next.ServerAddr, next.WSUrl, next.WSHost, next.ServerName)
	}
}

func TestIngressRotationKeepsTransportWhileAnAlternateIsAvailable(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		cfg := rotationConfig(t, clientParams{
			ServerAddr: "192.0.2.1:28479", WSUrl: "wss://192.0.2.1:443/ws",
			IngressIPs: "192.0.2.1,192.0.2.2", TransportCooldown: time.Minute,
		})
		policy, err := newClientPolicy(cfg)
		if err != nil {
			t.Fatal(err)
		}
		cfg.policy = policy

		first := cfg.attempt()
		if !first.usesWS() || first.ingressIndex != 0 {
			t.Fatalf("first attempt = %s/%d, want WSS ingress 0", first.effectiveTransport(), first.ingressIndex)
		}
		failed := &tunnelError{phase: phaseGreeting, err: io.EOF}
		first.notePathFailure(failed)
		// The next ingress can use the whole handshake budget before failing.
		time.Sleep(ingressRotationCooldown + time.Second)
		second := cfg.attempt()
		if !second.usesWS() || second.ingressIndex != 1 {
			t.Fatalf("second attempt = %s/%d, want WSS ingress 1", second.effectiveTransport(), second.ingressIndex)
		}
		second.notePathFailure(failed)
		if next := cfg.attempt(); next.usesWS() {
			t.Fatal("auto transport kept using WSS after both addresses failed")
		}
	})
}

func TestIngressRotationOrdersAttemptsPerTransport(t *testing.T) {
	t.Parallel()
	cfg := rotationConfig(t, clientParams{ServerAddr: "192.0.2.1:28479", IngressIPs: "192.0.2.2,192.0.2.3,192.0.2.1"})
	ws := cfg
	ws.transport = transportWS
	for _, tc := range []struct {
		cfg  clientParams
		want int
	}{{cfg, 0}, {cfg, 1}, {ws, 0}, {cfg, 2}, {ws, 1}, {ws, 2}, {cfg, 0}} {
		if got := tc.cfg.attempt().ingressIndex; got != tc.want {
			t.Fatalf("%s selected index %d, want %d", tc.cfg.effectiveTransport(), got, tc.want)
		}
	}
	const connections = 300
	seen := make(chan int, connections)
	var wg sync.WaitGroup
	for range connections {
		wg.Go(func() { seen <- cfg.attempt().ingressIndex })
	}
	wg.Wait()
	close(seen)
	var counts [3]int
	for index := range seen {
		counts[index]++
	}
	if want := [3]int{100, 100, 100}; counts != want {
		t.Fatalf("concurrent rotation distribution %v, want %v", counts, want)
	}
}

func TestIngressRotationCoolsOnlyFailedTransportAndUsesNoProbes(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		cfg := rotationConfig(t, clientParams{ServerAddr: "192.0.2.1:28479", IngressIPs: "192.0.2.1,192.0.2.2"})
		cfg.ingress.probe = func(context.Context, clientParams) error {
			t.Error("round-robin opened an extra authenticated probe")
			return nil
		}
		first := cfg.attempt()
		if first.ingressIndex != 0 {
			t.Fatalf("first index %d", first.ingressIndex)
		}
		cfg.ingress.notify(first, &tunnelError{phase: phaseConnectReply, err: io.EOF})
		if second, firstAgain := cfg.attempt(), cfg.attempt(); second.ingressIndex != 1 || firstAgain.ingressIndex != 0 {
			t.Fatal("destination failure took a healthy ingress out of rotation")
		}
		cfg.ingress.notify(first, &tunnelError{phase: phaseAuthRejected, err: errors.New("credentials rejected")})
		if second, firstAgain := cfg.attempt(), cfg.attempt(); second.ingressIndex != 1 || firstAgain.ingressIndex != 0 {
			t.Fatal("credential rejection took a healthy ingress out of rotation")
		}
		pathFailure := &tunnelError{phase: phaseGreeting, err: io.EOF}
		cfg.ingress.notify(first, pathFailure)
		for range 4 {
			if next := cfg.attempt(); next.ingressIndex != 1 {
				t.Fatal("path failure did not temporarily cool that ingress")
			}
		}
		ws := cfg
		ws.transport = transportWS
		if firstWS := ws.attempt(); firstWS.ingressIndex != 0 {
			t.Fatal("obfs failure cooled the same IP in WSS")
		}
		time.Sleep(ingressRotationCooldown + time.Nanosecond)
		cfg.ingress.notify(first, pathFailure)
		recovered := cfg.attempt()
		if recovered.ingressIndex != 0 {
			t.Fatal("a stale failure took a recovered ingress out of rotation")
		}
		cfg.ingress.notify(recovered, pathFailure)
		if second, secondAgain := cfg.attempt(), cfg.attempt(); second.ingressIndex != 1 || secondAgain.ingressIndex != 1 {
			t.Fatal("a fresh failure did not start a new cooldown")
		}
		time.Sleep(5 * time.Hour)
		synctest.Wait()
	})
}

func TestIngressRotationRetriesOnlyBeforeAnApplicationRequest(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		cfg := rotationConfig(t, clientParams{
			ServerAddr: "192.0.2.1:28479", IngressIPs: "192.0.2.1,192.0.2.2,192.0.2.3",
			DialTimeout: 10 * time.Second, HandshakeTimeout: 5 * time.Second,
		})
		cfg.ingress.probe = func(context.Context, clientParams) error {
			t.Error("round-robin retry started a health probe")
			return nil
		}
		save := dialServer
		t.Cleanup(func() { dialServer = save })
		var dialed []int
		dialServer = func(attempt clientParams) (net.Conn, error) {
			dialed = append(dialed, attempt.ingressIndex)
			if len(dialed) == 1 {
				time.Sleep(3 * time.Second)
			} else if attempt.HandshakeTimeout != 2*time.Second || !attempt.awaitUpgrade {
				t.Errorf("retry budget = %v, waited for upgrade = %t", attempt.HandshakeTimeout, attempt.awaitUpgrade)
			}
			return nil, io.EOF
		}
		first := cfg.attempt()
		if _, used, err := dialAttempt(first, connectRequest()); !errors.Is(err, io.EOF) || used.ingressIndex == first.ingressIndex ||
			!slices.Equal(dialed, []int{0, 1}) {
			t.Fatalf("dialed endpoints %v, returned %d, error %v", dialed, used.ingressIndex, err)
		}
		for _, fail := range []struct {
			err   *tunnelError
			start time.Time
		}{
			{&tunnelError{phase: phaseGreeting, err: io.EOF}, time.Now()},
			{&tunnelError{phase: phaseAuthRejected, err: io.EOF}, time.Now()},
			{&tunnelError{phase: phaseConnectReply, err: io.EOF}, time.Now()},
			{&tunnelError{phase: phaseDial, beforeRequest: true, err: io.EOF}, time.Now().Add(-cfg.HandshakeTimeout)},
		} {
			before := len(dialed)
			_, used, err := cfg.ingress.retryDial(first, connectRequest(), fail.err, fail.start)
			if !errors.Is(err, fail.err) || used.ingressIndex != first.ingressIndex || len(dialed) != before {
				t.Fatalf("unsafe or expired retry after %s: endpoints %v, returned %d, error %v", fail.err.phase, dialed, used.ingressIndex, err)
			}
		}
		ctx, cancel := context.WithCancel(t.Context())
		cfg.ingress.ctx = ctx
		cancel()
		before := len(dialed)
		abandoned := &tunnelError{phase: phaseDial, beforeRequest: true, err: io.EOF}
		_, used, err := cfg.ingress.retryDial(first, connectRequest(), abandoned, time.Now())
		if !errors.Is(err, abandoned) || used.ingressIndex != first.ingressIndex || len(dialed) != before {
			t.Fatalf("shutdown triggered another dial: endpoints %v, returned %d, error %v", dialed, used.ingressIndex, err)
		}
	})
}

func TestIngressRotationRetriesRealWSSDial(t *testing.T) {
	cfg, echo := earlyNode(t, "")
	working, err := url.Parse(cfg.WSUrl)
	if err != nil {
		t.Fatal(err)
	}
	failed := working.Clone()
	failed.Host = net.JoinHostPort("127.0.0.2", working.Port())
	cfg.ServerAddr, cfg.WSUrl = failed.Host, failed.String()
	cfg.ServerName = working.Hostname()
	cfg.IngressIPs = failed.Hostname() + "," + working.Hostname()
	cfg = rotationConfig(t, cfg)
	tunnel, used, err := dialAttempt(cfg.attempt(), connectTo(t, echo))
	if err != nil {
		t.Fatal(err)
	}
	echoThrough(t, tunnel)
	if next := cfg.attempt(); used.ServerAddr != working.Host || next.ServerAddr != working.Host {
		t.Fatalf("dial used %q, next %q, want %q during cooldown", used.ServerAddr, next.ServerAddr, working.Host)
	}
}

func TestIngressRotationRunsWithOneConfiguredAddress(t *testing.T) {
	node, echo := earlyNode(t, "")
	working, err := url.Parse(node.WSUrl)
	if err != nil {
		t.Fatal(err)
	}
	baseline := working.Clone()
	baseline.Host = net.JoinHostPort("127.0.0.2", working.Port())
	var cfg clientParams
	if err := env.ParseWithOptions(&cfg, env.Options{Environment: map[string]string{
		"SERVER_ADDR":          baseline.Host,
		"WS_URL":               baseline.String(),
		"SERVER_NAME":          working.Hostname(),
		"WS_TLS_SESSION_CACHE": "false",
		"CLIENT_LISTEN_ADDR":   "127.0.0.1:0",
		"OBFS_PSK":             testPSK32,
		"TRANSPORT":            "ws",
		"INGRESS_CAROUSEL":     "true",
		"INGRESS_IPS":          working.Hostname(),
	}}); err != nil {
		t.Fatal(err)
	}
	if !prepare(&cfg) {
		t.Fatal("single-address rotation configuration refused")
	}
	cfg.rootCAs = node.rootCAs
	listener, err := net.Listen("tcp", cfg.ListenAddr)
	if err != nil {
		t.Fatal(err)
	}
	cfg.ListenAddr = listener.Addr().String()
	cfg.instance = new(clientState)
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- serve(ctx, listener, cfg, true, false) }()
	defer func() {
		cancel()
		if err := <-done; err != nil {
			t.Error(err)
		}
	}()
	deadline := time.Now().Add(5 * time.Second)
	dialer := net.Dialer{Deadline: deadline}
	app, err := dialer.DialContext(ctx, "tcp", cfg.ListenAddr)
	if err != nil {
		t.Fatalf("local SOCKS listener was not ready: %v", err)
	}
	app.SetDeadline(deadline)
	defer app.Close()
	if _, err := app.Write([]byte{5, 1, 0}); err != nil {
		t.Fatal(err)
	}
	var greeting [2]byte
	if _, err := io.ReadFull(app, greeting[:]); err != nil || greeting != [2]byte{5, 0} {
		t.Fatalf("local SOCKS greeting = %x, error %v", greeting, err)
	}
	if _, err := app.Write(connectTo(t, echo)); err != nil {
		t.Fatal(err)
	}
	echoThrough(t, app)
}
