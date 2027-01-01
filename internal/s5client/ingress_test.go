package s5client

import (
	"context"
	"errors"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
)

func TestIngressEndpoints(t *testing.T) {
	t.Parallel()
	cfg := clientParams{
		ServerAddr: "203.0.113.1:24650", IngressFallbacks: "203.0.113.2, 203.0.113.3",
		WSUrl: "wss://203.0.113.1:9443/ws?profile=alt",
	}
	points, err := ingressEndpoints(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if len(points) != 3 || points[2].serverAddr != "203.0.113.3:24650" ||
		points[2].wsURL != "wss://203.0.113.3:9443/ws?profile=alt" || points[2].wsDialer != nil {
		t.Fatalf("unexpected endpoints: %+v", points)
	}
	alternate := newIngressPool(t.Context(), points).withEndpoint(cfg, 2)
	if opts := alternate.wsOptions(); opts.Host != "203.0.113.1:9443" || opts.ServerName != "203.0.113.1" {
		t.Fatalf("alternate changed the implicit HTTP/TLS identity: %q, %q", opts.Host, opts.ServerName)
	}
	cfg.WSTLSSessionCache = true
	cfg.WSHost, cfg.ServerName = "http.example.test", "tls.example.test"
	points, err = ingressEndpoints(cfg)
	if err != nil {
		t.Fatal(err)
	}
	alternate = newIngressPool(t.Context(), points).withEndpoint(cfg, 1)
	if alternate.wsDialer == nil || points[2].wsDialer == alternate.wsDialer ||
		alternate.WSHost != cfg.WSHost || alternate.ServerName != cfg.ServerName {
		t.Fatal("alternate must keep the configured identities and its own session cache")
	}
	cfg.IngressFallbacks = "203.0.113.1"
	if _, err := ingressEndpoints(cfg); err == nil {
		t.Fatal("duplicate primary accepted")
	}
	cfg.IngressFallbacks = "203.0.113.2"
	cfg.WSUrl = "wss://other.example/ws"
	if _, err := ingressEndpoints(cfg); err == nil {
		t.Fatal("different WSS host accepted")
	}
}

func TestIngressAddressValidation(t *testing.T) {
	t.Parallel()
	cfg := clientParams{ServerAddr: "[2001:db8::1]:443", WSUrl: "wss://[2001:db8::1]/ws", IngressFallbacks: "2001:db8::2"}
	points, err := ingressEndpoints(cfg)
	if err != nil {
		t.Fatal(err)
	}
	alt := points[1]
	if alt.wsURL != "wss://[2001:db8::2]/ws" || alt.wsHost != "[2001:db8::1]" || alt.serverName != "2001:db8::1" {
		t.Fatalf("unexpected IPv6 WSS endpoint: %+v", alt)
	}
	for _, invalid := range []string{"::ffff:0.0.0.0", "224.0.0.1", "fe80::1%eth0", "2001:db8::1", "203.0.113.2,",
		"203.0.113.2,::ffff:203.0.113.2", strings.Repeat("203.0.113.2,", maxIngressFallbacks) + "203.0.113.3"} {
		cfg.IngressFallbacks = invalid
		if _, err := ingressEndpoints(cfg); err == nil {
			t.Errorf("accepted invalid fallback list %q", invalid)
		}
	}
	cfg.IngressFallbacks = "2001:db8::2"
	cfg.WSUrl = "wss://[bad/?token=private-marker"
	if _, err := ingressEndpoints(cfg); err == nil || strings.Contains(err.Error(), "private-marker") {
		t.Fatal("invalid WS_URL must produce a redacted diagnostic")
	}
	cfg.Transport = "obfs"
	if _, err := ingressEndpoints(cfg); err != nil {
		t.Fatalf("pinned obfs rejected the unused WS_URL: %v", err)
	}
}

func TestIngressConfirmation(t *testing.T) {
	t.Parallel()
	down := &tunnelError{phase: phaseDial, err: errors.New("unreachable")}
	rejected := &tunnelError{phase: phaseAuthRejected, err: errors.New("rejected")}
	destination := &tunnelError{phase: phaseConnectReply, err: errors.New("destination")}
	for _, tc := range []struct {
		name    string
		results []error
		want    []int
		chosen  int
	}{
		{"one failure", []error{down, nil}, []int{0, 0}, 0},
		{"second works", []error{down, down, nil}, []int{0, 0, 1}, 1},
		{"third works", []error{down, down, down, nil}, []int{0, 0, 1, 2}, 2},
		{"alternate rejects credentials", []error{down, down, rejected}, []int{0, 0, 1}, 0},
		{"all unavailable", []error{down, down, down, down}, []int{0, 0, 1, 2}, 0},
		{"auth rejection", []error{rejected}, []int{0}, 0},
		{"destination failure", []error{destination}, []int{0}, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			points := []ingressEndpoint{{serverAddr: "first"}, {serverAddr: "second"}, {serverAddr: "third"}}
			pool := newIngressPool(t.Context(), points)
			var got []int
			pool.probe = func(_ context.Context, cfg clientParams) error {
				got = append(got, cfg.ingressIndex)
				if len(got) > len(tc.results) {
					t.Fatalf("unexpected probe: %v", got)
				}
				return tc.results[len(got)-1]
			}
			cfg := clientParams{ingress: pool}
			old := cfg.attempt()
			pool.refresh(old)
			if next := cfg.attempt(); next.ingressIndex != tc.chosen || !slices.Equal(got, tc.want) {
				t.Fatalf("chose %s after %v, want %d after %v", next.ServerAddr, got, tc.chosen, tc.want)
			}
			if tc.chosen != 0 {
				pool.refresh(old)
				if cfg.attempt().ingressIndex != tc.chosen {
					t.Fatal("stale failure changed active address")
				}
				if wss := pool.apply(clientParams{transport: transportWS}); wss.ingressIndex != 0 {
					t.Fatal("obfs selection leaked into WSS")
				}
			}
		})
	}
}

func TestConcurrentIngressFailuresShareProbe(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		points := []ingressEndpoint{{serverAddr: "first"}, {serverAddr: "second"}, {serverAddr: "third"}}
		pool := newIngressPool(t.Context(), points)
		firstProbe := make(chan struct{})
		var got []int
		pool.probe = func(_ context.Context, cfg clientParams) error {
			got = append(got, cfg.ingressIndex)
			if len(got) == 1 {
				<-firstProbe
			}
			if cfg.ingressIndex == 0 {
				return &tunnelError{phase: phaseDial, err: errors.New("unreachable")}
			}
			return nil
		}
		cfg := clientParams{ingress: pool}
		attempt := cfg.attempt()
		var wg sync.WaitGroup
		for range 16 {
			wg.Go(func() { pool.refresh(attempt) })
		}
		synctest.Wait()
		if !slices.Equal(got, []int{0}) {
			t.Errorf("concurrent callers started more than one check: %v", got)
		}
		close(firstProbe)
		wg.Wait()
		if cfg.attempt().ingressIndex != 1 || !slices.Equal(got, []int{0, 0, 1}) {
			t.Fatalf("unexpected result after the shared check: %v", got)
		}
	})
}

func TestIngressKeepsWorkingAlternate(t *testing.T) {
	t.Parallel()
	points := []ingressEndpoint{{serverAddr: "first"}, {serverAddr: "second"}, {serverAddr: "third"}}
	pool := newIngressPool(t.Context(), points)
	pool.obfs.active = 2
	pool.probe = func(_ context.Context, cfg clientParams) error {
		if cfg.ServerAddr != "third" {
			t.Fatal("client probed the primary while the current ingress was healthy")
		}
		return nil
	}
	cfg := clientParams{ingress: pool}
	pool.refresh(cfg.attempt())
	if cfg.attempt().ServerAddr != "third" {
		t.Fatal("active address changed")
	}
}

func TestOrderedIngressRetriesPrimaryBeforeLastResort(t *testing.T) {
	points := []ingressEndpoint{{serverAddr: "primary"}, {serverAddr: "backup"}, {serverAddr: "last"}}
	for _, tc := range []struct {
		name        string
		primaryDown bool
		want        []int
		chosen      int
	}{
		{"primary recovered", false, []int{1, 1, 0}, 0},
		{"only last resort works", true, []int{1, 1, 0, 2}, 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pool := newIngressPool(t.Context(), points)
			pool.obfs.active = 1
			var got []int
			pool.probe = func(_ context.Context, cfg clientParams) error {
				got = append(got, cfg.ingressIndex)
				if cfg.ingressIndex == 1 || (cfg.ingressIndex == 0 && tc.primaryDown) {
					return &tunnelError{phase: phaseDial, err: errors.New("unreachable")}
				}
				return nil
			}
			cfg := clientParams{ingress: pool}
			pool.refresh(cfg.attempt())
			if next := cfg.attempt(); next.ingressIndex != tc.chosen || !slices.Equal(got, tc.want) {
				t.Fatalf("chose %d after %v, want %d after %v", next.ingressIndex, got, tc.chosen, tc.want)
			}
		})
	}
}

func (p *ingressPool) refresh(cfg clientParams) {
	p.refreshContext(p.ctx, cfg)
}
