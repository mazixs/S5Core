package main

import (
	"context"
	"encoding/binary"
	"errors"
	"net"
	"net/http"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	dns "golang.org/x/net/dns/dnsmessage"
)

func query(t *testing.T, name string, id uint16) []byte {
	t.Helper()
	m := dns.Message{Header: dns.Header{ID: id, RecursionDesired: true},
		Questions: []dns.Question{{Name: dns.MustNewName(name + "."), Type: dns.TypeA, Class: dns.ClassINET}}}
	wire, err := m.Pack()
	if err != nil {
		t.Fatal(err)
	}
	return wire
}

func response(q dns.Question, code dns.RCode, ttl uint32) ([]byte, error) {
	m := dns.Message{Header: dns.Header{Response: true, RCode: code}, Questions: []dns.Question{q}}
	if ttl > 0 {
		m.Answers = []dns.Resource{{Header: dns.ResourceHeader{Name: q.Name, Class: q.Class, TTL: ttl},
			Body: &dns.AResource{A: [4]byte{192, 0, 2, 1}}}}
	}
	return m.Pack()
}

func decoded(t *testing.T, wire []byte, code dns.RCode) dns.Message {
	t.Helper()
	var got dns.Message
	if err := got.Unpack(wire); err != nil || got.RCode != code || !got.Response {
		t.Fatalf("want %v, got %+v: %v", code, got.Header, err)
	}
	return got
}

func TestOversizedDatagramLeavesDNSAvailable(t *testing.T) {
	c, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	r := resolver{timeout: 3 * time.Second, primary: func(_ context.Context, _ []byte, q dns.Question) ([]byte, error) {
		return response(q, dns.RCodeSuccess, 10)
	}}
	var wg sync.WaitGroup
	done := make(chan error, 1)
	wg.Go(func() { done <- r.serveUDP(t.Context(), c, &wg) })
	defer func() { _ = c.Close(); wg.Wait() }()
	client, err := net.Dial("udp4", c.LocalAddr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	if err := client.SetDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	for _, wire := range [][]byte{make([]byte, maxQuery*2), query(t, "still.example", 41)} {
		if _, err := client.Write(wire); err != nil {
			t.Fatal(err)
		}
	}
	var buf [512]byte
	n, err := client.Read(buf[:])
	if err != nil {
		select {
		case stopped := <-done:
			t.Fatalf("listener stopped on oversized input: %v", stopped)
		default:
			t.Fatal(err)
		}
	}
	if decoded(t, buf[:n], dns.RCodeSuccess).ID != 41 {
		t.Fatal("wrong DNS response")
	}
}

func TestDoHFreshness(t *testing.T) {
	q := dns.Question{Name: dns.MustNewName("address.example."), Class: dns.ClassINET, Type: dns.TypeA}
	raw, err := response(q, dns.RCodeSuccess, 30)
	if err != nil {
		t.Fatal(err)
	}
	m := decoded(t, raw, dns.RCodeSuccess)
	opt := dns.Resource{Body: &dns.OPTResource{}}
	if err := opt.Header.SetEDNS0(1232, 0, true); err != nil {
		t.Fatal(err)
	}
	m.Additionals = []dns.Resource{opt}
	for _, tt := range []struct {
		age, policy string
		want        uint32
	}{
		{"25", "", 5},
		{"32", "", 0},
		{"5", "public, max-age=15", 10},
		{"", "NO-STORE", 0},
		{"", "max-age=20, no-cache", 0},
		{"invalid", "", 0},
	} {
		wire, err := m.Pack()
		if err != nil {
			t.Fatal(err)
		}
		age, limit := freshness(http.Header{"Age": {tt.age}, "Cache-Control": {tt.policy}})
		if !adjustTTLs(wire, age, limit) || cacheTTL(wire) != tt.want {
			t.Fatalf("age %q policy %q cache TTL %d, want %d", tt.age, tt.policy, cacheTTL(wire), tt.want)
		}
		got := decoded(t, wire, dns.RCodeSuccess)
		if got.Answers[0].Header.TTL != tt.want || !got.Additionals[0].Header.DNSSECAllowed() {
			t.Fatalf("bad TTL or EDNS flags for %+v", tt)
		}
	}
	for n := range raw {
		if adjustTTLs(raw[:n], 1, maxTTL) {
			t.Fatalf("accepted truncated answer (%d bytes)", n)
		}
	}
}

func TestOutageAndRecovery(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var primary, backup int
		healthy := false
		r := resolver{timeout: 4 * time.Second, private: []string{"lan", "corp.example"}}
		r.primary = func(ctx context.Context, _ []byte, q dns.Question) ([]byte, error) {
			primary++
			if !healthy {
				<-ctx.Done()
				return nil, ctx.Err()
			}
			return response(q, dns.RCodeSuccess, 30)
		}
		r.backup = func(_ context.Context, _ []byte, q dns.Question) ([]byte, error) {
			backup++
			return response(q, dns.RCodeSuccess, 2)
		}
		for _, name := range []string{"printer", "host.LAN", "service.corp.example"} {
			decoded(t, r.answer(t.Context(), query(t, name, 42), true), dns.RCodeRefused)
		}
		start := time.Now()
		lookup := func(name string) { decoded(t, r.answer(t.Context(), query(t, name, 42), true), dns.RCodeSuccess) }
		lookup("a.example")
		lookup("b.example")
		if primary != 1 || backup != 2 || time.Since(start) != primaryBudget {
			t.Fatalf("primary=%d backup=%d elapsed=%v", primary, backup, time.Since(start))
		}
		for _, up := range []bool{true, false, true} {
			healthy = up
			r.probe(t.Context())
		}
		lookup("c.example")
		if primary != 4 || backup != 3 {
			t.Fatalf("premature recovery: primary=%d backup=%d", primary, backup)
		}
		r.probe(t.Context())
		lookup("d.example")
		if primary != 6 || backup != 3 {
			t.Fatalf("did not recover: primary=%d backup=%d", primary, backup)
		}
	})
}

func TestCoalesceWithoutSharingIDs(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var n atomic.Int32
		r := resolver{timeout: 5 * time.Second}
		r.primary = func(_ context.Context, wire []byte, q dns.Question) ([]byte, error) {
			n.Add(1)
			if binary.BigEndian.Uint16(wire) != 0 {
				t.Error("forwarded local ID")
			}
			time.Sleep(time.Millisecond)
			return response(q, dns.RCodeSuccess, 2)
		}
		var wg sync.WaitGroup
		for i := range 12 {
			packet := query(t, "a.example", uint16(i+1))
			wg.Go(func() {
				got := decoded(t, r.answer(t.Context(), packet, true), dns.RCodeSuccess)
				if got.ID != uint16(i+1) {
					t.Errorf("got ID %d, want %d", got.ID, i+1)
				}
			})
		}
		wg.Wait()
		time.Sleep(time.Second)
		packet := query(t, "a.example", 99)
		got := decoded(t, r.answer(t.Context(), packet, false), dns.RCodeSuccess)
		if got.ID != 99 || got.Answers[0].Header.TTL != 1 || n.Load() != 1 {
			t.Fatalf("cached %v calls=%d", got, n.Load())
		}
		time.Sleep(time.Second)
		decoded(t, r.answer(t.Context(), packet, false), dns.RCodeSuccess)
		if n.Load() != 2 {
			t.Fatal("expired answer reused")
		}
	})
}

func TestAlternateRelay(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var slow, fast int
		stalled := func(ctx context.Context, _ []byte, _ dns.Question) ([]byte, error) {
			slow++
			<-ctx.Done()
			return nil, ctx.Err()
		}
		healthy := func(_ context.Context, _ []byte, q dns.Question) ([]byte, error) {
			fast++
			return response(q, dns.RCodeSuccess, 60)
		}
		r := resolver{timeout: 5 * time.Second, primary: stalled, backup: alternateRelay(stalled, healthy)}
		start := time.Now()
		for _, name := range []string{"one.example", "two.example"} {
			decoded(t, r.answer(t.Context(), query(t, name, 42), true), dns.RCodeSuccess)
		}
		if slow != 2 || fast != 2 || time.Since(start) != 3250*time.Millisecond {
			t.Fatalf("calls %d/%d, elapsed %s", slow, fast, time.Since(start))
		}
		unavailable := func(context.Context, []byte, dns.Question) ([]byte, error) { return nil, errServfail }
		if _, err := alternateRelay(unavailable, healthy)(t.Context(), nil, dns.Question{}); !errors.Is(err, errServfail) || fast != 2 {
			t.Fatal("retried the same resolver for a valid SERVFAIL")
		}
	})
	for _, extra := range []string{"", "localhost:1080", "127.0.0.1:5354", "[::ffff:127.0.0.1]:1080", "127.0.0.1:1081,127.0.0.1:1082"} {
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		err := run(ctx, "127.0.0.1:5354", "https://resolver.example/dns-query", "192.0.2.1:443", "127.0.0.1:1080,"+extra, "", 4*time.Second)
		if err == nil || errors.Is(err, context.Canceled) {
			t.Fatalf("invalid alternate %q accepted", extra)
		}
	}
}

func TestBackupPolicy(t *testing.T) {
	var code dns.RCode
	calls := 0
	r := resolver{timeout: 4 * time.Second}
	r.primary = func(_ context.Context, _ []byte, q dns.Question) ([]byte, error) {
		if code == dns.RCodeServerFailure {
			return nil, errServfail
		}
		return response(q, code, 0)
	}
	r.backup = func(context.Context, []byte, dns.Question) ([]byte, error) {
		calls++
		return nil, errors.New("SOCKS offline")
	}
	for _, c := range []dns.RCode{dns.RCodeNameError, dns.RCodeRefused, dns.RCodeSuccess, dns.RCodeServerFailure, dns.RCodeServerFailure} {
		code = c
		decoded(t, r.answer(t.Context(), query(t, "a.example", 11), true), code)
	}
	if calls != 1 {
		t.Fatalf("backup calls %d", calls)
	}
}
