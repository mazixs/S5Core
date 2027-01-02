package main

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"
	"time"

	"github.com/mazixs/S5Core/internal/reversepeer"
	"github.com/mazixs/S5Core/internal/testcert"
	"github.com/mazixs/S5Core/pkg/s5session"
)

func TestTwoPeersForwardOnlyThePublishedService(t *testing.T) {
	a, ak, err := testcert.Generate(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	b, bk, err := testcert.GenerateClient(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := reversepeer.Load(a, ak, a); err == nil {
		t.Fatal("accepted the same identity on both ends")
	}
	server, clientPin, err := reversepeer.Load(a, ak, b)
	if err != nil {
		t.Fatal(err)
	}
	client, serverPin, err := reversepeer.Load(b, bk, a)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	for _, listen := range []bool{false, true} {
		if err := run(ctx, client, serverPin, listen, "127.0.0.1:1234", "0.0.0.0:1234"); !errors.Is(err, errLocal) {
			t.Fatalf("non-loopback local endpoint: %v", err)
		}
	}
	s, err := s5session.NewServer(ctx, server, clientPin)
	if err != nil {
		t.Fatal(err)
	}
	defer closeEndpoint(s)
	ln, err := (&net.ListenConfig{}).Listen(ctx, "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer closeEndpoint(ln)
	f, err := s.ForwardTCP(ctx, netip.MustParseAddrPort("127.0.0.1:0"), service)
	if err != nil {
		t.Fatal(err)
	}
	defer closeEndpoint(f)
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "published on B")
	}))
	defer origin.Close()
	done := make(chan error, 2)
	go func() { done <- serve(ctx, ln, s, f) }()
	go func() {
		done <- run(ctx, client, serverPin, false, ln.Addr().String(), origin.Listener.Addr().String())
	}()

	// Dialing the forward can race the first handshake. DialTCP waits for
	// this peer to authenticate before opening a stream.
	httpClient := &http.Client{Transport: &http.Transport{DisableKeepAlives: true}}
	for range 2 {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+f.Addr().String(), nil)
		if err != nil {
			t.Fatal(err)
		}
		resp, err := httpClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		body, err := io.ReadAll(resp.Body)
		resp.Body.Close()
		if err != nil || resp.StatusCode != http.StatusOK || string(body) != "published on B" {
			t.Fatalf("unexpected forwarded response: %q, %v", body, err)
		}
	}
	if _, err := s.DialTCP(ctx, "another"); !errors.Is(err, s5session.ErrDenied) {
		t.Fatalf("unpublished service: %v", err)
	}
	cancel()
	for range 2 {
		select {
		case <-done:
		case <-time.After(2 * time.Second):
			t.Fatal("peer did not stop on cancellation")
		}
	}
}
