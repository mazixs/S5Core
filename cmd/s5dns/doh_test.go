package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	dns "golang.org/x/net/dns/dnsmessage"
)

func TestDoHRecoveryAfterHTTP2Timeout(t *testing.T) {
	for _, stage := range []string{"headers", "body"} {
		t.Run(stage, func(t *testing.T) {
			// A stale backend stops answering on this HTTP/2 connection.
			// Another stream on it is still delivering a valid response.
			var stale atomic.Pointer[string]
			started, release := make(chan struct{}), make(chan struct{})
			stalled := make(chan struct{})
			srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				var msg dns.Message
				raw, err := io.ReadAll(r.Body)
				if err != nil || msg.Unpack(raw) != nil || len(msg.Questions) != 1 || r.ProtoMajor != 2 {
					t.Error("expected a DNS query over HTTP/2")
					return
				}
				q := msg.Questions[0]
				w.Header().Set("Content-Type", mediaType)
				if stale.CompareAndSwap(nil, &r.RemoteAddr) {
					close(started)
					select {
					case <-release:
					case <-r.Context().Done():
						return
					}
				} else if *stale.Load() == r.RemoteAddr {
					if q.Name.String() == "stall.example." {
						if stage == "body" {
							w.(http.Flusher).Flush()
						}
						close(stalled)
						<-r.Context().Done()
						return
					}
					http.Error(w, "unavailable on this connection", http.StatusServiceUnavailable)
					return
				}
				answer, err := response(q, dns.RCodeSuccess, 60)
				if err != nil {
					t.Error(err)
					return
				}
				w.Write(answer)
			}))
			var sockets atomic.Int32
			srv.Config.ConnState = func(_ net.Conn, state http.ConnState) {
				if state == http.StateNew {
					sockets.Add(1)
				}
			}
			srv.EnableHTTP2 = true
			srv.StartTLS()
			defer srv.Close()
			u, err := newUpstream(srv.URL, srv.Listener.Addr().String(), &net.Dialer{})
			if err != nil {
				t.Fatal(err)
			}
			defer u.transport.CloseIdleConnections()
			roots := x509.NewCertPool()
			roots.AddCert(srv.Certificate())
			u.transport.TLSClientConfig = &tls.Config{RootCAs: roots}

			ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
			defer cancel()
			exchange := func(ctx context.Context, wire []byte) error {
				var msg dns.Message
				if err := msg.Unpack(wire); err != nil {
					return err
				}
				_, err := u.exchange(ctx, wire, msg.Questions[0])
				return err
			}
			active := make(chan error, 1)
			wire := query(t, "active.example", 0)
			go func() { active <- exchange(ctx, wire) }()
			select {
			case <-started:
			case err := <-active:
				t.Fatalf("first request failed to start: %v", err)
			}
			short, stop := context.WithTimeout(ctx, primaryBudget)
			defer stop()
			if err := exchange(short, query(t, "stall.example", 0)); !errors.Is(err, context.DeadlineExceeded) {
				t.Fatalf("wanted a timeout on the shared connection, got %v", err)
			}
			select {
			case <-stalled:
			default:
				t.Fatal("request did not reach the stalled backend")
			}
			close(release)
			if err := <-active; err != nil {
				t.Fatalf("parallel request interrupted: %v", err)
			}

			r := resolver{primary: u.exchange, generation: 1}
			r.probe(ctx)
			r.probe(ctx)
			if n := sockets.Load(); n != 2 {
				t.Fatalf("opened %d connections, want one stalled and one reused after recovery", n)
			}
			if r.generation != 2 {
				t.Fatal("health probes did not recover on a new connection")
			}
		})
	}
}
