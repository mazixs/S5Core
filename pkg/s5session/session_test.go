package s5session

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"math/big"
	"net"
	"os"
	"testing"
	"testing/synctest"
	"time"
)

// No external routes, credentials or certificate stores.
func testIdentity(t testing.TB) tls.Certificate {
	t.Helper()
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cert := &x509.Certificate{SerialNumber: big.NewInt(1), DNSNames: []string{"test.example"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature}
	der, err := x509.CreateCertificate(rand.Reader, cert, cert, pub, key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}
}

func pair(t testing.TB) (client, server *Session, route Route) {
	t.Helper()
	a, b := testIdentity(t), testIdentity(t)
	roots := x509.NewCertPool()
	roots.AddCert(a.Leaf)
	roots.AddCert(b.Leaf)
	cc := &tls.Config{ServerName: "test.example", RootCAs: roots, Certificates: []tls.Certificate{a}}
	sc := &tls.Config{ClientCAs: roots, Certificates: []tls.Certificate{b}}
	var err error
	client, err = NewClient(t.Context(), cc, Identity(b.Leaf))
	if err != nil {
		t.Fatal(err)
	}
	server, err = NewServer(t.Context(), sc, Identity(a.Leaf))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = client.Close(); _ = server.Close() })
	return client, server, localRoute(server)
}

func localRoute(server *Session) Route {
	return func(context.Context) (net.Conn, error) {
		c, s := net.Pipe()
		go func() { _ = server.Accept(server.ctx, s) }()
		return c, nil
	}
}

func echoService(_ context.Context, c net.Conn) { _, _ = io.Copy(c, c) }

func echo(t testing.TB, c net.Conn, b []byte) {
	t.Helper()
	if err := c.SetDeadline(time.Now().Add(4 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Write(b); err != nil {
		t.Fatal(err)
	}
	dst := make([]byte, len(b))
	if _, err := io.ReadFull(c, dst); err != nil || !bytes.Equal(b, dst) {
		t.Fatalf("bad stream round trip of %d bytes: %v", len(b), err)
	}
}

func TestBidirectionalPermissionsAndFlowControl(t *testing.T) {
	c, s, route := pair(t)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	if _, err := c.Connect(ctx, route); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Open(ctx, "admin"); !errors.Is(err, ErrDenied) {
		t.Fatalf("unpublished: %v", err)
	}
	revoke, err := c.Publish("push", echoService)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = s.Publish("pull", echoService); err != nil {
		t.Fatal(err)
	}
	type result struct {
		st  *Stream
		err error
	}
	opened := make(chan result, 1)
	go func() { st, e := s.Open(ctx, "push"); opened <- result{st, e} }()
	pull, err := c.Open(ctx, "pull")
	if err != nil {
		t.Fatal(err)
	}
	defer pull.Close()
	push := <-opened
	if push.err != nil {
		t.Fatal(push.err)
	}
	defer push.st.Close()
	echo(t, push.st, []byte("from peer"))
	_ = push.st.SetReadDeadline(time.Now().Add(5 * time.Millisecond))
	if _, err = push.st.Read(make([]byte, 1)); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("deadline: %v", err)
	}
	revoke()
	revoke()
	_ = push.st.SetReadDeadline(time.Now().Add(time.Second))
	if _, err = push.st.Read(make([]byte, 1)); !errors.Is(err, ErrDenied) {
		t.Fatalf("revocation: %v", err)
	}
	if _, err = s.Open(ctx, "push"); !errors.Is(err, ErrDenied) {
		t.Fatalf("reopened revoked: %v", err)
	}
	echo(t, pull, []byte("survives"))
	if err = pull.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	if _, err = pull.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
		t.Fatalf("FIN: %v", err)
	}
}

func TestPathHandoffAndResume(t *testing.T) {
	c, s, route := pair(t)
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	_, err := s.Publish("data", echoService)
	if err != nil {
		t.Fatal(err)
	}
	p, err := c.Connect(ctx, route)
	if err != nil {
		t.Fatal(err)
	}
	st, err := c.Open(ctx, "data")
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	echo(t, st, []byte("original"))
	_, stranger, wrong := pair(t)
	probe, stop := context.WithTimeout(ctx, 350*time.Millisecond)
	err = p.Migrate(probe, wrong)
	stop()
	stranger.mu.Lock()
	accepted := stranger.started
	stranger.mu.Unlock()
	if err == nil || !p.Stats().Connected || accepted {
		t.Fatal("untrusted path replaced the active stream")
	}
	echo(t, st, []byte("same stream"))
	data := make([]byte, window*4+23)
	rand.Read(data)
	for _, rotate := range []bool{true, false} {
		_ = st.SetDeadline(time.Now().Add(5 * time.Second))
		written := make(chan error, 1)
		go func() { _, e := st.Write(data); written <- e }()
		prefix := make([]byte, 137)
		if _, err = io.ReadFull(st, prefix); err != nil {
			t.Fatal(err)
		}
		if rotate {
			if err = p.Rotate(ctx); err != nil {
				t.Fatal(err)
			}
		} else {
			c.mu.Lock()
			raw := p.live.raw
			c.mu.Unlock()
			if err = raw.Close(); err != nil {
				t.Fatal(err)
			}
		}
		tail := make([]byte, len(data)-len(prefix))
		if _, err = io.ReadFull(st, tail); err != nil {
			t.Fatal(err)
		}
		if err = <-written; err != nil || !bytes.Equal(prefix, data[:len(prefix)]) || !bytes.Equal(tail, data[len(prefix):]) {
			t.Fatalf("interrupted payload: %v", err)
		}
	}
	echo(t, st, []byte("no replay"))
}

func TestRetryFinalAcknowledgement(t *testing.T) {
	s := &Session{}
	p := &Path{s: s}
	w := &wire{path: p, wake: make(chan struct{}, 1)}
	p.live = w
	const id = slots + 1
	s.finished[id%slots] = id
	for _, r := range []record{
		{kind: opOpen, id: id, data: []byte("echo")},
		{kind: opData, id: id, data: []byte("final")},
		{kind: opFin, id: id, at: 5},
	} {
		if !w.receive(r) {
			t.Fatalf("refused repeated record %d", r.kind)
		}
	}
	if len(w.control) != 1 || w.control[0].kind != opEnd || w.control[0].at != 5 || s.streams[id%slots] != nil {
		t.Fatalf("replayed close: %+v", w.control)
	}
}

func TestAutomaticPathRenewal(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c, s, route := pair(t)
		ctx := t.Context()
		if _, err := s.Publish("data", echoService); err != nil {
			t.Fatal(err)
		}
		p, err := c.Connect(ctx, route)
		if err != nil {
			t.Fatal(err)
		}
		st, err := c.Open(ctx, "data")
		if err != nil {
			t.Fatal(err)
		}
		defer st.Close()
		for _, byAge := range []bool{false, true} {
			c.mu.Lock()
			old := p.live
			if byAge {
				old.born = time.Now().Add(-30 * time.Minute)
			} else {
				old.sent = 1 << 30
			}
			c.mu.Unlock()
			time.Sleep(2 * time.Second)
			select {
			case <-old.done:
			default:
				t.Fatal("previous path still in use after renewal")
			}
			echo(t, st, []byte("renewed"))
		}
	})
}

func TestExhaustionAndExpiry(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c, s, route := pair(t)
		ctx := t.Context()
		if _, err := s.Publish("hold", func(ctx context.Context, _ net.Conn) { <-ctx.Done() }); err != nil {
			t.Fatal(err)
		}
		p, err := c.Connect(ctx, route)
		if err != nil {
			t.Fatal(err)
		}
		for range slots / 2 {
			if _, err = c.Open(ctx, "hold"); err != nil {
				t.Fatal(err)
			}
		}
		if _, err = c.Open(ctx, "hold"); !errors.Is(err, ErrLimit) {
			t.Fatalf("stream limit: %v", err)
		}
		parent, cancel := context.WithCancel(ctx)
		cancel()
		if _, err = c.Open(parent, "hold"); !errors.Is(err, context.Canceled) {
			t.Fatalf("canceled: %v", err)
		}
		// A previous generation cannot replace the current path.
		s.mu.Lock()
		stale := s.valid(offer{id: s.id, slot: 0, epoch: s.epochs[0]})
		s.mu.Unlock()
		if stale {
			t.Fatal("retired generation accepted")
		}
		if err = p.Close(); err != nil {
			t.Fatal(err)
		}
		time.Sleep(resumeWindow + 2*time.Second)
		if !errors.Is(c.Err(), ErrExpired) || !errors.Is(s.Err(), ErrExpired) {
			t.Fatalf("expiry: %v, %v", c.Err(), s.Err())
		}
		if _, err = c.Connect(ctx, route); !errors.Is(err, ErrExpired) {
			t.Fatalf("expired session accepted path: %v", err)
		}
	})
}

func TestPrivateAndSharedPaths(t *testing.T) {
	c, s, route := pair(t)
	ctx, cancel := context.WithTimeout(t.Context(), 6*time.Second)
	defer cancel()
	hold := func(ctx context.Context, _ net.Conn) { <-ctx.Done() }
	if _, err := s.Publish("busy", hold); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Publish("ping", echoService); err != nil {
		t.Fatal(err)
	}
	p, err := c.Connect(ctx, route)
	if err != nil {
		t.Fatal(err)
	}
	slow, err := c.Open(ctx, "busy")
	if err != nil {
		t.Fatal(err)
	}
	defer slow.Reset()
	_ = slow.SetWriteDeadline(time.Now().Add(50 * time.Millisecond))
	if n, err := slow.Write(make([]byte, window+1)); n != window || !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("window: %d %v", n, err)
	}
	shared, err := c.Open(ctx, "ping")
	if err != nil {
		t.Fatal(err)
	}
	defer shared.Close()
	private, err := c.OpenIsolated(ctx, "ping")
	if err != nil {
		t.Fatal(err)
	}
	defer private.Close()
	if p.Stats().Streams != 2 || private.path == p {
		t.Fatal("path separation")
	}
	echo(t, shared, []byte("one"))
	echo(t, private, []byte("two"))
	other, err := c.Connect(ctx, route)
	if err != nil {
		t.Fatal(err)
	}
	if err = p.Close(); err != nil {
		t.Fatal(err)
	}
	echo(t, shared, []byte("after move"))
	if other.Stats().Streams != 2 {
		t.Fatal("failed path retained shared streams")
	}
	echo(t, private, []byte("still isolated"))
	// Reuse a retired path number while the server may still remember
	// the previous isolated stream.
	if err = private.path.Close(); err != nil {
		t.Fatal(err)
	}
	for range maxPaths {
		next, err := c.OpenIsolated(ctx, "ping")
		if err != nil {
			t.Fatal(err)
		}
		echo(t, next, []byte("new isolated stream"))
		if err = next.path.Close(); err != nil {
			t.Fatal(err)
		}
	}
}
