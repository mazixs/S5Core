package main

import (
	"context"
	"errors"
	"io"
	"net"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/mazixs/S5Core/pkg/s5session"
)

type cutNextWrite struct {
	net.Conn
	cut atomic.Bool
}

func (c *cutNextWrite) Write(b []byte) (int, error) {
	if c.cut.Swap(false) {
		c.Close()
		return 0, net.ErrClosed
	}
	return c.Conn.Write(b)
}

func TestCLIOpenLinkSurvivesStartupInterruption(t *testing.T) {
	for _, step := range []string{"before-open", "pending-open", "slots-full"} {
		t.Run(step, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) { checkLinkRecovery(t, step) })
		})
	}
}

func checkLinkRecovery(t *testing.T, step string) {
	t.Helper()
	server, client := cliSessionPeers(t, t.Context())
	const name = "ip/1/1400"
	var calls atomic.Int32
	if _, err := server.session.Publish(name, func(_ context.Context, c net.Conn) {
		calls.Add(1)
		_, _ = io.Copy(c, c)
	}); err != nil {
		t.Fatal(err)
	}
	var offline atomic.Bool
	var first *cutNextWrite
	path, err := client.session.Connect(client.ctx, func(context.Context) (net.Conn, error) {
		if offline.Load() {
			return nil, s5session.ErrPath
		}
		c, s := net.Pipe()
		if first == nil {
			first = &cutNextWrite{Conn: s}
			s = first
		}
		go func() { _ = server.session.Accept(server.ctx, s) }()
		return c, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	client.markReady()
	synctest.Wait()
	var held *s5session.Stream
	switch step {
	case "before-open":
		offline.Store(true)
		first.Close()
	case "pending-open":
		// The server receives OPEN but loses the path on its reply.
		offline.Store(true)
		first.cut.Store(true)
	case "slots-full":
		if _, err := server.session.Publish("busy", func(ctx context.Context, _ net.Conn) { <-ctx.Done() }); err != nil {
			t.Fatal(err)
		}
		for range 64 {
			st, err := client.session.Open(client.ctx, "busy")
			if errors.Is(err, s5session.ErrLimit) {
				break
			}
			if err != nil {
				t.Fatal(err)
			}
			held = st
		}
	}
	synctest.Wait()
	type result struct {
		st  *s5session.Stream
		err error
	}
	done := make(chan result, 1)
	go func() {
		st, err := client.openLink(name)
		done <- result{st, err}
	}()
	synctest.Wait()
	if path.Stats().Connected != (step == "slots-full") {
		t.Fatal("unexpected path state during interruption")
	}
	time.Sleep(12 * time.Second)
	select {
	case r := <-done:
		t.Fatalf("OPEN ended before recovery: %v", r.err)
	default:
	}
	if held != nil {
		held.Reset()
	} else {
		offline.Store(false)
	}
	select {
	case r := <-done:
		if r.err != nil {
			t.Fatal(r.err)
		}
		_ = r.st.SetDeadline(time.Now().Add(time.Second))
		if _, err := r.st.Write([]byte("ok")); err != nil {
			t.Fatal(err)
		}
		var b [2]byte
		if _, err := io.ReadFull(r.st, b[:]); err != nil || string(b[:]) != "ok" || calls.Load() != 1 {
			t.Fatalf("reply=%q handlers=%d err=%v", b, calls.Load(), err)
		}
		r.st.Reset()
	case <-time.After(3 * time.Second):
		t.Fatal("link did not open after recovery")
	}
	synctest.Wait()
	denied := make(chan error, 1)
	go func() { _, err := client.openLink("ip/1/1500"); denied <- err }()
	select {
	case err := <-denied:
		if !errors.Is(err, s5session.ErrDenied) {
			t.Fatalf("incompatible peer: %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("incompatible service should fail immediately")
	}
}
