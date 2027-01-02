package s5session

import (
	"context"
	"net"
	"testing"
	"time"
)

// Exercise actual TCP address changes inside the loopback prefix.
func TestRebindSameStream(t *testing.T) {
	c, s, _ := pair(t)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	if _, err := s.Publish("data", echoService); err != nil {
		t.Fatal(err)
	}
	empty, err := NewServer(ctx, s.config, s.peer)
	if err != nil {
		t.Fatal(err)
	}
	defer empty.Close()
	route := func(dst *Session, host byte) Route {
		return func(ctx context.Context) (net.Conn, error) {
			ln, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
			if err != nil {
				return nil, err
			}
			defer ln.Close()
			ip := net.IPv4(127, 0, 0, host)
			d := net.Dialer{LocalAddr: &net.TCPAddr{IP: ip}}
			client, err := d.DialContext(ctx, "tcp4", ln.Addr().String())
			if err != nil {
				return nil, err
			}
			peer, err := ln.AcceptTCP()
			if err != nil {
				client.Close()
				return nil, err
			}
			if !peer.RemoteAddr().(*net.TCPAddr).IP.Equal(ip) {
				client.Close()
				peer.Close()
				return nil, ErrPath
			}
			go func() { _ = dst.Accept(dst.ctx, peer) }()
			return client, nil
		}
	}
	p, err := c.Connect(ctx, route(s, 1))
	if err != nil {
		t.Fatal(err)
	}
	st, err := c.Open(ctx, "data")
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	echo(t, st, []byte("first address"))
	// Even with the very same certificates a different server instance
	// must not take over a logical session it has never accepted.
	if err = p.Migrate(ctx, route(empty, 2)); err == nil {
		t.Fatal("resumed without server state")
	}
	echo(t, st, []byte("still on first address"))
	if err = p.Migrate(ctx, route(s, 2)); err != nil {
		t.Fatal(err)
	}
	echo(t, st, []byte("second address"))
	s.mu.Lock()
	defer s.mu.Unlock()
	if w := s.paths[p.slot].live; w == nil || !w.raw.RemoteAddr().(*net.TCPAddr).IP.Equal(net.IPv4(127, 0, 0, 2)) || w.load != 1 {
		t.Fatal("stream did not migrate to the new source")
	}
}
