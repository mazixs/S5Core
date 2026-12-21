package main

import (
	"context"
	"net"
	"testing"
	"time"

	"github.com/mazixs/S5Core/scripts/matrix/internal/stand"
	"github.com/quic-go/quic-go"
)

func loopbackPackets(t *testing.T) *net.UDPConn {
	t.Helper()
	pc, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pc.Close() })
	return pc
}

func TestQUICDatagramTicksUseFilteredOrigin(t *testing.T) {
	pc := filteredPacketConn{loopbackPackets(t), nil}
	if _, ok := any(pc).(quic.OOBCapablePacketConn); ok {
		t.Fatal("origin offers unfiltered reads")
	}
	cert, roots, _ := stand.SelfSigned(pc.LocalAddr().(*net.UDPAddr).IP)
	l, err := listenTicks(pc, cert)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = l.Close() }()
	go echoTicks(l)
	ctx, cancel := context.WithTimeout(t.Context(), 4*time.Second)
	defer cancel()
	c, err := dialTicks(ctx, "", &origin{roots: roots, QUICEcho: pc.LocalAddr().String()})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	defer context.AfterFunc(ctx, func() { _ = c.Close() })()
	if _, err = c.WriteTo([]byte("tick"), nil); err != nil {
		t.Fatal(err)
	}
	var buf [8]byte
	n, _, err := c.ReadFrom(buf[:])
	if err != nil || string(buf[:n]) != "tick" {
		t.Fatalf("echo %q, err=%v", buf[:n], err)
	}
}

func TestSOCKSMeasurementRequiresSelectedRelay(t *testing.T) {
	rx, relay, other := loopbackPackets(t), loopbackPackets(t), loopbackPackets(t)
	pc := socksPacketConn{udp: rx, relay: relay.LocalAddr().(*net.UDPAddr), rbuf: make([]byte, 128)}
	if err := pc.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	send := func(sender *net.UDPConn, reserved, seq byte) {
		header := appendAddr([]byte{reserved, 0, 0}, "127.0.0.1", 1234)
		if _, err := sender.WriteTo(append(header, seq), rx.LocalAddr()); err != nil {
			t.Fatal(err)
		}
	}
	send(other, 0, 1)
	send(relay, 1, 2)
	send(relay, 0, 3)
	var data [8]byte
	n, _, err := pc.ReadFrom(data[:])
	if err != nil || n != 1 || data[0] != 3 {
		t.Fatalf("got %v, err=%v", data[:n], err)
	}
}
