package main

import (
	"context"
	"encoding/binary"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/netip"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
)

// Both endpoints configure their own packet filters. A peer can never
// advertise a route, choose an interface, or change the machine's routes.
type networks []netip.Prefix

func (nets *networks) add(text string) error {
	n, err := netip.ParsePrefix(text)
	if err != nil || n.Bits() == 0 || n != n.Masked() || n.Addr().Is4In6() || !n.Addr().IsGlobalUnicast() {
		return errors.New("expected a unicast network in canonical CIDR notation")
	}
	for _, old := range *nets {
		if old.Overlaps(n) {
			return errors.New("duplicate or overlapping networks")
		}
	}
	*nets = append(*nets, n)
	return nil
}

func (nets networks) routes(ip netip.Addr) bool {
	return slices.ContainsFunc(nets, func(n netip.Prefix) bool { return n.Contains(ip) })
}

func (nets networks) hasIPv6() bool {
	return slices.ContainsFunc(nets, func(n netip.Prefix) bool { return n.Addr().Is6() })
}

func (nets networks) contains(ip netip.Addr) bool {
	if !ip.IsGlobalUnicast() || ip.Is4In6() {
		return false
	}
	for _, n := range nets {
		if n.Contains(ip) {
			// Exclude the network and directed broadcast addresses on IPv4 LANs.
			return !ip.Is4() || n.Bits() >= 31 || (ip != n.Addr() && n.Contains(ip.Next()))
		}
	}
	return false
}

type l3Config struct {
	name        string
	local, peer networks
}

func (c *l3Config) flags(fs *flag.FlagSet) {
	fs.StringVar(&c.name, "tun", "", "existing Linux TUN interface for the IP link")
	fs.Func("local-net", "local TUN address or subnet in CIDR notation (repeatable)", c.local.add)
	fs.Func("peer-net", "remote TUN address or subnet in CIDR notation (repeatable)", c.peer.add)
}

func (c l3Config) enabled() bool { return c.name != "" }

func (c l3Config) validate() error {
	if !c.enabled() && len(c.local)+len(c.peer) == 0 {
		return nil
	}
	if runtime.GOOS != "linux" {
		return errors.New("the TUN link requires Linux")
	}
	if !c.enabled() || len(c.local) == 0 || len(c.peer) == 0 {
		return errors.New("TUN requires -tun, -local-net and -peer-net together")
	}
	if len(c.name) > 15 || strings.ContainsAny(c.name, "%/\x00 \t\r\n") {
		return errors.New("invalid TUN interface name")
	}
	for _, local := range c.local {
		if slices.ContainsFunc(c.peer, local.Overlaps) {
			return errors.New("the local and peer networks must be disjoint")
		}
	}
	is4 := func(n netip.Prefix) bool { return n.Addr().Is4() }
	if slices.ContainsFunc(c.local, is4) != slices.ContainsFunc(c.peer, is4) || c.local.hasIPv6() != c.peer.hasIPv6() {
		return errors.New("configure both ends of each IP address family")
	}
	return nil
}

func (c l3Config) start(p *peer) error {
	if !c.enabled() {
		return nil
	}
	dev, mtu, err := openTUN(c.name)
	if err != nil {
		return fmt.Errorf("open TUN: %w", err)
	}
	closeDev := sync.OnceFunc(func() { closeEndpoint(dev) })
	p.add(revoke(closeDev))
	if mtu < 1280 && c.local.hasIPv6() {
		return errors.New("IPv6 requires a TUN MTU of at least 1280")
	}
	// A different MTU or protocol version cannot silently truncate packets.
	name := fmt.Sprintf("ip/1/%d", mtu)
	var started atomic.Bool
	bridge := func(ctx context.Context, conn net.Conn) {
		if !started.CompareAndSwap(false, true) {
			closeEndpoint(conn)
			return
		}
		err := c.relay(ctx, dev, closeDev, conn, mtu)
		if p.ctx.Err() == nil && p.session.Err() == nil {
			p.fail(fmt.Errorf("TUN link ended: %w", err))
		}
	}
	if p.server {
		stop, err := p.session.Publish(name, bridge)
		if err != nil {
			return fmt.Errorf("publish TUN: %w", err)
		}
		p.add(revoke(stop))
		return nil
	}
	p.workers.Go(func() {
		select {
		case <-p.ctx.Done():
			return
		case <-p.ready:
		}
		stream, err := p.openLink(name)
		if err != nil {
			if p.ctx.Err() == nil && p.session.Err() == nil {
				p.fail(fmt.Errorf("open TUN link (check peer support and MTU): %w", err))
			}
			return
		}
		bridge(p.ctx, stream)
	})
	return nil
}

// The two-byte length belongs only to the named service, inside s5session.
// TUN reads and writes are atomic packets. A short write is a failed packet.
func (c l3Config) relay(ctx context.Context, dev io.ReadWriter, closeDev func(), conn net.Conn, mtu int) error {
	stop := sync.OnceFunc(func() {
		closeDev()
		closeEndpoint(conn)
	})
	detach := context.AfterFunc(ctx, stop)
	defer detach()
	var toPeer, fromPeer packetCounts
	done := make(chan error, 2)
	go func() { done <- copyIP(dev, conn, mtu, c.local, c.peer, true, &toPeer) }()
	go func() { done <- copyIP(conn, dev, mtu, c.peer, c.local, false, &fromPeer) }()
	err := <-done
	stop()
	<-done
	log.Printf("TUN closed sent=%d received=%d rejected_local=%d rejected_peer=%d", toPeer.packets, fromPeer.packets, toPeer.rejected, fromPeer.rejected)
	return err
}

type packetCounts struct{ packets, rejected uint64 }

func copyIP(src io.Reader, dst io.Writer, mtu int, sources, destinations networks, fromTUN bool, stats *packetCounts) error {
	buf := make([]byte, 2+mtu+1)
	for {
		var n int
		var err error
		if fromTUN {
			n, err = src.Read(buf[2:])
		} else {
			if _, err = io.ReadFull(src, buf[:2]); err != nil {
				return err
			}
			n = int(binary.BigEndian.Uint16(buf))
			if n == 0 || n > mtu {
				return errors.New("invalid TUN frame length")
			}
			_, err = io.ReadFull(src, buf[2:2+n])
		}
		if err != nil {
			return err
		}
		if n == 0 {
			return io.ErrNoProgress
		}
		packet := buf[2 : 2+n]
		if n > mtu || !permitIP(packet, sources, destinations) {
			stats.rejected++
			continue
		}
		if fromTUN {
			binary.BigEndian.PutUint16(buf, uint16(n))
			packet = buf[:2+n]
		}
		written, err := dst.Write(packet)
		if err != nil {
			return err
		}
		if written != len(packet) {
			return io.ErrShortWrite
		}
		stats.packets++
	}
}

// Use the inner addresses in both directions. IPv4 options and IPv6 routing
// headers are deliberately excluded so an option cannot change the destination.
func permitIP(b []byte, sources, destinations networks) bool {
	if len(b) < 20 {
		return false
	}
	var from, to netip.Addr
	switch b[0] >> 4 {
	case 4:
		if b[0] != 0x45 || int(binary.BigEndian.Uint16(b[2:])) != len(b) {
			return false
		}
		from = netip.AddrFrom4([4]byte(b[12:16]))
		to = netip.AddrFrom4([4]byte(b[16:20]))
	case 6:
		if len(b) < 40 || int(binary.BigEndian.Uint16(b[4:]))+40 != len(b) {
			return false
		}
		next := b[6]
		if next == 44 && len(b) >= 48 { // one IPv6 Fragment header
			next = b[40]
		}
		switch next {
		case 6, 17, 58: // TCP, UDP, ICMPv6
		default:
			return false
		}
		from = netip.AddrFrom16([16]byte(b[8:24]))
		to = netip.AddrFrom16([16]byte(b[24:40]))
	default:
		return false
	}
	return sources.contains(from) && destinations.contains(to)
}
