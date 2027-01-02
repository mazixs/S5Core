package main

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"sync"
	"time"
)

func socksGreet(c net.Conn) error {
	if _, err := c.Write([]byte{5, 1, 0}); err != nil {
		return err
	}
	var r [2]byte
	if _, err := io.ReadFull(c, r[:]); err != nil {
		return err
	}
	if r[0] != 5 || r[1] != 0 {
		return fmt.Errorf("socks greeting refused: %v", r)
	}
	return nil
}

func appendAddr(b []byte, host string, port int) []byte {
	if ip := net.ParseIP(host); ip != nil && ip.To4() != nil {
		b = append(b, 1)
		b = append(b, ip.To4()...)
	} else if ip != nil {
		b = append(b, 4)
		b = append(b, ip.To16()...)
	} else {
		b = append(b, 3, byte(len(host)))
		b = append(b, host...)
	}
	return binary.BigEndian.AppendUint16(b, uint16(port))
}

func readReply(c net.Conn) (*net.UDPAddr, error) {
	var h [4]byte
	if _, err := io.ReadFull(c, h[:]); err != nil {
		return nil, err
	}
	if h[0] != 5 || h[1] != 0 || h[2] != 0 {
		return nil, fmt.Errorf("socks reply %d", h[1])
	}
	var ip net.IP
	switch h[3] {
	case 1:
		ip = make(net.IP, 4)
	case 4:
		ip = make(net.IP, 16)
	case 3:
		var n [1]byte
		if _, err := io.ReadFull(c, n[:]); err != nil {
			return nil, err
		}
		if n[0] == 0 {
			return nil, errors.New("empty SOCKS5 reply domain")
		}
		if _, err := io.ReadFull(c, make([]byte, n[0])); err != nil {
			return nil, err
		}
	default:
		return nil, fmt.Errorf("socks atyp %d", h[3])
	}
	if ip != nil {
		if _, err := io.ReadFull(c, ip); err != nil {
			return nil, err
		}
	}
	var p [2]byte
	if _, err := io.ReadFull(c, p[:]); err != nil {
		return nil, err
	}
	return &net.UDPAddr{IP: ip, Port: int(binary.BigEndian.Uint16(p[:]))}, nil
}

// proxySource is the local address of every connection to the proxy, TCP and
// UDP, so netem can tell the client-proxy leg from the proxy-origin one; nil
// leaves the choice to the kernel. A direct run binds to it too, so that a
// queue can tell its two directions apart.
var proxySource net.IP

func proxyDialer() *net.Dialer {
	d := &net.Dialer{}
	if proxySource != nil {
		d.LocalAddr = &net.TCPAddr{IP: proxySource}
	}
	return d
}

// A canceled setup owns its socket until stop succeeds. Close unblocks a
// pending greeting or reply even if the socket cannot change its deadline.
func socksRequest(ctx context.Context, c net.Conn, request []byte) (*net.UDPAddr, error) {
	if dl, ok := ctx.Deadline(); ok {
		if err := c.SetDeadline(dl); err != nil {
			return nil, err
		}
	}
	stop := context.AfterFunc(ctx, func() { _ = c.Close() })
	defer stop()
	if err := socksGreet(c); err != nil {
		return nil, err
	}
	if _, err := c.Write(request); err != nil {
		return nil, err
	}
	reply, err := readReply(c)
	if err != nil {
		return nil, err
	}
	if !stop() {
		return nil, ctx.Err()
	}
	if err := c.SetDeadline(time.Time{}); err != nil {
		return nil, err
	}
	return reply, nil
}

// dialer returns a TCP dial function: direct when socks is empty.
func dialer(socks string) func(ctx context.Context, network, addr string) (net.Conn, error) {
	d := proxyDialer()
	if socks == "" {
		return d.DialContext
	}
	return func(ctx context.Context, _, addr string) (net.Conn, error) {
		host, ps, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, err
		}
		port, err := strconv.Atoi(ps)
		if err != nil || port < 1 || port > 65535 || host == "" || len(host) > 255 {
			return nil, errors.New("invalid SOCKS5 destination")
		}
		c, err := d.DialContext(ctx, "tcp", socks)
		if err != nil {
			return nil, err
		}
		if _, err := socksRequest(ctx, c, appendAddr([]byte{5, 1, 0}, host, port)); err != nil {
			_ = c.Close()
			return nil, err
		}
		return c, nil
	}
}

// socksPacketConn is a SOCKS5 UDP association seen as a net.PacketConn.
// It deliberately has no SyscallConn: quic-go would read the socket itself.
type socksPacketConn struct {
	udp   *net.UDPConn
	relay *net.UDPAddr
	ctl   net.Conn
	rbuf  []byte
	wmu   sync.Mutex
	wbuf  []byte
}

// listenPacket binds to loopback only behind a SOCKS relay: a direct socket on
// 127.0.0.1 cannot reach a remote origin, and the kernel drops what it sends.
func listenPacket(ctx context.Context, socks string) (net.PacketConn, error) {
	// A local proxy is answered on loopback only; a remote one needs a route out.
	var bind *net.UDPAddr
	if h, _, err := net.SplitHostPort(socks); err == nil {
		if ip := net.ParseIP(h); ip != nil && ip.IsLoopback() {
			bind = &net.UDPAddr{IP: ip}
		}
		// The server takes datagrams only from the address of the control connection.
		if proxySource != nil {
			bind = &net.UDPAddr{IP: proxySource}
		}
	} else if proxySource != nil {
		bind = &net.UDPAddr{IP: proxySource}
	}
	udp, err := net.ListenUDP("udp", bind)
	if err != nil {
		return nil, err
	}
	_ = udp.SetReadBuffer(4 << 20)
	_ = udp.SetWriteBuffer(4 << 20)
	if socks == "" {
		return udp, nil
	}
	ctl, err := proxyDialer().DialContext(ctx, "tcp", socks)
	if err != nil {
		_ = udp.Close()
		return nil, err
	}
	fail := func(err error) (net.PacketConn, error) { _ = ctl.Close(); _ = udp.Close(); return nil, err }
	relay, err := socksRequest(ctx, ctl, []byte{5, 3, 0, 1, 0, 0, 0, 0, 0, 0})
	if err != nil {
		return fail(err)
	}
	if relay.Port == 0 || relay.IP == nil {
		return fail(errors.New("SOCKS5 measurement requires an IP relay with a nonzero port"))
	}
	if relay.IP.IsUnspecified() {
		peer := ctl.RemoteAddr().(*net.TCPAddr)
		relay.IP, relay.Zone = peer.IP, peer.Zone
	}
	return &socksPacketConn{udp: udp, relay: relay, ctl: ctl, rbuf: make([]byte, 65535), wbuf: make([]byte, 0, 65535)}, nil
}

func (p *socksPacketConn) WriteTo(b []byte, addr net.Addr) (int, error) {
	ua, ok := addr.(*net.UDPAddr)
	if !ok {
		return 0, errors.New("not a UDP address")
	}
	p.wmu.Lock()
	defer p.wmu.Unlock()
	buf := appendAddr(append(p.wbuf[:0], 0, 0, 0), ua.IP.String(), ua.Port)
	buf = append(buf, b...)
	p.wbuf = buf[:0]
	if _, err := p.udp.WriteToUDP(buf, p.relay); err != nil {
		return 0, err
	}
	return len(b), nil
}

func (p *socksPacketConn) ReadFrom(b []byte) (int, net.Addr, error) {
	for {
		n, peer, err := p.udp.ReadFromUDPAddrPort(p.rbuf)
		if err != nil {
			return 0, nil, err
		}
		relay := p.relay.AddrPort()
		if peer.Port() != relay.Port() || peer.Addr().Unmap() != relay.Addr().Unmap() {
			continue
		}
		d := p.rbuf[:n]
		if len(d) < 10 || d[0] != 0 || d[1] != 0 || d[2] != 0 {
			continue
		}
		var src *net.UDPAddr
		switch d[3] {
		case 1:
			src = &net.UDPAddr{IP: net.IP(append([]byte(nil), d[4:8]...)), Port: int(binary.BigEndian.Uint16(d[8:10]))}
			d = d[10:]
		case 4:
			if len(d) < 22 {
				continue
			}
			src = &net.UDPAddr{IP: net.IP(append([]byte(nil), d[4:20]...)), Port: int(binary.BigEndian.Uint16(d[20:22]))}
			d = d[22:]
		default:
			continue
		}
		return copy(b, d), src, nil
	}
}

func (p *socksPacketConn) Close() error {
	_ = p.ctl.Close()
	return p.udp.Close()
}

func (p *socksPacketConn) LocalAddr() net.Addr                { return p.udp.LocalAddr() }
func (p *socksPacketConn) SetDeadline(t time.Time) error      { return p.udp.SetDeadline(t) }
func (p *socksPacketConn) SetReadDeadline(t time.Time) error  { return p.udp.SetReadDeadline(t) }
func (p *socksPacketConn) SetWriteDeadline(t time.Time) error { return p.udp.SetWriteDeadline(t) }
func (p *socksPacketConn) SetReadBuffer(n int) error          { return p.udp.SetReadBuffer(n) }
func (p *socksPacketConn) SetWriteBuffer(n int) error         { return p.udp.SetWriteBuffer(n) }
