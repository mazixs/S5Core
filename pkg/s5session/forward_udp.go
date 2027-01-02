package s5session

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"
)

const (
	udpIdle    = time.Minute
	udpBacklog = 16
	udpMax     = 65507 // Fits a UDP datagram on either IP family.
)

func udpService(name string, addr netip.AddrPort) bool {
	return validName(name) && len(name) <= 251 && !strings.HasPrefix(name, "exit/") &&
		addr.Addr().IsLoopback() && addr.Addr().Zone() == ""
}

// PublishUDP permits this peer to reach one fixed loopback UDP service.
// Each stream gets a connected socket, so only that service can reply.
// Revocation terminates the current exchanges and refuses future ones.
func (s *Session) PublishUDP(name string, target netip.AddrPort) (func(), error) {
	if !udpService(name, target) || target.Port() == 0 {
		return nil, ErrDenied
	}
	return s.publish("udp/"+name, func(ctx context.Context, conn net.Conn) {
		dst, err := net.DialUDP("udp", nil, net.UDPAddrFromAddrPort(target))
		if err != nil {
			return
		}
		udpPeer{socket: dst}.relay(ctx, conn)
	})
}

// ForwardUDP binds a loopback UDP socket for a service published by the
// peer. Each local source uses one ordered session stream over TCP. An idle
// minute releases the stream. Excess datagrams are dropped per source.
func (s *Session) ForwardUDP(ctx context.Context, bind netip.AddrPort, name string) (*Forward, error) {
	if !udpService(name, bind) {
		return nil, ErrDenied
	}
	if s.ctx.Err() != nil {
		return nil, net.ErrClosed
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	ln, err := net.ListenUDP("udp", net.UDPAddrFromAddrPort(bind))
	if err != nil {
		return nil, err
	}
	run, cancel := context.WithCancel(ctx)
	f := &Forward{addr: ln.LocalAddr().(*net.UDPAddr).AddrPort(), cancel: cancel, done: make(chan struct{})}
	detach := context.AfterFunc(s.ctx, cancel)
	go func() {
		defer close(f.done)
		defer detach()
		stop := context.AfterFunc(run, func() { closeEndpoint(ln) })
		defer stop()
		defer closeEndpoint(ln)
		var workers sync.WaitGroup
		defer workers.Wait()
		defer cancel()

		var mu sync.Mutex
		flows := make(map[netip.AddrPort]chan []byte)
		buf := make([]byte, 2+65535)
		for {
			n, src, err := ln.ReadFromUDPAddrPort(buf[2:])
			if err != nil {
				return
			}
			if !src.Addr().IsLoopback() || src.Addr().Zone() != "" || src.Port() == 0 || n > udpMax {
				continue
			}
			mu.Lock()
			q := flows[src]
			if q == nil && len(flows) < slots/2 {
				q = make(chan []byte, udpBacklog)
				flows[src] = q
				workers.Go(func() {
					open, stop := context.WithTimeout(run, handshakeBudget)
					st, err := s.Open(open, "udp/"+name)
					stop()
					if err == nil {
						udpPeer{socket: ln, source: src, queue: q}.relay(run, st)
					}
					// Keep ownership until the last reply writer has stopped.
					// A later stream for this address gets a fresh queue.
					mu.Lock()
					delete(flows, src)
					mu.Unlock()
				})
			}
			mu.Unlock()
			// This reader is the sole producer. A slow peer cannot stall
			// another source, even while its first Open is pending.
			if q != nil && len(q) < cap(q) {
				q <- bytes.Clone(udpFrame(buf, n))
			}
		}
	}()
	return f, nil
}

// The listener owns the shared socket and demultiplexes by source. At the
// service end a stream owns its connected socket and needs no input queue.
type udpPeer struct {
	socket *net.UDPConn
	source netip.AddrPort
	queue  <-chan []byte
}

// The two bytes preceding a payload are its length. Zero is a datagram,
// too. No addresses or routing instructions cross the stream.
func udpFrame(buf []byte, n int) []byte {
	binary.BigEndian.PutUint16(buf, uint16(n))
	return buf[:2+n]
}

func (p udpPeer) relay(ctx context.Context, st net.Conn) {
	run, cancel := context.WithCancel(ctx)
	defer cancel()
	timer := time.AfterFunc(udpIdle, cancel)
	defer timer.Stop()
	var workers sync.WaitGroup
	workers.Go(func() {
		defer cancel()
		var buf []byte
		if p.queue == nil {
			buf = make([]byte, 2+65535)
		}
		for run.Err() == nil {
			var frame []byte
			if p.queue != nil {
				select {
				case <-run.Done():
					return
				case frame = <-p.queue:
				}
			} else {
				n, err := p.socket.Read(buf[2:])
				if err != nil {
					return
				}
				if n > udpMax {
					continue
				}
				frame = udpFrame(buf, n)
			}
			if writeBytes(st, frame) != nil {
				return
			}
			timer.Reset(udpIdle)
		}
	})
	workers.Go(func() {
		defer cancel()
		var header [2]byte
		buf := make([]byte, udpMax)
		for run.Err() == nil {
			if _, err := io.ReadFull(st, header[:]); err != nil {
				return
			}
			n := int(binary.BigEndian.Uint16(header[:]))
			if n > len(buf) {
				return
			}
			if _, err := io.ReadFull(st, buf[:n]); err != nil || run.Err() != nil {
				return
			}
			if p.queue == nil {
				if writeBytes(p.socket, buf[:n]) != nil {
					return
				}
			} else if sent, err := p.socket.WriteToUDPAddrPort(buf[:n], p.source); err != nil || sent != n {
				return
			}
			timer.Reset(udpIdle)
		}
	})
	<-run.Done()
	abortEndpoint(st)
	if p.queue == nil {
		closeEndpoint(p.socket)
	}
	workers.Wait()
}
