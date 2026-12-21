// Package udpframe carries a slightly oversized SOCKS datagram in two
// independently authenticated native packets on a negotiated association.
package udpframe

import (
	"encoding/binary"
	"sync"
	"sync/atomic"
	"time"
)

// A SOCKS UDP datagram always starts with two zero reserved bytes. The
// nonzero marker is private to the tunnel and never reaches a UDP socket.
const (
	marker     = 0x5302
	header     = 12 // marker, message number with a side bit, original length
	MaxMessage = 1500
	slots      = 16
	lifetime   = time.Second
)

var buffers = sync.Pool{New: func() any { return new([MaxMessage]byte) }}

// Pairs belongs to one association. A nil receiver keeps the legacy wire.
// Each direction has its own message numbers, independent of packet counters.
type Pairs struct {
	next atomic.Uint64
	mu   sync.Mutex
	ring [slots]partial
}

type partial struct {
	id, counter uint64
	at          time.Time
	second      bool
	size        int
	data        *[MaxMessage]byte
}

// Limit includes the SOCKS header. Ordinary packets retain the negotiated
// one-packet path limit. Larger messages still use the stream.
func (p *Pairs) Limit(single int) int {
	if p != nil {
		return MaxMessage
	}
	return single
}

// Send calls write synchronously. A failed second write leaves an incomplete
// message at the peer, so the caller may deliver the complete datagram on TCP.
func (p *Pairs) Send(d []byte, single int, write func([]byte) error) error {
	if p == nil || len(d) <= single || len(d) > MaxMessage || (len(d)+1)/2+header > single {
		return write(d)
	}
	id := p.next.Add(1) << 1
	tmp := buffers.Get().(*[MaxMessage]byte)
	defer buffers.Put(tmp)
	binary.BigEndian.PutUint16(tmp[:], marker)
	binary.BigEndian.PutUint16(tmp[10:], uint16(len(d)))
	for side, part := range [2][]byte{d[:len(d)/2], d[len(d)/2:]} {
		binary.BigEndian.PutUint64(tmp[2:], id|uint64(side))
		copy(tmp[header:], part)
		if err := write(tmp[:header+len(part)]); err != nil {
			return err
		}
	}
	return nil
}

// Receive runs after authentication, replay filtering and path checks.
// It never holds up a subsequent datagram to wait for a missing piece.
// The caller consumes data synchronously, including on the unsplit path.
func (p *Pairs) Receive(counter uint64, data []byte, deliver func(uint64, []byte)) {
	if p == nil || len(data) < 2 || binary.BigEndian.Uint16(data) != marker {
		deliver(counter, data)
		return
	}
	if len(data) < header {
		return
	}
	key := binary.BigEndian.Uint64(data[2:])
	size := int(binary.BigEndian.Uint16(data[10:]))
	id, second := key>>1, key&1 == 1
	if id == 0 || size < 2 || size > MaxMessage {
		return
	}
	lo, hi := 0, size/2
	if second {
		lo, hi = hi, size
	}
	if len(data)-header != hi-lo {
		return
	}
	p.mu.Lock()
	s := &p.ring[id%slots]
	if id < s.id || (id == s.id && (s.data == nil || s.size != size || s.second == second || time.Since(s.at) > lifetime)) {
		p.mu.Unlock()
		return
	}
	if id != s.id {
		buf := s.data
		if buf == nil {
			buf = buffers.Get().(*[MaxMessage]byte)
		}
		*s = partial{id: id, counter: counter, at: time.Now(), second: second, size: size, data: buf}
		copy(buf[lo:hi], data[header:])
		p.mu.Unlock()
		return
	}
	buf := s.data
	s.data = nil
	counter = max(counter, s.counter)
	p.mu.Unlock()
	copy(buf[lo:hi], data[header:])
	deliver(counter, buf[:size])
	buffers.Put(buf)
}
