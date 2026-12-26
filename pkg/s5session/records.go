package s5session

import (
	"context"
	"encoding/binary"
	"io"
	"time"
)

// All records travel inside the negotiated, authenticated connection.
// Offsets count application bytes in one direction of one stream.
const (
	opOpen byte = iota + 1
	opAccept
	opData
	opAck
	opFin
	opEnd
	opReset
	opPing
	opPong
	header = 19
)

type record struct {
	kind   byte
	id, at uint64
	data   []byte
}

func (w *wire) queue(r record) {
	if len(w.control) >= slots*2 {
		// A peer sending requests without reading replies cannot grow the queue.
		if len(w.control) == slots*2 {
			w.control = append(w.control, record{})
			go w.failed()
		}
		return
	}
	w.control = append(w.control, r)
	w.signal()
}

func (w *wire) writeLoop() {
	defer w.failed()
	var buf [header + chunk]byte
	for {
		r, ok := w.nextRecord()
		if !ok {
			select {
			case <-w.wake:
				continue
			case <-w.done:
				return
			}
		}
		buf[0] = r.kind
		binary.BigEndian.PutUint64(buf[1:], r.id)
		binary.BigEndian.PutUint64(buf[9:], r.at)
		binary.BigEndian.PutUint16(buf[17:], uint16(len(r.data)))
		copy(buf[header:], r.data)
		if writeBytes(w.conn, buf[:header+len(r.data)]) != nil {
			return
		}
	}
}

// Serve at most one record from a stream before considering its peers.
// A full recipient window stops only that stream.
func (w *wire) nextRecord() (record, bool) {
	s := w.path.s
	s.mu.Lock()
	defer s.mu.Unlock()
	if w.path.live != w {
		return record{}, false
	}
	if len(w.control) != 0 {
		r := w.control[0]
		w.control = w.control[1:]
		return r, r.kind != 0
	}
	for range slots {
		i := w.cursor
		w.cursor = (w.cursor + 1) % slots
		if st := s.streams[i]; st != nil && st.w == w {
			if r, ok := st.nextRecord(); ok {
				w.sent += uint64(len(r.data))
				return r, true
			}
		}
	}
	return record{}, false
}

func (st *Stream) nextRecord() (record, bool) {
	r := record{id: st.id}
	switch {
	case st.hello:
		st.hello = false
		if st.handler == nil {
			r.kind, r.data = opOpen, []byte(st.name)
		} else {
			r.kind = opAccept
		}
	case !st.accepted:
		return record{}, false
	case st.ack:
		st.ack = false
		r.kind, r.at = opAck, st.read
		if st.finIn && len(st.rx) == 0 {
			r.kind = opEnd
			if st.finAck {
				st.finish(io.EOF)
			}
		}
	case st.next < st.base+uint64(len(st.tx)):
		part := st.tx[st.next-st.base:]
		r.kind, r.at, r.data = opData, st.next, part[:min(len(part), chunk)]
		st.next += uint64(len(r.data))
		st.high = max(st.high, st.next)
	case st.writeClosed && !st.finSent:
		st.finSent = true
		r.kind, r.at = opFin, st.next
	default:
		return record{}, false
	}
	return r, true
}

func (w *wire) readLoop() {
	defer w.failed()
	var buf [header + chunk]byte
	for {
		if _, err := io.ReadFull(w.conn, buf[:header]); err != nil {
			return
		}
		r := record{kind: buf[0], id: binary.BigEndian.Uint64(buf[1:]), at: binary.BigEndian.Uint64(buf[9:])}
		n := int(binary.BigEndian.Uint16(buf[17:]))
		if n > chunk || r.kind < opOpen || r.kind > opPong || ((r.kind == opData || r.kind == opOpen) != (n != 0)) {
			return
		}
		r.data = buf[header : header+n]
		if _, err := io.ReadFull(w.conn, r.data); err != nil {
			return
		}
		if !w.receive(r) {
			return
		}
	}
}

func (w *wire) receive(r record) bool {
	s := w.path.s
	s.mu.Lock()
	defer s.mu.Unlock()
	if w.path.live != w {
		return false
	}
	w.received += uint64(len(r.data))
	switch r.kind {
	case opPing:
		w.queue(record{kind: opPong, at: r.at})
		return r.id == 0
	case opPong:
		if r.id != 0 || w.ping.IsZero() || r.at != uint64(w.ping.UnixNano()) {
			return false
		}
		w.rtt = (3*w.rtt + time.Since(w.ping)) / 4
		w.ping = time.Time{}
		return true
	}
	if r.id < slots {
		return false
	}
	slot := r.id % slots
	st := s.streams[slot]
	// The last END can be lost when a wire dies. The other end may
	// replay the opening and final data before repeating its FIN. A
	// completed generation must neither reopen nor reset that stream.
	if s.finished[slot] == r.id {
		if r.kind == opFin {
			w.queue(record{kind: opEnd, id: r.id, at: r.at})
		}
		return true
	}
	if r.kind == opOpen {
		if r.at != 0 || s.owns(r.id) || !validName(string(r.data)) {
			return false
		}
		if st != nil && st.id == r.id {
			if st.name != string(r.data) || !st.permits(w) {
				return false
			}
			if st.w != w {
				st.move(w)
			}
			st.hello = true
			w.signal()
			return true
		}
		if r.id > s.last[slot] {
			// A reset can be lost with a path. Only the owner of the
			// slot can advance its generation on another connection.
			if st != nil {
				st.finish(ErrPath)
			}
			s.last[slot] = r.id
			if h := s.services[string(r.data)]; h != nil && s.handlers < slots/2 && (!w.path.exclusive || !w.path.used) {
				st = s.newStream(r.id, string(r.data), h, w)
				ctx, cancel := context.WithCancel(h.ctx)
				st.onAbort = cancel
				s.handlers++
				go st.serve(ctx, cancel)
				return true
			}
		}
		w.queue(record{kind: opReset, id: r.id})
		return true
	}
	if st == nil || st.id != r.id {
		if r.kind != opReset && r.kind != opEnd && r.kind != opAck {
			w.queue(record{kind: opReset, id: r.id})
		}
		return true
	}
	if !st.permits(w) {
		return false
	}
	return st.receive(r)
}

func (st *Stream) permits(w *wire) bool {
	if st.private {
		return w.path == st.path
	}
	return !w.path.exclusive
}

func (st *Stream) serve(ctx context.Context, cancel context.CancelFunc) {
	defer cancel()
	defer func() {
		closeEndpoint(st)
		st.s.mu.Lock()
		st.s.handlers--
		st.s.mu.Unlock()
	}()
	if ctx.Err() == nil {
		st.handler.run(ctx, st)
	}
}

func (st *Stream) receive(r record) bool {
	switch r.kind {
	case opAccept:
		if st.handler != nil || r.at != 0 {
			return false
		}
		st.accepted = true
	case opReset:
		st.finish(ErrDenied)
		return true
	case opData:
		end := st.read + uint64(len(st.rx))
		if !st.accepted || r.at > end {
			return false
		}
		skip := min(end-r.at, uint64(len(r.data)))
		fresh := r.data[skip:]
		if len(st.rx)+len(fresh) > window || (st.finIn && len(fresh) > 0) {
			return false
		}
		if st.closed {
			st.read += uint64(len(fresh))
			st.ack = true
		} else if len(fresh) > 0 {
			st.rx = append(st.rx, fresh...)
		}
		if skip > 0 {
			st.ack = true
		}
	case opAck, opEnd:
		if r.at > st.high {
			return false
		}
		if r.at > st.base {
			st.tx = st.tx[r.at-st.base:]
			if len(st.tx) == 0 {
				st.tx = nil
			}
			st.base = r.at
			st.next = max(st.next, st.base)
		}
		if r.kind == opEnd {
			if !st.writeClosed || r.at != st.base+uint64(len(st.tx)) {
				return false
			}
			st.finAck = true
			if st.finIn && len(st.rx) == 0 && !st.ack {
				st.finish(io.EOF)
				return true
			}
		}
	case opFin:
		if !st.accepted || r.at != st.read+uint64(len(st.rx)) {
			return false
		}
		st.finIn = true
		st.ack = true
	default:
		return false
	}
	st.wake()
	st.signal()
	return true
}
