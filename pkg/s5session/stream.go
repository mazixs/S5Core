package s5session

import (
	"context"
	"errors"
	"io"
	"net"
	"os"
	"sync"
	"time"
)

// Stream implements net.Conn. Deadlines apply to the logical stream,
// including time spent waiting for a replacement path.
type Stream struct {
	writer        sync.Mutex
	s             *Session
	id            uint64
	name          string
	handler       *service
	onAbort       func()
	path          *Path
	w             *wire
	private       bool
	local, remote net.Addr
	err           error
	changed       chan struct{}
	rd, wd, until time.Time

	accepted, hello, ack                        bool
	closed, writeClosed, finSent, finAck, finIn bool
	tx, rx                                      []byte
	base, next, high, read                      uint64
}

func (s *Session) newStream(id uint64, name string, h *service, w *wire) *Stream {
	st := &Stream{s: s, id: id, name: name, handler: h, accepted: h != nil, private: w.path.exclusive, local: w.raw.LocalAddr(), remote: w.raw.RemoteAddr()}
	slot := id % slots
	s.streams[slot], s.last[slot] = st, id
	st.move(w)
	return st
}

func (st *Stream) move(w *wire) {
	if st.w != nil {
		st.w.load--
	}
	st.w = w
	if w != nil {
		st.path = w.path
		w.load++
		w.path.used = true
		st.hello = true
		st.ack = st.read != 0 || st.finIn
		st.next = st.base
		st.finSent = st.finAck
		// Reconnecting cannot extend the drain budget of a closed stream.
		if !st.closed {
			st.until = time.Time{}
		}
		w.signal()
	} else if st.until.IsZero() {
		st.until = time.Now().Add(resumeWindow)
	}
}

func (st *Stream) wake() {
	if st.changed != nil {
		close(st.changed)
		st.changed = nil
	}
}

func (st *Stream) wait(ctx context.Context, d time.Time) error {
	if st.changed == nil {
		st.changed = make(chan struct{})
	}
	changed := st.changed
	st.s.mu.Unlock()
	defer st.s.mu.Lock()
	var timeout <-chan time.Time
	if !d.IsZero() {
		t := time.NewTimer(time.Until(d))
		defer t.Stop()
		timeout = t.C
	}
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-changed:
		return nil
	case <-timeout:
		return os.ErrDeadlineExceeded
	}
}

func (st *Stream) signal() {
	if st.w != nil {
		st.w.signal()
	}
}

func (st *Stream) finish(err error) {
	if st.err != nil {
		return
	}
	st.err = err
	if errors.Is(err, io.EOF) {
		// ACK covers the bytes read from the stream. Their final write to
		// a slow local socket may still be in progress.
		st.s.finished[st.id%slots] = st.id
	} else if st.onAbort != nil {
		st.onAbort()
	}
	st.onAbort = nil
	st.s.streams[st.id%slots] = nil
	st.tx, st.rx = nil, nil
	if st.w != nil {
		st.w.load--
		st.w = nil
	}
	st.wake()
}

func (st *Stream) abort(err error) {
	if st.err != nil {
		return
	}
	if st.w != nil {
		st.w.queue(record{kind: opReset, id: st.id})
	}
	st.finish(err)
}

// Reset discards pending writes and interrupts the other side.
func (st *Stream) Reset() {
	st.s.mu.Lock()
	defer st.s.mu.Unlock()
	st.abort(net.ErrClosed)
}

func (st *Stream) Read(b []byte) (int, error) {
	st.s.mu.Lock()
	defer st.s.mu.Unlock()
	for {
		if st.closed {
			return 0, net.ErrClosed
		}
		if st.err != nil {
			return 0, st.err
		}
		if len(b) == 0 {
			return 0, nil
		}
		if !st.rd.IsZero() && !time.Now().Before(st.rd) {
			return 0, os.ErrDeadlineExceeded
		}
		if len(st.rx) > 0 {
			n := copy(b, st.rx)
			st.rx = st.rx[n:]
			if len(st.rx) == 0 {
				st.rx = nil
			}
			st.read += uint64(n)
			st.ack = true
			st.signal()
			return n, nil
		}
		if st.finIn {
			return 0, io.EOF
		}
		if err := st.wait(st.s.ctx, st.rd); err != nil {
			return 0, err
		}
	}
}

func (st *Stream) Write(b []byte) (int, error) {
	st.writer.Lock()
	defer st.writer.Unlock()
	st.s.mu.Lock()
	defer st.s.mu.Unlock()
	n := 0
	for n < len(b) {
		if st.writeClosed {
			return n, net.ErrClosed
		}
		if st.err != nil {
			return n, st.err
		}
		if !st.wd.IsZero() && !time.Now().Before(st.wd) {
			return n, os.ErrDeadlineExceeded
		}
		size := min(len(b)-n, window-len(st.tx))
		if size == 0 {
			if err := st.wait(st.s.ctx, st.wd); err != nil {
				return n, err
			}
			continue
		}
		st.tx = append(st.tx, b[n:n+size]...)
		n += size
		st.signal()
	}
	return n, nil
}

// CloseWrite places the end marker after all accepted bytes. The other
// direction can keep sending until it is closed independently.
func (st *Stream) CloseWrite() error {
	st.s.mu.Lock()
	defer st.s.mu.Unlock()
	st.writeClosed = true
	st.signal()
	st.wake()
	return nil
}

// Close lets buffered output drain. Reset cancels it immediately.
func (st *Stream) Close() error {
	st.s.mu.Lock()
	defer st.s.mu.Unlock()
	if st.closed || st.err != nil {
		return nil
	}
	st.closed, st.writeClosed = true, true
	st.read += uint64(len(st.rx))
	st.rx = nil
	st.ack = true
	st.until = time.Now().Add(resumeWindow)
	st.signal()
	st.wake()
	return nil
}

// Addresses describe the transport that originally accepted the stream.
func (st *Stream) LocalAddr() net.Addr                { return st.local }
func (st *Stream) RemoteAddr() net.Addr               { return st.remote }
func (st *Stream) SetDeadline(t time.Time) error      { return st.deadline(&t, &t) }
func (st *Stream) SetReadDeadline(t time.Time) error  { return st.deadline(&t, nil) }
func (st *Stream) SetWriteDeadline(t time.Time) error { return st.deadline(nil, &t) }
func (st *Stream) deadline(r, w *time.Time) error {
	st.s.mu.Lock()
	defer st.s.mu.Unlock()
	if r != nil {
		st.rd = *r
	}
	if w != nil {
		st.wd = *w
	}
	st.wake()
	return nil
}
