package socks5

import (
	"fmt"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/mazixs/S5Core/internal/diagnostics"
)

// A native association's control stream carries the datagrams that do not go
// natively, and a write to it can wait for the send buffer. Its frames are
// written by a TunnelWriter, so that the reader that hands datagrams to the
// native path never waits for the stream: it used to write the frames
// itself, and one datagram too big for native held every short one behind it
// (finding F1 of the 2.3.0-rc1 audit, docs/veil-spec.md, 10.6).
const (
	// The queue holds a wave of a game server's answers, some 450 datagrams
	// within 5-10 ms, twice over. The stream takes them more slowly than the
	// reader hands them over, and a queue of 64 dropped part of every wave
	// that went by TCP however healthy the stream was
	// (docs/benchmarks/udp-burst-2026-09-28.md). The age below still bounds
	// how late a frame can be; the bytes are counted by the buffers frames
	// take, so they bound small frames at the same 1024.
	tunnelQueueFrames = 1024
	tunnelQueueBytes  = 2 << 20
	// A frame that waited this long is dropped, as UDP would drop it: a
	// state update this late is worth less than the room it takes.
	tunnelFrameAge = 250 * time.Millisecond
	// A writer catching up after an expiry skips stale packets until a recent one.
	tunnelRecoveryAge = 80 * time.Millisecond
	// Frames of a datagram up to this size take a small buffer, so that a
	// full queue of them holds no 64 KiB buffers.
	tunnelSmallFrame = 2048
)

type tunnelFrame struct {
	buf     []byte
	payload int
	at      time.Time
	next    *tunnelFrame
}

var (
	smallTunnelFrames = sync.Pool{New: func() any { return &tunnelFrame{buf: make([]byte, 0, tunnelSmallFrame)} }}
	bigTunnelFrames   = sync.Pool{New: func() any { return &tunnelFrame{buf: make([]byte, 0, 2+65535)} }}
)

func releaseTunnelFrame(f *tunnelFrame) {
	if cap(f.buf) == tunnelSmallFrame {
		smallTunnelFrames.Put(f)
		return
	}
	bigTunnelFrames.Put(f)
}

// TunnelWriter is the one writer of a stream of 0x83 frames. Submit never
// waits: a frame past the queue is dropped, and one that waited too long is
// dropped when its turn comes. A frame is written whole or not at all, since
// the stream has no way to drop part of one. The control frame (the loss
// signal of a client, the server's answer to it) goes ahead of the queue and
// is built when it is written, so a pending one covers the next.
type TunnelWriter struct {
	w       io.Writer
	control func() []byte
	written func(payload int) error
	// Only the links, occupancy and age policy are protected. A blocked
	// Write must never hold this lock or pin expired frames in the queue.
	mu         sync.Mutex
	head, tail *tunnelFrame
	frames     int
	queued     int
	depth      atomic.Uint64 // frames (upper half) and buffer bytes for the recorder
	recovering bool
	pending    atomic.Bool
	wake       chan struct{}
	stop       chan struct{}
	stopped    atomic.Bool
	drops      TunnelDrops
	shared     *TunnelDrops
	recoverAge time.Duration

	// What the latency recorder samples of a writer it watches (QueueState).
	// waitMax is the longest wait of a frame written since the last sample,
	// in nanoseconds; writing is when the write in progress began, since
	// epoch and plus one, zero while none is.
	epoch   time.Time
	waitMax atomic.Int64
	writing atomic.Int64
}

// NewTunnelWriter writes to w once Run is called. control builds the control
// frame and runs on the writer's goroutine; written, when set, hears of every
// frame written with the payload the caller gave it, and its error stops the
// writer.
func NewTunnelWriter(w io.Writer, control func() []byte, written func(payload int) error) *TunnelWriter {
	return &TunnelWriter{w: w, control: control, written: written,
		wake: make(chan struct{}, 1), stop: make(chan struct{})}
}

// RecoverAfterStall shortens the queue only after the normal deadline
// has already been exceeded. Call before Run.
func (t *TunnelWriter) RecoverAfterStall() {
	t.recoverAge = tunnelRecoveryAge
}

// Submit queues the frame head||body and reports whether it did. Neither is
// kept: both are copied.
func (t *TunnelWriter) Submit(head, body []byte, payload int) bool {
	if t.stopped.Load() {
		return false
	}
	n := len(head) + len(body)
	if n > 2+65535 {
		// A larger append would grow a pooled buffer past its reservation.
		t.drop(&t.drops.Queue)
		return false
	}
	pool := &bigTunnelFrames
	if n <= tunnelSmallFrame {
		pool = &smallTunnelFrames
	}
	f := pool.Get().(*tunnelFrame)
	f.buf = append(append(f.buf[:0], head...), body...)
	f.payload = payload
	t.mu.Lock()
	if t.stopped.Load() {
		t.mu.Unlock()
		pool.Put(f)
		return false
	}
	f.at = time.Now()
	// A stalled write cannot consume the head. On pressure reclaim only
	// frames already past their normal deadline, never a deliverable one.
	for t.frames == tunnelQueueFrames || t.queued+cap(f.buf) > tunnelQueueBytes {
		if f.at.Sub(t.head.at) <= tunnelFrameAge {
			t.unlockQueue()
			pool.Put(f)
			t.drop(&t.drops.Queue)
			return false
		}
		t.recovering = true
		t.drop(&t.drops.Age)
		releaseTunnelFrame(t.pop())
	}
	empty := t.head == nil
	if empty {
		t.head = f
	} else {
		t.tail.next = f
	}
	t.tail = f
	t.frames++
	t.queued += cap(f.buf)
	t.unlockQueue()
	if empty {
		t.notify()
	}
	return true
}

// Publish both counts together. The diagnostics sampler never takes mu.
func (t *TunnelWriter) unlockQueue() {
	t.depth.Store(uint64(t.frames)<<32 | uint64(t.queued))
	t.mu.Unlock()
}

// pop unlinks a nonempty queue's first frame while holding mu.
func (t *TunnelWriter) pop() *tunnelFrame {
	f := t.head
	t.head, f.next = f.next, nil
	if t.head == nil {
		t.tail = nil
	}
	t.frames--
	t.queued -= cap(f.buf)
	return f
}

// Count adds the writer's drops to shared as well. It is called before Run
// and Submit.
func (t *TunnelWriter) Count(shared *TunnelDrops) { t.shared = shared }

func (t *TunnelWriter) drop(own *atomic.Uint64) {
	own.Add(1)
	if t.shared == nil {
		return
	}
	if own == &t.drops.Queue {
		t.shared.Queue.Add(1)
	} else {
		t.shared.Age.Add(1)
	}
}

// Control asks for the control frame to be written before the next queued
// one.
func (t *TunnelWriter) Control() {
	t.pending.Store(true)
	t.notify()
}

func (t *TunnelWriter) notify() {
	select {
	case t.wake <- struct{}{}:
	default:
	}
}

// DropCounts separates frames refused on submission (size or queue limit)
// from frames that expired in the queue. It leaves the recorder's samples intact.
func (t *TunnelWriter) DropCounts() (queue, age uint64) {
	return t.drops.Queue.Load(), t.drops.Age.Load()
}

// Dropped is how many frames were not written: past the queue, or too old.
func (t *TunnelWriter) Dropped() uint64 {
	queue, age := t.DropCounts()
	return queue + age
}

// Stop ends Run, which returns nil. Frames still queued are not written.
func (t *TunnelWriter) Stop() {
	if !t.stopped.Swap(true) {
		close(t.stop)
	}
}

// Run writes until Stop, a failed write or an error of written. While it
// runs, the latency recorder samples the queue of a socket it selected.
func (t *TunnelWriter) Run() error {
	watched := false
	if c, ok := t.w.(net.Conn); ok {
		if stop := diagnostics.ObserveQueue(c, t); stop != nil {
			defer stop()
			watched = true
		}
	}
	return t.run(watched)
}

// run is Run; watched says the recorder samples the queue.
func (t *TunnelWriter) run(watched bool) error {
	defer t.drain()
	defer t.Stop()
	if watched {
		// QueueState reads it only once writing, stored after it, says a
		// write began.
		t.epoch = time.Now()
	}
	for !t.stopped.Load() {
		if t.pending.Swap(false) {
			var err error
			if watched {
				err = t.writeWatched(t.control(), time.Since(t.epoch))
			} else {
				err = t.write(t.control())
			}
			if err != nil {
				return fmt.Errorf("tunnel write: %w", err)
			}
			continue
		}
		t.mu.Lock()
		if t.head == nil {
			t.mu.Unlock()
			select {
			case <-t.stop:
				return nil
			case <-t.wake:
				continue
			}
		}
		f := t.pop()
		waited := time.Since(f.at)
		limit := tunnelFrameAge
		if t.recovering && t.recoverAge > 0 {
			limit = t.recoverAge
		}
		t.recovering = waited > limit
		t.unlockQueue()
		if t.stopped.Load() {
			releaseTunnelFrame(f)
			return nil
		}
		if waited > limit {
			t.drop(&t.drops.Age)
			releaseTunnelFrame(f)
			continue
		}
		var err error
		if watched {
			t.noteWait(waited)
			err = t.writeWatched(f.buf, f.at.Sub(t.epoch)+waited)
		} else {
			err = t.write(f.buf)
		}
		payload := f.payload
		releaseTunnelFrame(f)
		if err != nil {
			return fmt.Errorf("tunnel write: %w", err)
		}
		if t.written != nil {
			if err := t.written(payload); err != nil {
				return err
			}
		}
	}
	return nil
}

func (t *TunnelWriter) write(p []byte) error {
	n, err := t.w.Write(p)
	if err == nil && n != len(p) {
		return io.ErrShortWrite
	}
	return err
}

// writeWatched writes p with the write marked in progress from start, after
// epoch, so that a sample sees a write the socket holds before it returns.
func (t *TunnelWriter) writeWatched(p []byte, start time.Duration) error {
	t.writing.Store(int64(start) + 1)
	err := t.write(p)
	t.writing.Store(0)
	return err
}

func (t *TunnelWriter) noteWait(d time.Duration) {
	for {
		was := t.waitMax.Load()
		if int64(d) <= was || t.waitMax.CompareAndSwap(was, int64(d)) {
			return
		}
	}
}

// QueueState reads only atomics. It takes the longest
// wait since the call before.
func (t *TunnelWriter) QueueState() diagnostics.QueueState {
	depth := t.depth.Load()
	st := diagnostics.QueueState{
		Frames: int(depth >> 32), Bytes: int64(uint32(depth)),
		DroppedFull: t.drops.Queue.Load(), DroppedAge: t.drops.Age.Load(),
		WaitMax: time.Duration(t.waitMax.Swap(0)),
	}
	if began := t.writing.Load(); began != 0 {
		st.Writing = true
		st.WriteElapsed = time.Since(t.epoch) - time.Duration(began-1)
	}
	return st
}

func (t *TunnelWriter) drain() {
	t.mu.Lock()
	f := t.head
	t.head, t.tail, t.frames, t.queued = nil, nil, 0, 0
	t.unlockQueue()
	for f != nil {
		next := f.next
		f.next = nil
		releaseTunnelFrame(f)
		f = next
	}
}
