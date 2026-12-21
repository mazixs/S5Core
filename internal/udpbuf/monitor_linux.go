package udpbuf

import (
	"log/slog"
	"net"
	"sync"
	"sync/atomic"
	"time"
	"unsafe"

	"github.com/mazixs/S5Core/internal/socketoption"
	"golang.org/x/sys/unix"
)

// Monitor attributes kernel drops to one receive socket. The reader calls
// Read after a successful receive. Finish can run concurrently with Read.
type Monitor struct {
	log          *slog.Logger
	role         string
	reads        uint8 // only the reader touches this
	mu           sync.Mutex
	done, raised bool
	last, peak   uint32
	reported     time.Time
}

// NewMonitor does not allocate any additional receive memory.
func NewMonitor(log *slog.Logger, role string) Monitor {
	return Monitor{log: log, role: role}
}

// Read samples once every 128 receives. Rotation stops on the first reply,
// so the socket cannot change between two samples.
func (m *Monitor) Read(c *net.UDPConn) {
	m.reads++
	if m.reads&127 == 0 {
		m.sample(c, false)
	}
}

// Finish includes a short burst at shutdown even when the socket has
// received fewer than 128 datagrams.
func (m *Monitor) Finish(c *net.UDPConn) { m.sample(c, true) }

type socketMemory struct{ queued, capacity, drops uint32 }

func memory(c *net.UDPConn) (socketMemory, bool) {
	rc, err := c.SyscallConn()
	if err != nil {
		return socketMemory{}, false
	}
	var data [unix.SK_MEMINFO_VARS]uint32
	n := uint32(unsafe.Sizeof(data))
	var optErr error
	err = rc.Control(func(fd uintptr) {
		optErr = socketoption.Get(fd, unix.SOL_SOCKET, unix.SO_MEMINFO, unsafe.Pointer(&data), &n)
	})
	if err != nil || optErr != nil || n < uint32(unsafe.Sizeof(data)) {
		return socketMemory{}, false
	}
	return socketMemory{data[unix.SK_MEMINFO_RMEM_ALLOC], data[unix.SK_MEMINFO_RCVBUF], data[unix.SK_MEMINFO_DROPS]}, true
}

func (m *Monitor) sample(c *net.UDPConn, final bool) {
	m.mu.Lock()
	if m.done {
		m.mu.Unlock()
		return
	}
	if final {
		m.done = true
		if m.raised {
			expanded.Add(-1)
		}
	}
	mem, ok := memory(c)
	if !ok {
		m.mu.Unlock()
		return
	}
	m.peak = max(m.peak, mem.queued)
	delta := mem.drops - m.last
	if delta == 0 || (!final && time.Since(m.reported) < 30*time.Second) {
		m.mu.Unlock()
		return
	}
	size := mem.capacity
	if !final && !m.raised && mem.capacity == 2*Want && m.peak >= mem.capacity*3/4 {
		size, m.raised = expand(c, mem.capacity)
	}
	peak := m.peak
	m.last, m.peak, m.reported = mem.drops, 0, time.Now()
	m.mu.Unlock()
	if m.log != nil {
		m.log.Warn("UDP socket dropped datagrams", "role", m.role, "drops", delta, "peak_queue_bytes", peak, "buffer_bytes", mem.capacity, "new_buffer_bytes", size)
	}
}

// Up to two busy sockets can borrow another 4 MiB each (Linux reports
// doubled sizes). Leave small system limits and idle associations alone.
var expanded atomic.Int32

func expand(c *net.UDPConn, size uint32) (uint32, bool) {
	if expanded.Add(1) > 2 {
		expanded.Add(-1)
		return size, false
	}
	if limit() >= 2*Want && c.SetReadBuffer(2*Want) == nil {
		if after, ok := memory(c); ok {
			if after.capacity > size {
				return after.capacity, true
			}
			size = after.capacity
		} else {
			// Keep the reservation until close if readback failed.
			return 0, true
		}
	}
	expanded.Add(-1)
	return size, false
}
