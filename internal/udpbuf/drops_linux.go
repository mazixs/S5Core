package udpbuf

import (
	"bufio"
	"bytes"
	"io"
	"net"
	"os"
	"strconv"

	"golang.org/x/sys/unix"
)

// SocketDrops reads sk_drops for one socket, including drops after its last
// successful receive. Unlike SO_RXQ_OVFL this needs no per-packet control
// buffer. A drop often means a full queue, but the count alone cannot say why.
// On kernels without SO_MEMINFO callers may allow a bounded procfs lookup.
func SocketDrops(c *net.UDPConn, allowProc bool) (uint32, bool) {
	if m, ok := memory(c); ok {
		return m.drops, true
	}
	if !allowProc {
		return 0, false
	}
	return procSocketDrops(c)
}

func procSocketDrops(c *net.UDPConn) (uint32, bool) {
	rc, err := c.SyscallConn()
	if err != nil {
		return 0, false
	}
	var st unix.Stat_t
	var statErr error
	if err := rc.Control(func(fd uintptr) {
		statErr = unix.Fstat(int(fd), &st)
	}); err != nil || statErr != nil || st.Ino == 0 {
		return 0, false
	}
	addr, ok := c.LocalAddr().(*net.UDPAddr)
	if !ok {
		return 0, false
	}
	if addr.IP.To4() == nil {
		return procSocketDropsFile("/proc/self/net/udp6", st.Ino)
	}
	if drops, ok := procSocketDropsFile("/proc/self/net/udp", st.Ino); ok {
		return drops, true
	}
	// Dual-stack IPv6 sockets bound to an IPv4-mapped address live in udp6.
	return procSocketDropsFile("/proc/self/net/udp6", st.Ino)
}

func procSocketDropsFile(path string, inode uint64) (uint32, bool) {
	f, err := os.Open(path)
	if err != nil {
		return 0, false
	}
	drops, ok := parseSocketDrops(f, inode)
	if err := f.Close(); err != nil {
		return 0, false
	}
	return drops, ok
}

// Match the inode, never a port (which can be reused). Linux combines the
// two queue and timer column pairs, leaving inode at 9 and drops at 12.
// Only parse complete lines within the budget, even in a large namespace.
func parseSocketDrops(r io.Reader, inode uint64) (uint32, bool) {
	b := bufio.NewReader(io.LimitReader(r, 64<<10))
	want := strconv.FormatUint(inode, 10)
	for {
		line, err := b.ReadSlice('\n')
		if err != nil {
			return 0, false
		}
		i := 0
		for field := range bytes.FieldsSeq(line) {
			if i == 9 && string(field) != want {
				break
			}
			if i == 12 {
				d, err := strconv.ParseUint(string(field), 10, 32)
				return uint32(d), err == nil
			}
			i++
		}
	}
}
