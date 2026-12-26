package tcptune

import (
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

type option struct {
	name  string
	opt   int
	value int
}

// Thin linear timeouts and a 20 ms timer floor. The cap of the timer
// (TCP_RTO_MAX_MS) and TCP_USER_TIMEOUT are left alone on purpose on the
// socket of a UDP tunnel: from them the kernel derives when a connection that
// keeps retransmitting is closed (docs/benchmarks/game-tuning.md, "Обрывы и
// потолок таймера"). A CONNECT stream sets TCP_USER_TIMEOUT through ForStream.
var options = []option{
	{"TCP_THIN_LINEAR_TIMEOUTS", unix.TCP_THIN_LINEAR_TIMEOUTS, 1},
	{"TCP_RTO_MIN_US", unix.TCP_RTO_MIN_US, 20_000},
}

func set(sc syscall.Conn) (Skipped, error) {
	raw, err := sc.SyscallConn()
	if err != nil {
		return nil, err
	}
	skipped := Skipped{}
	err = raw.Control(func(fd uintptr) {
		for _, o := range options {
			if err := unix.SetsockoptInt(int(fd), unix.IPPROTO_TCP, o.opt, o.value); err != nil {
				skipped[o.name] = err
			}
		}
	})
	if err != nil {
		return nil, err
	}
	return skipped, nil
}

func setDeadAfter(sc syscall.Conn, d time.Duration) error {
	return control(sc, func(fd uintptr) error {
		return unix.SetsockoptInt(int(fd), unix.IPPROTO_TCP, unix.TCP_USER_TIMEOUT, int(d.Milliseconds()))
	})
}

// Set TCP_MAXSEG before connect so Linux also advertises the smaller MSS
// to the peer. Allow room for IPv6 and TCP options on a 1280-byte path.
func setTunnelMTU(fd uintptr, _ string) error {
	return unix.SetsockoptInt(int(fd), unix.IPPROTO_TCP, unix.TCP_MAXSEG, 1200)
}
