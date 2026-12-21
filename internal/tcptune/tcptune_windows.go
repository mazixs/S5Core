package tcptune

import (
	"syscall"
	"time"

	"golang.org/x/sys/windows"
)

func set(syscall.Conn) (Skipped, error) { return nil, errUnsupported }

// TCP_MAXSEG is read-only on Winsock. IP_USER_MTU and IPV6_USER_MTU
// (ws2ipdef.h) cap the local packet size without changing the interface.
func setTunnelMTU(fd uintptr, network string) error {
	const userMTU = 76
	level := windows.IPPROTO_IP
	if network == "tcp6" {
		level = windows.IPPROTO_IPV6
	}
	return windows.SetsockoptInt(windows.Handle(fd), level, userMTU, 1280)
}

// TCP_MAXRTMS: how long Windows retransmits one segment before it aborts the
// connection.
func setDeadAfter(sc syscall.Conn, d time.Duration) error {
	return control(sc, func(fd uintptr) error {
		return windows.SetsockoptInt(windows.Handle(fd), windows.IPPROTO_TCP, windows.TCP_MAXRTMS, int(d.Milliseconds()))
	})
}
