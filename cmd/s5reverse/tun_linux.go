package main

import (
	"errors"
	"io"
	"net"
	"os"

	"golang.org/x/sys/unix"
)

// Attach to a preconfigured, single-queue interface. Never change host
// addresses, routes, firewall rules or forwarding. A nonblocking descriptor
// lets the Go poller interrupt a pending read when the session is closed.
func openTUN(name string) (io.ReadWriteCloser, int, error) {
	iface, err := net.InterfaceByName(name)
	if err != nil {
		return nil, 0, err
	}
	if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagPointToPoint == 0 ||
		iface.MTU < 68 || iface.MTU > 65535 {
		return nil, 0, errors.New("need an up point-to-point TUN with MTU 68..65535")
	}
	req, err := unix.NewIfreq(name)
	if err != nil {
		return nil, 0, err
	}
	req.SetUint16(unix.IFF_TUN | unix.IFF_NO_PI)
	fd, err := unix.Open("/dev/net/tun", unix.O_RDWR|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, 0, err
	}
	if err := unix.IoctlIfreq(fd, unix.TUNSETIFF, req); err != nil {
		return nil, 0, errors.Join(err, unix.Close(fd))
	}
	return os.NewFile(uintptr(fd), name), iface.MTU, nil
}
