// Package udpbuf grows the receive buffers of the relay's UDP sockets, which
// take bursts of answers nobody paces for them (docs/plan/draft.md, Ч-2;
// docs/benchmarks/udp-burst-2026-09-28.md).
package udpbuf

import (
	"context"
	"log/slog"
	"net"
	"strconv"
	"syscall"
)

// Want is the client receive buffer request.
const Want = 2 << 20

// Got is what the kernel gave a socket.
type Got struct {
	// Bytes is the size the kernel reports; Linux reports twice what it gave.
	Bytes int
	// Full is whether the kernel granted the full request.
	Full bool
	// Limit is net.core.rmem_max on Linux, the ceiling of a process without
	// CAP_NET_ADMIN, and 0 elsewhere.
	Limit int
}

// ListenUDP is net.ListenUDP with the receive buffer grown. A refusal leaves
// the kernel's size; Probe tells the operator once, for every socket.
func ListenUDP(network string, laddr *net.UDPAddr) (*net.UDPConn, error) {
	return listenUDP(network, laddr, Want)
}

// ListenServerUDP sizes the queue before the first burst arrives.
func ListenServerUDP(network string, laddr *net.UDPAddr) (*net.UDPConn, error) {
	return listenUDP(network, laddr, serverWant)
}

func listenUDP(network string, laddr *net.UDPAddr, want int) (*net.UDPConn, error) {
	c, err := net.ListenUDP(network, laddr)
	if err != nil {
		return nil, err
	}
	_, _ = grow(c, want)
	return c, nil
}

// ListenUnicast opens a destination relay socket with SO_BROADCAST disabled.
// Go's default UDP listener enables it, including on a wildcard bind.
func ListenUnicast(network string, laddr *net.UDPAddr) (*net.UDPConn, error) {
	c, err := ListenServerUDP(network, laddr)
	if err != nil {
		return nil, err
	}
	if err := disableBroadcast(c); err != nil {
		_ = c.Close()
		return nil, err
	}
	return c, nil
}

// DialUDP is net.DialUDP with the receive buffer grown.
func DialUDP(network string, laddr, raddr *net.UDPAddr) (*net.UDPConn, error) {
	c, err := net.DialUDP(network, laddr, raddr)
	if err != nil {
		return nil, err
	}
	_, _ = grow(c, Want)
	return c, nil
}

// DialRoute opens a connected UDP socket for an upstream route. A controller
// must run on the new descriptor before the kernel selects the route.
func DialRoute(ctx context.Context, remote *net.UDPAddr, control func(string, string, syscall.RawConn) error) (*net.UDPConn, error) {
	d := net.Dialer{Control: control}
	raw, err := d.DialContext(ctx, "udp", remote.String())
	if err != nil {
		return nil, err
	}
	c := raw.(*net.UDPConn)
	_, _ = grow(c, Want)
	return c, nil
}

// Grow asks for Want and reports what the socket got, with the ceiling.
func Grow(c *net.UDPConn) (Got, error) {
	return growWithLimit(c, Want)
}

func growWithLimit(c *net.UDPConn, want int) (Got, error) {
	got, err := grow(c, want)
	if got.Bytes > 0 {
		got.Limit = limit()
	}
	return got, err
}

// Probe reports the client receive buffer size.
func Probe() (Got, error) { return probe(Want) }

func probe(want int) (Got, error) {
	c, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		return Got{}, err
	}
	defer func() { _ = c.Close() }()
	return growWithLimit(c, want)
}

// Report logs Probe once: at Info when every socket gets Want, at Warn with
// the ceiling to raise when it does not.
func Report(log *slog.Logger) {
	got, err := Probe()
	report(log, got, err, Want)
}

// ReportServer probes the same limit used by server relay sockets.
func ReportServer(log *slog.Logger) {
	got, err := probe(serverWant)
	report(log, got, err, serverWant)
}

func report(log *slog.Logger, got Got, err error, want int) {
	switch {
	case got.Bytes == 0:
		log.Warn("UDP receive buffer unknown", "error", err)
	case got.Full:
		log.Info("UDP receive buffer", "bytes", got.Bytes)
	default:
		log.Warn("UDP receive buffer below what answer bursts need, set net.core.rmem_max="+strconv.Itoa(want)+" on the host",
			"bytes", got.Bytes, "rmem_max", got.Limit)
	}
}
