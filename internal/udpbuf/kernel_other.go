//go:build !linux

package udpbuf

import "net"

const serverWant = Want

// Outside Linux the size is given whole or refused, so there is nothing to
// read back.
func grow(c *net.UDPConn, want int) (Got, error) {
	if err := c.SetReadBuffer(want); err != nil {
		return Got{}, err
	}
	return Got{Bytes: want, Full: true}, nil
}

func limit() int { return 0 }

// ReceiveDrops has no count to read outside Linux.
func ReceiveDrops() (uint64, bool) { return 0, false }

// SocketDrops has no per-socket count to read outside Linux.
func SocketDrops(*net.UDPConn, bool) (uint32, bool) { return 0, false }
