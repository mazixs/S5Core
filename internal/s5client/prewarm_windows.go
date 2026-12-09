package s5client

import (
	"net"

	"github.com/mazixs/S5Core/internal/tcptune"
)

func hungUp(c net.Conn) bool { return tcptune.PeerClosed(c) }
