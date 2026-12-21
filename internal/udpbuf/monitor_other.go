//go:build !linux

package udpbuf

import (
	"log/slog"
	"net"
)

// Monitor is inert on systems without Linux socket memory accounting.
type Monitor struct{}

func NewMonitor(*slog.Logger, string) Monitor { return Monitor{} }
func (*Monitor) Read(*net.UDPConn)            {}
func (*Monitor) Finish(*net.UDPConn)          {}
