package s5client

import (
	"context"
	"net"
)

// dialOutbound is replaceable in tests that need to observe upstream dials.
var dialOutbound = func(ctx context.Context, network, addr string) (net.Conn, error) {
	return (&net.Dialer{}).DialContext(ctx, network, addr)
}
