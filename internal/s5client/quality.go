package s5client

import (
	"context"
	"log/slog"
	"net"

	"github.com/mazixs/S5Core/internal/diagnostics"
	"github.com/mazixs/S5Core/internal/quality"
	"github.com/mazixs/S5Core/pkg/obfs"
)

func (cfg clientParams) watchTCP(c net.Conn, leg string) func() {
	l := quality.Link{TCP: c, Leg: leg}
	// Only a direct CONNECT owns the TCP socket being measured. A chain
	// observes the first hop, and a UDP control stream has its own policy.
	if leg == "tunnel_tcp" && cfg.via == nil {
		l.AckTimeout = cfg.TunnelDeadTimeout
	}
	return cfg.watchLink(c, l, nil)
}

func (cfg clientParams) watchUDP(c net.Conn, s *assocStats, n *nativeClient) func() {
	l := quality.Link{Leg: "stream_udp"}
	if n != nil {
		l.Leg = "native_udp"
		l.Probes = &n.probes
	}
	l.UDP = func() quality.UDP {
		u := quality.UDP{Up: s.sent.Load(), Down: s.received.Load(), Drops: s.appWriteErrors.Load() + s.appUnknownDrops.Load() + s.headerDrops.Load() + s.sourceDrops.Load()}
		if n != nil {
			loss := n.session.Loss()
			u.Lost, u.Late = loss.Lost, loss.Late
			u.Fallbacks = n.fallbacks.Load()
			u.ProbeTimeouts = n.overdue.Load()
			u.Drops += n.writer.Dropped()
		}
		return u
	}
	return cfg.watchLink(c, l, n)
}

func (cfg clientParams) watchLink(c net.Conn, l quality.Link, n *nativeClient) func() {
	id, transport := obfs.LogIDOf(c), string(cfg.effectiveTransport())
	flow := diagnostics.FlowOf(c)
	l.Emit = func(e quality.Event) {
		if e.Incident() {
			flow.QualitySpike()
		}
		logger := slog.Default()
		if n != nil && logger.Enabled(context.Background(), e.Level()) {
			if drops, ok := n.socketDrops(true); ok {
				logger = logger.With("native_socket_drops", drops)
			}
		}
		e.Log(logger, id, transport)
	}
	return cfg.state().quality.Watch(l)
}
