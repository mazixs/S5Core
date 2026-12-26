package s5server

import (
	"context"
	"fmt"
	"log/slog"
	"net/netip"
	"strings"
	"sync"

	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/metric"
)

// A source match is a hint, not proof of an extra hop. Keep the addresses
// local to this instance. Never report which client or exit matched.
type exitWatch struct {
	ips         map[netip.Addr]struct{}
	logger      *slog.Logger
	counter     metric.Int64Counter
	tcp, native sync.Once
}

func parseKnownExits(value string) (map[netip.Addr]struct{}, error) {
	if value == "" {
		return nil, nil
	}
	out := make(map[netip.Addr]struct{})
	for field := range strings.SplitSeq(value, ",") {
		ip, err := netip.ParseAddr(strings.TrimSpace(field))
		if err != nil || ip.Zone() != "" || !ip.Unmap().IsGlobalUnicast() {
			return nil, fmt.Errorf("KNOWN_EXIT_IPS requires comma-separated unicast IP addresses")
		}
		out[ip.Unmap()] = struct{}{}
	}
	return out, nil
}

func newExitWatch(value string, logger *slog.Logger, t *Telemetry) (*exitWatch, error) {
	ips, err := parseKnownExits(value)
	if err != nil || len(ips) == 0 {
		return nil, err
	}
	w := &exitWatch{ips: ips, logger: logger}
	if t != nil && t.meter != nil {
		w.counter, err = t.meter.Int64Counter("s5core_known_exit_matches_total",
			metric.WithDescription("TCP requests and native UDP associations seen from a configured exit, once per leg"))
		if err != nil {
			return nil, fmt.Errorf("create exit match counter: %w", err)
		}
		for _, leg := range []string{"tcp", "native"} {
			w.count(context.Background(), leg, 0)
		}
	}
	return w, nil
}

func (w *exitWatch) count(ctx context.Context, leg string, n int64) {
	if w.counter != nil {
		w.counter.Add(ctx, n, metric.WithAttributes(attribute.String("leg", leg)))
	}
}

func (w *exitWatch) observeTCP(ctx context.Context, peer netip.Addr) {
	if _, ok := w.ips[peer.Unmap()]; ok {
		w.count(ctx, "tcp", 1)
		w.tcp.Do(func() { w.logger.Warn("TCP peer matches a known exit, check upstream routing") })
	}
}

func (w *exitWatch) observeNative(ctx context.Context, peer netip.Addr) bool {
	if _, ok := w.ips[peer.Unmap()]; !ok {
		return false
	}
	w.count(ctx, "native", 1)
	w.native.Do(func() { w.logger.Warn("Native UDP peer matches a known exit, check upstream routing") })
	return true
}
