package logging

import (
	"bytes"
	"context"
	"fmt"
	"log/slog"
	"strings"
	"testing"
)

func TestMinimalServiceLog(t *testing.T) {
	for _, mode := range []string{"minimal", "misspelling"} {
		t.Run(mode, func(t *testing.T) {
			t.Setenv("LOG_PRIVACY", mode)
			const marker = "sensitive-marker"
			var file, console, service bytes.Buffer
			for _, logger := range []*slog.Logger{New(&service), NewTee(&file, &console, slog.LevelInfo)} {
				logger = logger.With("account", marker, "server", "192.0.2.1:443")
				logger.Info("TCP Tunnel closed", "dest", marker, "conn", marker, "down", 7, "closed_by", "app")
				logger.Warn("Tunnel setup timed out", "phase", "dial",
					"error", fmt.Errorf("dial %s: %w", marker, context.DeadlineExceeded))
				logger.Info("Minute summary", "event", "minute", slog.Group("failed_phase", "dial", 2, "user", marker))
				logger.WithGroup(marker).Error(marker, "phase", marker, "up", 100)
				logger.Error("UDP Tunnel closed", "reason", fmt.Errorf("read from %s", marker),
					"tunnel_queue_drops", uint64(2), "tunnel_age_drops", uint64(1), "native_socket_drops", uint64(0),
					"transport_spare", false, "udp_handoff", true, "setup_ms", 47)
				logger.Info("UDP Tunnel established", "transport_spare", marker, "udp_handoff", marker)
				logger.Info("S5Client stopped", "event", "process_stop")
				logger.Warn("Link quality", "event", "link_quality", "conn", marker, "leg", "native_udp",
					"reason", "rtt_spike", "rtt_max_ms", 1200, "jitter_ms", 35)
				logger.Warn("Link quality", "leg", "tunnel_tcp", "reason", "send_stall",
					"ack_timeout_ms", 45000, "since_ack_ms", 2000, "rto_ms", 400, "unacked_segments", uint64(1), "send_window_bytes", uint64(0))
				logger.Warn("Link quality", "leg", marker, "reason", marker, "rtt_ms", marker, "native_socket_drops", marker,
					"ack_timeout_ms", marker, "since_ack_ms", marker, "rto_ms", marker, "unacked_segments", marker, "send_window_bytes", marker)
			}
			for _, log := range []string{file.String(), console.String(), service.String()} {
				for _, unsafe := range []string{marker, "192.0.2.1", "account", "dest", "conn"} {
					if strings.Contains(log, unsafe) {
						t.Fatalf("unexpected %q in %s", unsafe, log)
					}
				}
				for _, want := range []string{"TCP Tunnel closed", "down", "closed_by", "dial", "timeout", "failed_phase", "process_stop", "link_quality", "rtt_spike", "native_udp", "rtt_max_ms", "jitter_ms",
					"tunnel_queue_drops", "tunnel_age_drops", "native_socket_drops", "transport_spare", "udp_handoff", "setup_ms",
					"ack_timeout_ms", "since_ack_ms", "rto_ms", "unacked_segments", "send_window_bytes"} {
					if !strings.Contains(log, want) {
						t.Fatalf("missing %q in %s", want, log)
					}
				}
			}
		})
	}
}
