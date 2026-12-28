package logging

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"os"
	"strings"
)

// A typo must not turn a request for less detail into the normal log.
// Read the setting once per handler, including both sides of a tee.
func privacyMode() string {
	return strings.ToLower(strings.TrimSpace(os.Getenv("LOG_PRIVACY")))
}

func handlerOptions(level slog.Leveler) *slog.HandlerOptions {
	opts := &slog.HandlerOptions{Level: level}
	if mode := privacyMode(); mode != "" && mode != "normal" {
		opts.ReplaceAttr = minimalAttr
	}
	return opts
}

// The service log has a separate lifetime from the optional session
// journal. Keep a closed set of labels here. In particular neither an
// error's text nor the standard logger's free-form messages are safe.
func minimalAttr(groups []string, a slog.Attr) slog.Attr {
	for _, group := range groups {
		switch group {
		case "closed_by", "failed_phase", "results":
		default:
			return slog.Attr{}
		}
	}
	switch a.Key {
	case slog.TimeKey:
		if a.Value.Kind() == slog.KindTime {
			return a
		}
	case slog.LevelKey:
		if _, ok := a.Value.Any().(slog.Level); ok {
			return a
		}
	case slog.MessageKey:
		switch a.Value.String() {
		case "Link quality", "Link quality sampling limited",
			"S5Client starting", "S5Client stopped", "Server stopped", "Active transports", "Minute summary",
			"TCP Tunnel closed", "UDP Tunnel running", "UDP Tunnel closed", "UDP Tunnel established",
			"Tunnel setup failed", "Tunnel setup timed out", "Ingress switched", "TLS handshake failed",
			"Native UDP path lost; association using 0x83", "Native UDP path restored", "Native UDP verified for association",
			"Connection setup failed; the listener stays up", "Failed to listen", "Server stopped with error",
			"Server configuration failed", "Failed to read the configuration", "Invalid client configuration",
			"Accounts were given a tunnel key", "Tunnel keys collide", "Configuration reloaded",
			"Running the proxy server without authentication is NOT recommended",
			"WebSocket backend expects TLS at a trusted local reverse proxy",
			"TCP peer matches a known exit, check upstream routing",
			"Native UDP peer matches a known exit, check upstream routing",
			"Unknown LOG_PRIVACY, using minimal":
			return slog.String(a.Key, a.Value.String())
		}
		return slog.String(a.Key, "Service event")
	case "event", "phase", "closed_by", "dial_stage", "dial_reason", "transport", "game_profile", "quiet":
		if a.Value.Kind() == slog.KindString {
			switch a.Value.String() {
			case "link_quality", "quality_limited", "process_start", "process_stop", "minute", "reload", "plain", "obfs", "ws",
				"dial", "greeting", "auth", "auth_rejected", "connect", "connect_reply", "early_upgrade",
				"tcp_connect", "dns", "tls", "upgrade", "timeout", "refused", "canceled", "other",
				"app", "application", "server", "tunnel_error", "local", "tunnel", "up", "down",
				"low-latency", "stable-route":
				return a
			}
		}
	case "leg":
		switch a.Value.String() {
		case "native_udp", "stream_udp", "tunnel_tcp", "target_tcp", "stream_tcp":
			return slog.String(a.Key, a.Value.String())
		}
	case "error", "reason":
		if a.Key == "reason" && a.Value.Kind() == slog.KindString {
			switch a.Value.String() {
			case "summary", "rtt_spike", "jitter_spike", "retransmit_timeout", "send_stall", "reply_gap", "native_loss", "native_late", "udp_drop", "path_fallback", "probe_overdue", "probe_gap", "high_rtt":
				return a
			}
		}
		if err, ok := a.Value.Any().(error); ok {
			return slog.String(a.Key, errorCategory(err))
		}
	case "window_ms", "samples", "rtt_ms", "baseline_ms", "rtt_min_ms", "rtt_avg_ms", "rtt_max_ms", "jitter_ms", "jitter_max_ms", "probe_wait_ms",
		"stall_ms", "retransmits", "retrans_bytes", "rto_events", "up_packets", "down_packets", "native_lost", "native_late",
		"ack_timeout_ms", "since_ack_ms", "rto_ms", "unacked_segments", "send_window_bytes",
		"udp_drops", "path_fallbacks", "overdue_probes", "omitted_legs", "suppressed_events",
		"count", "up", "down", "setup_ms", "dur_ms", "tcp_closed", "udp_closed", "open",
		"sent", "sent_bytes", "received", "received_bytes", "native_sent", "native_received",
		"tcp_sent", "tcp_received", "tcp_sent_oversize", "tcp_sent_other", "tunnel_drops",
		"tunnel_queue_drops", "tunnel_age_drops", "native_socket_drops",
		"unanswered_probes", "native_probes_sent", "native_limit", "setup_failed",
		"prewarm_used", "prewarm_wasted", "uptime_s", "conns", "assocs", "server_timeouts",
		"dial", "greeting", "auth", "auth_rejected", "connect", "connect_reply", "early_upgrade",
		"app", "server", "tunnel_error", "timeout", "ok", "failures", "status":
		if a.Value.Kind() == slog.KindInt64 || a.Value.Kind() == slog.KindUint64 {
			return a
		}
	case "saved", "native_up", "native_heard", "transport_spare", "udp_handoff":
		if a.Value.Kind() == slog.KindBool {
			return a
		}
	}
	return slog.Attr{}
}

func errorCategory(err error) string {
	var n net.Error
	switch {
	case errors.Is(err, context.Canceled):
		return "canceled"
	case errors.As(err, &n) && n.Timeout():
		return "timeout"
	case errors.Is(err, io.EOF):
		return "eof"
	case errors.Is(err, net.ErrClosed):
		return "closed"
	default:
		return "other"
	}
}
