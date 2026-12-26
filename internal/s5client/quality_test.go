package s5client

import (
	"net"
	"testing"
	"testing/synctest"
	"time"

	"github.com/mazixs/S5Core/internal/socks5"
)

func TestLiveQualityUsesNativeProbeAndFlagsOverdueWithoutInventingRTT(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		logs := captureLogs(t)
		l := startLivenessPath(t, nil, 0, nil, nil, func(p *memPath) { p.delay = 40 * time.Millisecond })
		c, peer := net.Pipe()
		defer c.Close()
		defer peer.Close()
		l.client.writer = socks5.NewTunnelWriter(c, nil, nil)
		defer l.client.writer.Stop()
		defer (clientParams{}).watchUDP(c, &assocStats{}, l.client)()
		stop := make(chan struct{})
		defer close(stop)
		l.input(stop)
		l.at(1050 * time.Millisecond)
		l.path.lag.Store(int64(150 * time.Millisecond))
		l.at(2100 * time.Millisecond)
		if logged(logs, "event=link_quality", "leg=native_udp", "reason=rtt_spike", "rtt_max_ms=190", "jitter_max_ms=150") != 1 {
			t.Fatalf("missing live RTT and jitter: %s", logs.String())
		}
		l.path.lag.Store(int64(1200 * time.Millisecond))
		l.at(5 * time.Second)
		if logged(logs, "event=link_quality", "overdue_probes=", "probe_wait_ms=") == 0 || logged(logs, "rtt_ms=1240") != 0 || logged(logs, "reason=probe_gap") == 0 {
			t.Fatalf("ambiguous response reported as RTT or not flagged: %s", logs.String())
		}
	})
}
