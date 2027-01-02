package quality

import (
	"errors"
	"net"
	"os"
	"testing"
	"time"

	"github.com/mazixs/S5Core/internal/tcptune"
)

func TestAckTimeoutRechecksThePeerBeforeExpiringTheRelay(t *testing.T) {
	const timeout = 45 * time.Second
	stalled := tcptune.Counters{
		Has: tcptune.CounterState | tcptune.CounterUnacked | tcptune.CounterBytesAcked |
			tcptune.CounterRetransmits | tcptune.CounterSinceAck | tcptune.CounterSinceData | tcptune.CounterSendWindow,
		State: tcptune.StateEstablished, Unacked: 1, Retransmits: 3, BytesAcked: 100,
		SinceAck: timeout, SinceData: timeout, SendWindow: 65535,
	}
	for _, tc := range []struct {
		name   string
		change func(*tcptune.Counters) error
	}{
		{"still silent", nil},
		{"ACK with more in flight", func(c *tcptune.Counters) error { c.BytesAcked++; return nil }},
		{"queue drained", func(c *tcptune.Counters) error { c.Unacked = 0; return nil }},
		{"recent ACK", func(c *tcptune.Counters) error { c.SinceAck = 0; return nil }},
		{"recent data", func(c *tcptune.Counters) error { c.SinceData = 0; return nil }},
		{"recovered", func(c *tcptune.Counters) error { c.Retransmits = 0; return nil }},
		{"half closed", func(c *tcptune.Counters) error { c.State = 8; return nil }},
		{"zero window", func(c *tcptune.Counters) error { c.SendWindow = 0; return nil }},
		{"incomplete", func(c *tcptune.Counters) error { c.Has &^= tcptune.CounterSinceAck; return nil }},
		{"read failed", func(*tcptune.Counters) error { return net.ErrClosed }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			client, peer := net.Pipe()
			defer client.Close()
			defer peer.Close()
			now := time.Now()
			tr := track{Link: Link{TCP: client, AckTimeout: timeout}}
			read := func(net.Conn) (tcptune.Counters, error) { return stalled, nil }
			tr.pollTCP(now.Add(-timeout), read)
			// A warning on the previous tick must not defer expiration.
			tr.d.lastEvent[SendStall] = now.Add(-interval)
			reads := 0
			why := tr.pollTCP(now, func(net.Conn) (tcptune.Counters, error) {
				reads++
				c := stalled
				var err error
				if reads == 2 && tc.change != nil {
					err = tc.change(&c)
				}
				return c, err
			})
			if reads != 2 || why != Summary {
				t.Fatalf("got %d snapshots and %s, want a recheck during cooldown", reads, reasons[why])
			}
			go func() { _, _ = peer.Write([]byte{1}) }()
			var b [1]byte
			_, err := client.Read(b[:])
			if tc.change == nil {
				if !errors.Is(err, os.ErrDeadlineExceeded) {
					t.Fatalf("silent peer: read returned %v, want a timeout", err)
				}
			} else if err != nil || b[0] != 1 {
				t.Fatalf("premature timeout: read %v, %v", b, err)
			}
		})
	}
}

func TestAckTimeoutNeedsContinuousEvidence(t *testing.T) {
	const timeout = 2 * time.Second
	now := time.Now()
	tr := track{Link: Link{AckTimeout: timeout}}
	c := tcptune.Counters{
		Has: tcptune.CounterState | tcptune.CounterUnacked | tcptune.CounterBytesAcked |
			tcptune.CounterRetransmits | tcptune.CounterSinceAck | tcptune.CounterSinceData,
		State: tcptune.StateEstablished, SinceAck: time.Minute, SinceData: time.Minute,
		Retransmits: 3,
	}
	poll := func(err error) {
		t.Helper()
		reads := 0
		tr.pollTCP(now, func(net.Conn) (tcptune.Counters, error) {
			reads++
			if reads != 1 {
				t.Fatal("considered expiring a live or disabled relay")
			}
			return c, err
		})
	}
	poll(nil)
	now = now.Add(time.Hour)
	poll(nil) // idle
	c.Unacked = 1
	for range 10 {
		now = now.Add(timeout)
		c.BytesAcked++
		poll(nil) // old bytes acknowledged, new bytes still pending
	}
	now = now.Add(timeout - time.Nanosecond)
	poll(nil)
	poll(net.ErrClosed)
	now = now.Add(timeout)
	poll(nil) // no continuity across a failed sample
	tr.AckTimeout = 0
	now = now.Add(time.Minute)
	poll(nil)
}

func TestStallReportsOnlyKnownTCPFields(t *testing.T) {
	c := tcptune.Counters{
		Has:      tcptune.CounterSinceAck | tcptune.CounterUnacked | tcptune.CounterRTO | tcptune.CounterSendWindow,
		SinceAck: 12 * time.Second, RTO: 750 * time.Millisecond, Unacked: 2, SendWindow: 0,
	}
	e := Event{Reason: SendStall, ack: &ackSnapshot{Counters: c, timeout: 45 * time.Second}}
	fields := func() map[string]any {
		values := make(map[string]any)
		for _, a := range e.Attrs() {
			values[a.Key] = a.Value.Any()
		}
		return values
	}
	got := fields()
	if got["ack_timeout_ms"] != int64(45000) || got["since_ack_ms"] != int64(12000) || got["rto_ms"] != int64(750) ||
		got["unacked_segments"] != uint64(2) || got["send_window_bytes"] != uint64(0) {
		t.Fatalf("wrong TCP snapshot: %v", got)
	}
	e.ack.Has &^= tcptune.CounterSendWindow
	if _, ok := fields()["send_window_bytes"]; ok {
		t.Fatal("an unknown window was reported as zero")
	}
	e.Reason = Summary
	if _, ok := fields()["since_ack_ms"]; ok {
		t.Fatal("a throttled warning left an instantaneous observation in a minute summary")
	}
}
