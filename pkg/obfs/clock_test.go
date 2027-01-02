package obfs

import (
	"bytes"
	"net"
	"testing"
	"time"

	"github.com/mazixs/S5Core/pkg/veil"
)

// Plan task Ф5-3, end to end. pkg/veil proves the epoch arithmetic; what is
// proved here is that a whole connection lives or dies by it, and that a
// server refuses a skewed clock the same way it refuses a wrong key - after
// the first frame, with nothing on the wire to tell the two apart.

// tunnelAt opens a connection whose ends stand at different wall clocks and
// reports whether a byte written by the client reaches the server.
func tunnelAt(t *testing.T, clientSkew time.Duration, onSkew func(int64)) bool {
	t.Helper()

	base := time.Date(2026, 9, 19, 12, 30, 0, 0, time.UTC)
	psk := bytes.Repeat([]byte("k"), 32)

	clientConn, serverConn := net.Pipe()
	defer clientConn.Close()
	defer serverConn.Close()

	client, err := NewClientConn(clientConn, Config{
		PSK:    psk,
		Scheme: &veil.Clocked{Now: func() time.Time { return base.Add(clientSkew) }},
	})
	if err != nil {
		t.Fatalf("client: %v", err)
	}
	server, err := NewServerConn(serverConn, Config{
		PSK: psk,
		Scheme: &veil.Clocked{
			Now:         func() time.Time { return base },
			OnClockSkew: onSkew,
		},
	})
	if err != nil {
		t.Fatalf("server: %v", err)
	}

	msg := []byte("the hour is inside the key, not on the wire")
	go func() {
		_, _ = client.Write(msg)
	}()

	_ = server.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 128)
	n, err := server.Read(buf)
	return err == nil && bytes.Equal(buf[:n], msg)
}

func TestATunnelSurvivesHoursOfClockSkew(t *testing.T) {
	for _, skew := range []time.Duration{0, 45 * time.Minute, -45 * time.Minute, 2 * time.Hour, -2 * time.Hour} {
		if !tunnelAt(t, skew, nil) {
			t.Errorf("a client %v out of step could not open a tunnel", skew)
		}
	}
}

func TestATunnelDiesOnADayOfClockSkew(t *testing.T) {
	reported := make(chan int64, 1)
	if tunnelAt(t, 25*time.Hour, func(epochs int64) { reported <- epochs }) {
		t.Fatal("a client a day out of step opened a tunnel")
	}
	select {
	case epochs := <-reported:
		if epochs != 25 {
			t.Errorf("the server reported %d hours of skew, want 25", epochs)
		}
	default:
		t.Error("the server refused the connection without saying why; an operator sees a silent failure")
	}
}

// Both cases must reject every connection without delivering a payload or
// sending a reply. The precise local frame error can vary across connections.
// Two finite samples need not contain the same set of diagnostic labels.
func TestAClockSkewIsRefusedLikeAWrongKey(t *testing.T) {
	base := time.Date(2026, 9, 19, 12, 30, 0, 0, time.UTC)
	now := &veil.Clocked{Now: func() time.Time { return base }}
	skewed := &veil.Clocked{Now: func() time.Time { return base.Add(25 * time.Hour) }}
	psk := bytes.Repeat([]byte("k"), 32)
	for _, tc := range []struct {
		name   string
		client Config
	}{
		{"skew", Config{PSK: psk, Scheme: skewed}},
		{"wrong_key", Config{PSK: bytes.Repeat([]byte("j"), 32), Scheme: now}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for range 8 {
				checkClockRefusal(t, tc.client, Config{PSK: psk, Scheme: now})
			}
		})
	}
}

func checkClockRefusal(t *testing.T, clientCfg, serverCfg Config) {
	t.Helper()
	flight := firstFlight(t, clientCfg, []byte("hello"))
	wire := newScriptConn(flight)
	var reasons []FailureReason
	serverCfg.OnFailure = func(fe *FrameError) { reasons = append(reasons, fe.Reason) }
	serverCfg.RefuseLinger = time.Second
	server, err := NewServerConn(wire, serverCfg)
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	n, err := server.Read(make([]byte, 64))
	if n != 0 || err == nil || server.(*conn).authenticated {
		t.Fatalf("refused connection returned %d bytes, err=%v, authenticated=%t", n, err, server.(*conn).authenticated)
	}
	if wire.answered() != 0 || wire.consumed() != len(flight) {
		t.Fatalf("server consumed %d/%d and answered %d bytes", wire.consumed(), len(flight), wire.answered())
	}
	if len(reasons) != 1 {
		t.Fatalf("expected exactly one refusal, got %v", reasons)
	}
	switch reasons[0] {
	case ReasonEOFBeforeFrame, ReasonShortFrame, ReasonDecryptFail:
	default:
		t.Fatalf("unexpected refusal: %q", reasons[0])
	}
}
