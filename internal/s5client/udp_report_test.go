package s5client

import (
	"bytes"
	"log/slog"
	"net"
	"strconv"
	"strings"
	"testing"
	"testing/synctest"
	"time"
)

// linesOf returns the log lines with the message msg.
func linesOf(logs, msg string) []string {
	var out []string
	for _, line := range strings.Split(logs, "\n") {
		if strings.Contains(line, `msg="`+msg+`"`) {
			out = append(out, line)
		}
	}
	return out
}

func wantFields(t *testing.T, line string, fields ...string) {
	t.Helper()
	for _, f := range fields {
		if !strings.Contains(" "+line+" ", " "+f+" ") {
			t.Errorf("no %s in %s", f, line)
		}
	}
}

func TestAQuietDirectionIsNamedOnlyAgainstABusyOne(t *testing.T) {
	for _, c := range []struct {
		name string
		t    assocTotals
		want string
	}{
		{"both ways", assocTotals{sent: 500, received: 5000}, ""},
		{"one in a hundred", assocTotals{sent: 50, received: 5000}, ""},
		{"upstream stopped", assocTotals{sent: 3, received: 5000}, "sent"},
		{"downstream stopped", assocTotals{sent: 5000}, "received"},
		{"a lookup", assocTotals{sent: 1}, ""},
		{"below the floor", assocTotals{received: quietFloor - 1}, ""},
		{"at the floor", assocTotals{received: quietFloor}, "sent"},
	} {
		if got := c.t.quiet(); got != c.want {
			t.Errorf("%s: quiet() = %q, want %q", c.name, got, c.want)
		}
	}
}

// A live association writes its totals once a period and nothing for a
// period that carried nothing, so a client killed in the middle of a match
// leaves what the match carried in its log (docs/plan/draft.md, Ч-9).
func TestALongAssociationReportsWhatItCarried(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		logs := captureLogs(t)
		var stats assocStats
		r := startAssocReport(&stats, time.Now(), func(bool) []any { return []any{"native_sent", 7} }, 0)

		time.Sleep(udpReportEvery + time.Second)
		if got := linesOf(logs.String(), "UDP Tunnel running"); len(got) != 0 {
			t.Fatalf("an association that carried nothing reported: %q", got)
		}

		for i := 0; i < 500; i++ {
			stats.addSent(40)
			stats.addReceived(100)
		}
		time.Sleep(udpReportEvery)
		got := linesOf(logs.String(), "UDP Tunnel running")
		if len(got) != 1 {
			t.Fatalf("%d lines after a period with traffic, want 1: %q", len(got), got)
		}
		wantFields(t, got[0], "level=INFO", "age=2m0s", "sent=500", "sent_bytes=20000",
			"received=500", "received_bytes=50000", "native_sent=7")
		if strings.Contains(got[0], "quiet=") {
			t.Errorf("a period with traffic both ways named a quiet direction: %s", got[0])
		}

		time.Sleep(udpReportEvery)
		if got := linesOf(logs.String(), "UDP Tunnel running"); len(got) != 1 {
			t.Fatalf("a period that carried nothing reported: %q", got[1:])
		}

		// The upstream stops after good periods. Over the whole association
		// it still sent half of what it got, so only the period shows it.
		for i := 0; i < 500; i++ {
			stats.addReceived(100)
		}
		time.Sleep(udpReportEvery)
		got = linesOf(logs.String(), "UDP Tunnel running")
		if len(got) != 2 {
			t.Fatalf("%d lines, want 2: %q", len(got), got)
		}
		wantFields(t, got[1], "age=4m0s", "sent=500", "received=1000", "quiet=sent")

		stats.addSent(1)
		r.stop()
		time.Sleep(2 * udpReportEvery)
		if got := linesOf(logs.String(), "UDP Tunnel running"); len(got) != 2 {
			t.Fatalf("a stopped report wrote %q", got[2:])
		}
	})
}

// udpAssociationUp is udpTunnelUp for a test that also needs the
// application's connection and the end of the handler. It returns an
// established association: without OPTIMISTIC_CONNECT the client answers its
// application only once setup is over. An optimistic answer comes at once and
// the datagrams after it go behind the request, so a test that then closed
// the application's connection could end the setup instead, and that writes
// no closing line.
func udpAssociationUp(t *testing.T) (control net.Conn, app *net.UDPConn, tunnel net.Conn, done chan struct{}) {
	t.Helper()
	control, clientSide := tcpPair(t)
	tunnel, obfsSide := tcpPair(t)
	done = runUDPAssociate(t, clientSide, "example.com", clientParams{}, nil, dialled(obfsSide))
	if _, err := tunnel.Write(udpTunnelReply); err != nil {
		t.Fatalf("answering the 0x83 command: %v", err)
	}
	reply := readAppReply(t, control)
	if reply[1] != 0x00 {
		t.Fatalf("the client refused a tunnel the server accepted: reply % x", reply)
	}
	app, err := net.DialUDP("udp", nil, boundUDPPort(t, reply))
	if err != nil {
		t.Fatalf("dialing the client's UDP port: %v", err)
	}
	t.Cleanup(func() { _ = app.Close() })
	return control, app, tunnel, done
}

func waitHandler(t *testing.T, done chan struct{}) {
	t.Helper()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("the association did not end")
	}
}

// An association is meant to end by its application. One the tunnel ended
// is a warning: the client of the full tunnel logs at warn, and a match that
// lost its association said nothing there (docs/plan/draft.md, Ч-4).
func TestAnAssociationTheTunnelEndedIsAWarning(t *testing.T) {
	logs := captureLogs(t)
	_, app, tunnel, done := udpAssociationUp(t)

	question, answer := datagram("question"), datagram("the answer")
	if _, err := app.Write(question); err != nil {
		t.Fatalf("sending a datagram: %v", err)
	}
	readFrame(t, tunnel, len(question))
	if _, err := tunnel.Write(tunnelFrame(answer)); err != nil {
		t.Fatalf("answering: %v", err)
	}
	_ = app.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := app.Read(make([]byte, 2048)); err != nil {
		t.Fatalf("the answer never reached the application: %v", err)
	}
	_ = tunnel.Close()
	waitHandler(t, done)

	got := linesOf(logs.String(), "UDP Tunnel closed")
	if len(got) != 1 {
		t.Fatalf("%d closing lines, want 1: %q", len(got), got)
	}
	wantFields(t, got[0], "level=WARN", "closed_by=tunnel", "sent=1", "received=1",
		"sent_bytes="+strconv.Itoa(len(question)), "received_bytes="+strconv.Itoa(len(answer)))
}

func TestAnAssociationItsApplicationEndedIsNotAWarning(t *testing.T) {
	logs := captureLogs(t)
	control, app, tunnel, done := udpAssociationUp(t)

	question := datagram("question")
	if _, err := app.Write(question); err != nil {
		t.Fatalf("sending a datagram: %v", err)
	}
	readFrame(t, tunnel, len(question))
	_ = control.Close()
	waitHandler(t, done)

	got := linesOf(logs.String(), "UDP Tunnel closed")
	if len(got) != 1 {
		t.Fatalf("%d closing lines, want 1: %q", len(got), got)
	}
	wantFields(t, got[0], "level=INFO", "closed_by=application", "sent=1", "received=0")
}

// An application that stopped sending while the answers kept coming is a
// warning however it ended: that was the association re-created in the
// middle of a match, 2.4 KB up against 12 MB down.
func TestAnAssociationWithAQuietDirectionIsAWarning(t *testing.T) {
	logs := captureLogs(t)
	control, app, tunnel, done := udpAssociationUp(t)

	question := datagram("question")
	if _, err := app.Write(question); err != nil {
		t.Fatalf("sending a datagram: %v", err)
	}
	readFrame(t, tunnel, len(question))
	// One answer at a time: the 300 written at once overflowed the
	// application's socket under GOMAXPROCS=1, which held 220 of them.
	buf := make([]byte, 2048)
	for i := 0; i < 3*quietFloor; i++ {
		if _, err := tunnel.Write(tunnelFrame(datagram("state"))); err != nil {
			t.Fatalf("answering: %v", err)
		}
		_ = app.SetReadDeadline(time.Now().Add(5 * time.Second))
		if _, err := app.Read(buf); err != nil {
			t.Fatalf("answer %d never reached the application: %v", i, err)
		}
	}
	_ = control.Close()
	waitHandler(t, done)

	got := linesOf(logs.String(), "UDP Tunnel closed")
	if len(got) != 1 {
		t.Fatalf("%d closing lines, want 1: %q", len(got), got)
	}
	wantFields(t, got[0], "level=WARN", "closed_by=application", "sent=1", "quiet=sent")
}

// The client logs JSON, where a bare time.Duration is a count of nanoseconds:
// the first closing lines of rc3 said "age":6000000000.
func TestTheAgeOfAnAssociationReadsAsADuration(t *testing.T) {
	var buf bytes.Buffer
	restoreStdLog(t)
	original := slog.Default()
	t.Cleanup(func() { slog.SetDefault(original) })
	slog.SetDefault(slog.New(slog.NewJSONHandler(&buf, nil)))
	logAssocClosed(assocEnd{by: endApplication}, time.Now().Add(-90*time.Second), assocTotals{}, nil)
	if !strings.Contains(buf.String(), `"age":"1m30s"`) {
		t.Errorf("no age as a duration in %s", buf.String())
	}
}

func TestDisabledUDPReportsSkipSocketDiagnostics(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var buf bytes.Buffer
		restoreStdLog(t)
		original := slog.Default()
		t.Cleanup(func() { slog.SetDefault(original) })
		slog.SetDefault(slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelWarn})))
		var samples []bool
		extra := func(final bool) []any {
			samples = append(samples, final)
			return []any{"native_socket_drops", 7}
		}
		var stats assocStats
		r := startAssocReport(&stats, time.Now(), extra, time.Second)
		stats.addSent(100)
		time.Sleep(2 * time.Second)
		r.stop()
		logAssocClosed(assocEnd{by: endApplication}, time.Now(), stats.totals(), extra)
		logAssocClosed(assocEnd{by: endTunnel}, time.Now(), stats.totals(), extra)
		if len(samples) != 1 || !samples[0] || !strings.Contains(buf.String(), "native_socket_drops=7") {
			t.Fatalf("diagnostic samples %v, log %s", samples, buf.String())
		}
	})
}

func TestDiagnosticClientReportShowsShortAndIdlePeriods(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		logs := captureLogs(t)
		var stats assocStats
		r := startAssocReport(&stats, time.Now(), nil, 5*time.Second)
		stats.addSent(100)
		stats.addReceived(200)
		time.Sleep(5 * time.Second)
		synctest.Wait()
		stats.addReceived(200)
		time.Sleep(5 * time.Second)
		synctest.Wait()
		time.Sleep(5 * time.Second)
		synctest.Wait()
		r.stop()
		time.Sleep(10 * time.Second)
		lines := linesOf(logs.String(), "UDP Tunnel running")
		if len(lines) != 3 {
			t.Fatalf("diagnostic lines: %q", lines)
		}
		wantFields(t, lines[0], "period=5s", "sent_period=1", "received_period=1")
		wantFields(t, lines[1], "sent_period=0", "received_period=1")
		wantFields(t, lines[2], "sent_period=0", "received_period=0")
	})
}

func TestLocalUDPHeaderDropsAndPortChangesAreVisible(t *testing.T) {
	logs := captureLogs(t)
	control, app, tunnel, done := udpAssociationUp(t)
	if _, err := app.Write([]byte{0}); err != nil {
		t.Fatal(err)
	}
	question := datagram("voice packet")
	if _, err := app.Write(question); err != nil {
		t.Fatal(err)
	}
	readFrame(t, tunnel, len(question))
	second := appSocket(t)
	if _, err := second.WriteToUDP(question, app.RemoteAddr().(*net.UDPAddr)); err != nil {
		t.Fatal(err)
	}
	readFrame(t, tunnel, len(question))
	_ = control.Close()
	waitHandler(t, done)
	lines := linesOf(logs.String(), "UDP Tunnel closed")
	if len(lines) != 1 {
		t.Fatalf("closing lines: %q", lines)
	}
	wantFields(t, lines[0], "local_udp_in=3", "header_drops=1", "app_port_changes=1", "sent=2", "tcp_sent=2")
}
