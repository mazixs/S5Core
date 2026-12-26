package s5client

import (
	"errors"
	"io"
	"net"
	"syscall"
	"testing"
	"time"

	"github.com/gorilla/websocket"
	"github.com/mazixs/S5Core/internal/sockerr"
	"github.com/mazixs/S5Core/pkg/obfs"
)

func TestTCPClosureOverWSS(t *testing.T) {
	params, journal := wssClosureFixture(t)
	for _, tc := range []struct {
		name               string
		appCloses, reset   bool
		targetFIN          bool
		by, end, direction string
	}{
		{"target FIN", false, false, false, "server", "target", ""},
		{"app FIN", true, false, false, "app", "client", ""},
		{"target RST", false, true, false, "tunnel_error", "reset", "target_to_client"},
		{"app RST", true, true, false, "app", "reset", "client_to_target"},
		{"app RST after target FIN", true, true, true, "server", "target", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			logs := captureLogs(t)
			ln, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
			if err != nil {
				t.Fatal(err)
			}
			defer ln.Close()
			app, local := tcpPair(t)
			var tunnel net.Conn
			cfg := params
			cfg.requestSent = func(c net.Conn) { tunnel = c }
			done := make(chan struct{})
			go func() { defer close(done); handleClient(local, cfg, nil) }()
			deadline := time.Now().Add(8 * time.Second)
			app.SetDeadline(deadline)
			ln.SetDeadline(deadline)
			req := append([]byte{5, 1, 0}, connectTo(t, ln.Addr().String())...)
			if _, err := app.Write(req); err != nil {
				t.Fatal(err)
			}
			var ack [12]byte
			if _, err := io.ReadFull(app, ack[:]); err != nil || ack[3] != 0 {
				t.Fatalf("CONNECT %x: %v", ack, err)
			}
			backend, err := ln.AcceptTCP()
			if err != nil {
				t.Fatal(err)
			}
			defer backend.Close()
			backend.SetDeadline(deadline)
			// Confirm that the tunnel carries application bytes before
			// closing either socket, even with optimistic CONNECT.
			send := func(from, to net.Conn, data string) {
				t.Helper()
				if _, err := io.WriteString(from, data); err != nil {
					t.Fatal(err)
				}
				b := make([]byte, len(data))
				if _, err := io.ReadFull(to, b); err != nil || string(b) != data {
					t.Fatalf("read %q: %v", b, err)
				}
			}
			send(app, backend, "request")
			send(backend, app, "reply")
			first, other := backend, app.(*net.TCPConn)
			if tc.targetFIN {
				if err := backend.CloseWrite(); err != nil {
					t.Fatal(err)
				}
				if _, err := app.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
					t.Fatalf("missing target FIN: %v", err)
				}
				send(app, backend, "incomplete upload")
			}
			if tc.appCloses {
				first, other = other, first
			}
			if tc.reset {
				if err := first.SetLinger(0); err != nil {
					t.Fatal(err)
				}
				if err := first.Close(); err != nil {
					t.Fatal(err)
				}
			} else if err := first.CloseWrite(); err != nil {
				t.Fatal(err)
			}
			_, readErr := other.Read(make([]byte, 1))
			if !tc.reset {
				if !errors.Is(readErr, io.EOF) {
					t.Fatalf("missing FIN: %v", readErr)
				}
				send(other, first, "last bytes after FIN")
				if err := other.CloseWrite(); err != nil {
					t.Fatal(err)
				}
			}
			select {
			case <-done:
			case <-time.After(5 * time.Second):
				t.Fatal("client retained the closed relay")
			}
			id := obfs.LogIDOf(tunnel)
			end := awaitWSEnd(t, journal, id, "conn_end")
			if tc.reset {
				if !sockerr.Is(readErr, syscall.ECONNRESET) {
					t.Errorf("truncated stream ended with %v", readErr)
				}
				truncated := tc.appCloses && end.Kind == "unexpected_eof"
				if tc.end == "reset" && (end.Op != "read" || (end.Kind != "reset" && !truncated)) {
					t.Errorf("missing server read failure: %+v", end)
				}
			}
			if tc.by == closedByTunnelError && logged(logs, "TCP Tunnel closed", "relay_op=read") != 1 {
				t.Errorf("missing tunnel read failure: %s", logs)
			}
			if end.End != tc.end || end.Direction != tc.direction || logged(logs, "TCP Tunnel closed", "closed_by="+tc.by, "conn="+id) != 1 {
				t.Fatalf("client/server mismatch: %+v, %s", end, logs.String())
			}
		})
	}
}

// Depending on TCP timing the peer can observe a reset or a WebSocket
// without a close frame. Only the latter should get a synthetic 1006.
func TestWSSClosureReportsOnlyTypedAbnormalClose(t *testing.T) {
	logs := captureLogs(t)
	cfg := clientParams{Transport: "ws", WSUrl: "wss://example.test/ws"}
	abnormal := &obfs.FrameError{Err: &websocket.CloseError{Code: websocket.CloseAbnormalClosure}}
	logRead := func(id string, params clientParams, err error) {
		logRelayEnd(id, "", params, 0, time.Now(), relayResult{down: copyResult{reading: true, err: err}})
	}
	logRead("typed", cfg, abnormal)
	logRead("normal", cfg, &websocket.CloseError{Code: websocket.CloseNormalClosure})
	logRead("text", cfg, errors.New("websocket: close 1006 (abnormal closure): unexpected EOF"))
	logRead("obfs", clientParams{}, abnormal)
	logRelayEnd("test", "", cfg, 0, time.Now(), relayResult{firstUp: true, up: copyResult{err: syscall.EPIPE}})
	if logged(logs, "ws_close=") != 1 || logged(logs, "conn=typed", "ws_close=1006", "relay_op=read", "closed_by=tunnel_error") != 1 ||
		logged(logs, "conn=obfs", "relay_op=") != 0 ||
		logged(logs, "relay_op=write", "closed_by=tunnel_error") != 1 {
		t.Fatal(logs.String())
	}
}
