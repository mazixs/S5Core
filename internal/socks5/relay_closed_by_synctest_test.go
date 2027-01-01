package socks5

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"github.com/mazixs/S5Core/internal/session"
)

func TestConnectRecordsTheFirstResetBeforeTeardown(t *testing.T) {
	for _, direction := range []string{"client_to_target", "target_to_client"} {
		t.Run(direction, func(t *testing.T) {
			// Metered copies expose the socket's read operation directly.
			meter := func(int64) {}
			server, err := New(&Config{BytesAddIn: meter, BytesAddOut: meter})
			if err != nil {
				t.Fatal(err)
			}
			app, client := loopbackPair(t)
			target, backend := loopbackPair(t)
			peer := app
			if direction == "target_to_client" {
				peer = backend
			}
			if err := peer.(*net.TCPConn).SetLinger(0); err != nil {
				t.Fatal(err)
			}
			if err := peer.Close(); err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			end := &ConnEnd{Command: CmdConnect}
			err = server.relayConnect(ctx, client, &Request{
				bufConn: client, session: auditRelaySession(session.SLA{}), end: end,
			}, target)
			if err == nil || end.ClosedBy != ClosedByReset || end.Reset == nil ||
				end.Reset.Direction != direction || end.Reset.Op != "read" || end.Reset.Kind != "reset" {
				t.Fatalf("end=%s reset=%+v err=%v", end.ClosedBy, end.Reset, err)
			}
		})
	}
}

// answersFIN is one end of a relay that answers the server's half-close by
// ending its own stream, the way an echo server closes on EOF. Its CloseWrite
// returns only once what the answer set off has run through the relay: the
// order a loaded scheduler can produce, where the answer is reported before
// the half-close that caused it.
type answersFIN struct {
	net.Conn
	answer func()
}

func (c *answersFIN) CloseWrite() error {
	c.answer()
	synctest.Wait()
	return nil
}

// The side that ended its stream first ended the relay, even when the other
// side, answering the half-close, gets its end reported first.
func TestTheSideThatEndsFirstEndsTheRelay(t *testing.T) {
	for _, tc := range []struct {
		name        string
		clientFirst bool
		reset       bool
		want        string
	}{
		{"client FIN, target answers", true, false, ClosedByClient},
		{"target FIN, client answers", false, false, ClosedByTarget},
		{"target FIN, client resets", false, true, ClosedByTarget},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				clientSide, serverSide := net.Pipe()
				defer clientSide.Close()
				defer serverSide.Close()
				targetSide, peer := net.Pipe()
				defer targetSide.Close()

				var client conn = serverSide
				target := targetSide
				var fromClient io.Reader
				if tc.clientFirst {
					fromClient = bytes.NewReader(nil)
					target = &answersFIN{Conn: targetSide, answer: func() { _ = peer.Close() }}
				} else {
					upstream, closeUpstream := io.Pipe()
					fromClient = upstream
					client = &answersFIN{Conn: serverSide, answer: func() {
						if tc.reset {
							_ = closeUpstream.CloseWithError(syscall.ECONNRESET)
							return
						}
						_ = closeUpstream.Close()
					}}
					_ = peer.Close()
				}

				server, err := New(&Config{})
				if err != nil {
					t.Fatal(err)
				}
				end := &ConnEnd{}
				err = server.relayConnect(context.Background(), client, &Request{
					bufConn: fromClient, session: auditRelaySession(session.SLA{}), end: end,
				}, target)
				if tc.reset && !errors.Is(err, syscall.ECONNRESET) || !tc.reset && err != nil {
					t.Fatalf("reset=%t, relay error=%v", tc.reset, err)
				}
				if end.ClosedBy != tc.want {
					t.Errorf("closed by %q, want %q", end.ClosedBy, tc.want)
				}
			})
		})
	}
}
