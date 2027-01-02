package s5client

import (
	"bytes"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/mazixs/S5Core/internal/socks5"
	"github.com/mazixs/S5Core/internal/testcert"
	"github.com/mazixs/S5Core/pkg/obfs"
	"github.com/mazixs/S5Core/pkg/s5server"
)

func wssClosureFixture(t *testing.T) (clientParams, string) {
	t.Helper()
	cert, key, err := testcert.Generate(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	journal := filepath.Join(t.TempDir(), "sessions.jsonl")
	addr, cfg := startTunnelServerWith(t, func(c *s5server.Config) {
		c.DenyPrivateDest = false
		c.UDPPort = strconv.Itoa(freeUDPPort(t))
		c.WSEnabled, c.WSAddr = true, net.JoinHostPort("127.0.0.1", freeTCPPort(t))
		c.WSCertFile, c.WSKeyFile, c.WSPath = cert, key, "/ws"
		c.SessionLog, c.SessionLogFile = s5server.SessionLogAll, journal
	})
	params := nativeParams(addr, cfg.ObfsPSK)
	params.Transport, params.WSUrl = "ws", "wss://"+cfg.WSAddr+"/ws"
	params.WSMinFrame, params.WSMaxFrame = 256, 4096
	params.DialTimeout = 3 * time.Second
	params.rootCAs, err = loadRootCAs(cert)
	if err != nil {
		t.Fatal(err)
	}
	freshEarlyData(t, params)
	return params, journal
}

func TestUDPClosureOverWSS(t *testing.T) {
	params, journal := wssClosureFixture(t)
	echo := udpEcho(t)
	for _, tc := range []struct{ action, kind, wantEnd, wantResult string }{
		{"application EOF", socks5.AssociationNative, socks5.EndedByClient, socks5.ResultOK},
		{"application EOF", socks5.AssociationTunnel, socks5.EndedByClient, socks5.ResultOK},
		{"application reset", socks5.AssociationNative, socks5.EndedByError, socks5.ResultError},
		{"broken tunnel", socks5.AssociationNative, socks5.EndedByError, socks5.ResultError},
	} {
		t.Run(tc.kind+"/"+tc.action, func(t *testing.T) {
			logs := captureLogs(t)
			app, handler := tcpPair(t)
			connected := make(chan net.Conn, 1)
			dial := func(c clientParams, b []byte) (net.Conn, clientParams, error) {
				conn, used, err := dialAttempt(c, b)
				if err == nil {
					connected <- conn
				}
				return conn, used, err
			}
			req := []byte{5, socks5.UDPNativeCommand, 0, 1, 0, 0, 0, 0, 0, 0}
			if tc.kind == socks5.AssociationTunnel {
				req[1] = socks5.UDPTunnelCommand
			}
			runUDPAssociate(t, handler, "", params.attempt(), req, dial)
			reply := readAppReply(t, app)
			if reply[1] != 0 {
				t.Fatalf("application refused: %x", reply)
			}
			local, sender := boundUDPPort(t, reply), appSocket(t)
			for until := time.Now().Add(5 * time.Second); tc.kind == socks5.AssociationNative && !strings.Contains(logs.String(), "Native UDP carrying application datagrams"); {
				if time.Now().After(until) {
					t.Fatal("UDP echo never switched to the native path")
				}
				tick(t, sender, local, echo, 0)
			}
			// Echo once more on the verified native path, or once through the stream.
			tick(t, sender, local, echo, 1)
			conn := <-connected
			id := obfs.LogIDOf(conn)
			closing := app
			switch tc.action {
			case "application reset":
				if err := app.(*net.TCPConn).SetLinger(0); err != nil {
					t.Fatal(err)
				}
			case "broken tunnel":
				closing = conn
			}
			if err := closing.Close(); err != nil {
				t.Fatal(err)
			}
			e := awaitWSEnd(t, journal, id, "assoc_end")
			if e.Cmd != tc.kind || e.End != tc.wantEnd || e.Result != tc.wantResult {
				t.Errorf("server reported %s/%s/%s, want %s/%s/%s", e.Cmd, e.End, e.Result, tc.kind, tc.wantEnd, tc.wantResult)
			}
			if tc.kind == socks5.AssociationNative && (e.NativeUp == 0 || e.NativeDown == 0) {
				t.Errorf("no native traffic in one direction: up=%d down=%d", e.NativeUp, e.NativeDown)
			}
		})
	}
}

type wsSessionEnd struct {
	Event, Conn, Cmd, End, Result string
	NativeUp                      int    `json:"native_up"`
	NativeDown                    int    `json:"native_down"`
	Direction                     string `json:"relay_direction"`
	Op                            string `json:"relay_op"`
	Kind                          string `json:"relay_error"`
}

// The journal flushes asynchronously. Wait for this session before closing the server.
func awaitWSEnd(t *testing.T, path, id, name string) wsSessionEnd {
	t.Helper()
	for until := time.Now().Add(5 * time.Second); time.Now().Before(until); time.Sleep(10 * time.Millisecond) {
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		// A partially flushed final line will be read on the next pass.
		for line := range bytes.Lines(data[:bytes.LastIndexByte(data, '\n')+1]) {
			var event wsSessionEnd
			if err := json.Unmarshal(line, &event); err != nil {
				t.Fatal(err)
			}
			if event.Event == name && event.Conn == id {
				return event
			}
		}
	}
	t.Fatalf("no %s for %s", name, id)
	return wsSessionEnd{}
}
