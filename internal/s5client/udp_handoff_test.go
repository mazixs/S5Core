package s5client

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"net"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/mazixs/S5Core/internal/socks5"
	"github.com/mazixs/S5Core/pkg/obfs"
)

// A pipelined 0x84 costs one RTT even on a connected transport. The server
// sees the zero address only, and no data while waiting for the replacement.
func handoffServer(t *testing.T, cfg clientParams, status byte) func(net.Conn) {
	return func(raw net.Conn) {
		c, err := newObfsConnForTest(raw, cfg)
		if err != nil {
			t.Error(err)
			return
		}
		defer c.Close()
		var request [13]byte
		if _, err := io.ReadFull(c, request[:]); err != nil ||
			request != [13]byte{5, 1, 0, 5, 0x84, 0, 1} {
			t.Errorf("unexpected greeting or request %x: %v", request, err)
			return
		}
		time.Sleep(prewarmRTT)
		reply := append([]byte{5, 0}, udpTunnelReply...)
		reply[3] = status
		if _, err := c.Write(reply); err != nil {
			return
		}
		if n, _ := c.Read(request[:]); n != 0 {
			t.Errorf("unsolicited application data %x", request[:n])
		}
	}
}

func TestNativeUDPHandoffWithMixedTraffic(t *testing.T) {
	for _, scenario := range []string{"active", "idle", "one way", "irregular", "stopped", "expired", "refused", "canceled", "silent server"} {
		t.Run(scenario, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				server := newCountingServer(t)
				cfg := prewarmParams(true)
				cfg.instance = new(clientState)
				cfg.UDPNative, cfg.requestNativeExtensions = true, true
				source, cancel := context.WithCancel(context.Background())
				defer cancel()
				cfg.sessionCtx = source
				p := &cfg.state().spares
				stop := startPool(t, p, cfg)
				var stats *assocStats
				for i := range 3 {
					tunnel(t, p, cfg)
					stats = new(assocStats)
					defer p.observeUDP(cfg, stats, true)()
					if scenario != "idle" {
						stats.sent.Add(60)
						stats.received.Add(60)
					}
					if i < 2 {
						time.Sleep(13 * time.Second)
						// A short, unrelated exchange breaks the cadence of
						// raw opens, but not that of the active associations.
						quiet := new(assocStats)
						quiet.sent.Add(1)
						quiet.received.Add(1)
						defer p.observeUDP(cfg, quiet, true)()
						time.Sleep(47*time.Second - prewarmRTT)
						if i == 0 && scenario == "irregular" {
							time.Sleep(7 * time.Second)
						}
					}
				}
				prediction := time.Now().Add(time.Minute)
				time.Sleep(57 * time.Second)
				if got := server.count(); got != 3 {
					t.Fatalf("premature preparation: %d dials", got)
				}
				if scenario != "idle" {
					stats.sent.Add(30)
					if scenario != "one way" {
						stats.received.Add(30)
					}
				}
				if scenario == "active" {
					tunnel(t, p, cfg)
					tunnel(t, p, cfg)
					spareOf(t, p)
				}
				var status byte
				if scenario == "refused" {
					status = replyNotAllowed
				}
				if scenario != "silent server" {
					server.setServe(handoffServer(t, cfg, status))
				}
				before := server.count()
				time.Sleep(time.Until(prediction))
				synctest.Wait()
				switch scenario {
				case "idle", "one way", "irregular":
					if got := server.count(); got != before {
						t.Fatalf("unnecessary preparation: %d dials", got-before)
					}
					return
				case "canceled":
					cancel()
				case "stopped":
					stop()
				case "active":
					server.setServe(drain)
					if _, spare := tunnel(t, p, cfg); !spare {
						t.Fatal("CONNECT lost its ordinary transport spare")
					}
					setup := new(udpSetup)
					cfg.setup, cfg.requestSent = setup, setup.attach
					ctx, finish := context.WithCancel(context.Background())
					defer finish()
					cfg.sessionCtx = ctx
					assertHandoffIsolation(t, cfg)
					start := time.Now()
					c, _, err := dialAttempt(cfg, nativeHandoffRequest)
					elapsed := time.Since(start)
					if err != nil {
						t.Fatal(err)
					}
					defer c.Close()
					cancel()
					time.Sleep(2 * time.Second)
					synctest.Wait()
					if elapsed != 0 || !bytes.Equal(setup.handoffReply, udpTunnelReply) || setup.conn != c {
						t.Fatalf("handoff reply %x in %v", setup.handoffReply, elapsed)
					}
					if isClosed(server.dials[before]) || p.handoff != nil || cfg.state().minutes.prewarmUsed.Load() != 1 {
						t.Fatal("the old association still owns the replacement or it is available twice")
					}
					return
				}
				synctest.Wait()
				if scenario == "stopped" || scenario == "canceled" || scenario == "refused" {
					if p.handoff != nil {
						t.Fatal("retained a canceled or rejected association")
					}
				}
				time.Sleep(3 * time.Minute)
				synctest.Wait()
				if server.count() != before+1 || !isClosed(server.dials[before]) || p.handoff != nil ||
					cfg.state().minutes.prewarmWasted.Load() != 1 {
					t.Fatal("an unused prediction was repeated, leaked, or not counted once")
				}
				if scenario == "expired" || scenario == "refused" || scenario == "silent server" {
					server.setServe(handoffServer(t, cfg, 0))
					setup := new(udpSetup)
					cfg.setup, cfg.requestSent = setup, setup.attach
					start := time.Now()
					c, _, err := dialAttempt(cfg, nativeHandoffRequest)
					if err != nil {
						t.Fatal(err)
					}
					defer c.Close()
					reply, err := readSOCKSReply(c)
					if err != nil || !bytes.Equal(reply, udpTunnelReply) || setup.handoffReply != nil ||
						time.Since(start) != 2*prewarmRTT {
						t.Fatalf("ordinary setup after a miss: reply %x in %v, %v", reply, time.Since(start), err)
					}
				}
			})
		})
	}
}

func assertHandoffIsolation(t *testing.T, cfg clientParams) {
	t.Helper()
	p := &cfg.state().spares
	for _, change := range []func(*clientParams){
		func(c *clientParams) { c.ServerAddr = "198.51.100.2:1443" },
		func(c *clientParams) { c.PSK += "x" },
		func(c *clientParams) { c.MemberKey = "another key" },
		func(c *clientParams) { c.ProxyPass = "another password" },
		func(c *clientParams) { c.KeepaliveMin = time.Second },
		func(c *clientParams) { c.IngressRotation = true },
		func(c *clientParams) { c.OptimisticConnect = true },
		func(c *clientParams) { c.Prewarm = false },
		func(c *clientParams) { c.UDPNative = false },
	} {
		other := cfg
		change(&other)
		if p.takeUDP(other, nativeHandoffRequest) != nil {
			t.Fatal("a different configuration claimed the association")
		}
	}
	if p.takeUDP(cfg, []byte{5, 0x84, 0, 1, 127, 0, 0, 1, 1, 2}) != nil ||
		p.takeUDP(cfg, []byte{5, 0x83, 0, 1, 0, 0, 0, 0, 0, 0}) != nil {
		t.Fatal("a different request claimed the association")
	}
}

func readyNativeHandoff(t *testing.T, cfg clientParams) (clientParams, context.CancelFunc) {
	t.Helper()
	cfg.instance = new(clientState)
	cfg.Prewarm, cfg.OptimisticConnect, cfg.requestNativeExtensions = true, false, true
	p := &cfg.state().spares
	p.start(t.Context(), cfg)
	t.Cleanup(p.stop)
	source, cancel := context.WithCancel(t.Context())
	t.Cleanup(cancel)
	cfg.sessionCtx = t.Context()
	p.mu.Lock()
	next := udpCadence{key: spareKey(cfg), at: p.stamp(), gap: time.Minute}
	p.activeUDP = next
	p.prepareUDP(source, cfg, next)
	p.mu.Unlock()
	for until := time.Now().Add(5 * time.Second); ; time.Sleep(time.Millisecond) {
		p.mu.Lock()
		ready := p.handoff != nil && p.handoff.conn != nil
		p.mu.Unlock()
		if ready {
			break
		}
		if time.Now().After(until) {
			t.Fatal("no accepted association")
		}
	}
	p.now = func() time.Time { return next.at.wall.Add(next.gap) }
	return cfg, cancel
}

func TestUnusedNativeUDPHandoffEndsCleanly(t *testing.T) {
	params, journal := wssClosureFixture(t)
	cfg, cancel := readyNativeHandoff(t, params)
	p := &cfg.state().spares
	p.mu.Lock()
	id := obfs.LogIDOf(p.handoff.conn)
	p.mu.Unlock()
	cancel()
	e := awaitWSEnd(t, journal, id, "assoc_end")
	if e.Cmd != socks5.AssociationNative || e.End != socks5.EndedByClient || e.Result != socks5.ResultOK ||
		e.NativeUp != 0 || e.NativeDown != 0 {
		t.Fatalf("unused association %+v", e)
	}
}

func TestNativeUDPHandoffWaitsForLocalAuthenticationAndDeliversFirstEcho(t *testing.T) {
	t.Run("obfs", func(t *testing.T) {
		addr, server := startTunnelServer(t, true)
		checkLocalHandoff(t, nativeParams(addr, server.ObfsPSK))
	})
	t.Run("wss", func(t *testing.T) {
		cfg, _ := wssClosureFixture(t)
		checkLocalHandoff(t, cfg)
	})
}

func checkLocalHandoff(t *testing.T, params clientParams) {
	t.Helper()
	logs := captureLogs(t)
	cfg, cancel := readyNativeHandoff(t, params)
	cfg.LocalAuth = func(user, pass string) bool { return user == "a" && pass == "b" }
	owner, origin := appSocket(t), udpEcho(t)
	associate := func(password byte, port uint16) (net.Conn, chan struct{}) {
		app, client := tcpPair(t)
		done := make(chan struct{})
		go func() {
			defer close(done)
			handleClient(client, cfg, nil)
		}()
		_ = app.SetDeadline(time.Now().Add(3 * time.Second))
		exchange := func(request []byte, want [2]byte) {
			t.Helper()
			if _, err := app.Write(request); err != nil {
				t.Fatal(err)
			}
			var reply [2]byte
			if _, err := io.ReadFull(app, reply[:]); err != nil || reply != want {
				t.Fatalf("auth reply %x, want %x: %v", reply, want, err)
			}
		}
		exchange([]byte{5, 1, 2}, [2]byte{5, 2})
		// A refused client must not leave a pipelined ASSOCIATE unread.
		// Windows may reset the stream before the refusal reaches the peer.
		if password != 'b' {
			exchange([]byte{1, 1, 'a', 1, password}, [2]byte{1, 1})
			return app, done
		}
		exchange([]byte{1, 1, 'a', 1, password}, [2]byte{1, 0})
		req := []byte{5, 3, 0, 1, 127, 0, 0, 1}
		if _, err := app.Write(binary.BigEndian.AppendUint16(req, port)); err != nil {
			t.Fatal(err)
		}
		return app, done
	}
	port := owner.LocalAddr().(*net.UDPAddr).AddrPort().Port()
	rejected, first := associate('x', port)
	_ = rejected.Close()
	waitHandler(t, first)
	unknown, second := associate('b', 0)
	if reply := readAppReply(t, unknown); reply[1] != replyNotAllowed {
		t.Fatalf("unknown source port accepted: %x", reply)
	}
	_ = unknown.Close()
	waitHandler(t, second)
	app, done := associate('b', port)
	defer app.Close()
	reply := readAppReply(t, app)
	if reply[1] != 0 {
		t.Fatalf("refused association: %x", reply)
	}
	cancel()
	for i := range 5 {
		tick(t, owner, boundUDPPort(t, reply), origin, i)
	}
	_ = app.Close()
	waitHandler(t, done)
	closed := linesOf(logs.String(), "UDP Tunnel closed")
	if len(closed) != 1 {
		t.Fatalf("expected one local association, got %d", len(closed))
	}
	wantFields(t, closed[0], "sent=5", "received=5", "udp_handoff=true", "transport_spare=false")
	if !strings.Contains(closed[0], "setup_ms=") {
		t.Fatal("association lacks a setup measurement")
	}
}
