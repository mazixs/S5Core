package s5client

import (
	"bytes"
	"errors"
	"net"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"github.com/mazixs/S5Core/internal/socks5"
	"github.com/mazixs/S5Core/pkg/nativeudp"
	"github.com/mazixs/S5Core/pkg/veil"
)

func TestOverdueFallbackAfterSlowProbeWrite(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := startLiveness(t, func(i int64) bool {
			// Native replies stop after setup. The send at 800 ms holds
			// the watcher beyond the 1,050 ms notification deadline.
			if i == 4 {
				time.Sleep(300 * time.Millisecond)
			}
			return i > 2
		})
		l.at(time.Millisecond)
		l.client.used(l.client.clock(time.Now()))
		l.at(1250 * time.Millisecond)
		if got := l.signalled(); !slices.Equal(got, []time.Duration{1100 * time.Millisecond}) {
			t.Fatalf("fallback notifications %v, want one immediately after the write", got)
		}
	})
}

func TestPathLossWarningsReportOnlyTheCurrentEpisodeWriteErrors(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		logs := captureLogs(t)
		l := startLiveness(t, nil)
		l.at(time.Millisecond)
		stop := make(chan struct{})
		defer close(stop)
		l.input(stop)
		l.at(time.Second)
		l.path.writeFailure.Store(true)
		l.at(4 * time.Second)
		if logged(logs, "Native UDP path lost") != 1 || l.client.stats.probeWriteErrors.Load() == 0 {
			t.Fatal("first write-error incident missing")
		}
		l.path.writeFailure.Store(false)
		l.at(7 * time.Second)
		if !l.client.up.Load() {
			t.Fatal("path did not recover")
		}
		l.path.dropDown.Store(true)
		l.at(10 * time.Second)
		if logged(logs, "Native UDP path lost") != 2 || logged(logs, "Native UDP path lost", "probe_write_errors=0") != 1 {
			t.Fatal("previous episode errors leaked into a new loss", logs.String())
		}
	})
}

// The liveness of the native path, in a testing/synctest bubble so that the
// assertions can be exact. The path is in memory: the client's end is a
// datagramConn, and the server's end answers every probe it receives. Jitter
// is zero, so an active association is probed every 400 ms exactly.

type memPath struct {
	server       *nativeudp.Session
	toClient     chan []byte
	errs         chan error
	closed       chan struct{}
	closeOnce    sync.Once
	dropUp       atomic.Bool
	dropDown     atomic.Bool
	writeFailure atomic.Bool
	lose         func(probe int64) bool
	onHeard      func(counter uint64) // a heard probe, with its counter
	probes       atomic.Int64
	data         atomic.Int64
	mu           sync.Mutex
	heard        []time.Duration // when a probe said the client hears the server
	bare         []time.Duration // when a probe did not
	start        time.Time
	// sizes answers like a server with the search for the limit
	// (docs/veil-spec.md, 10.7), and limit drops what is longer both ways.
	sizes             bool
	limit             int
	loseSized         func(size int) bool
	legacyLimits      bool
	loseLimitACK      func(nativeudp.ExtendedProbe) bool
	loseLimitProposal func(nativeudp.ExtendedProbe) bool
	announced         []int // the limits the probes of the path said
	// ptb has a datagram past limit answered with a PTB, which a connected
	// socket reports by failing its next call.
	ptb     bool
	tooBig  atomic.Bool
	refused atomic.Int64
	// delay holds back what reaches the client, every packet by as long, and
	// lag by as much again while it is set.
	delay time.Duration
	lag   atomic.Int64
	// proveRoute has the server prove the route first, as pkg/nativeudp does:
	// the first ordinary probe gets a challenge, and nothing is answered
	// until its echo comes. That server has the search: with sizes.
	proveRoute bool
	challenged bool
	proven     bool
	// seen gets every probe the server opens, before it answers.
	seen func(nativeudp.ExtendedProbe)
}

func (p *memPath) Write(b []byte) (int, error) {
	if p.writeFailure.Load() {
		return 0, syscall.ENOBUFS
	}
	if p.tooBig.Swap(false) {
		p.refused.Add(1)
		return 0, syscall.EMSGSIZE
	}
	if p.limit != 0 && len(b) > p.limit {
		p.tooBig.Store(p.ptb)
		return len(b), nil
	}
	if p.dropUp.Load() {
		return len(b), nil
	}
	n := len(b)
	// The server drops what it cannot open, and the sender never learns.
	if pk, err := p.server.Open(b); err == nil {
		switch pk.Kind {
		case nativeudp.KindProbe:
			probe, extended := nativeudp.ParseExtendedProbe(pk.Data)
			if p.seen != nil {
				p.seen(probe)
			}
			if p.proveRoute && !p.routeProven(probe, n) {
				break
			}
			if probe.Size != 0 {
				if p.sizes && (p.loseSized == nil || !p.loseSized(probe.Size)) {
					p.reflect(probe, extended, n)
				}
				break
			}
			if p.loseLimitProposal != nil && p.loseLimitProposal(probe) {
				return n, nil
			}
			p.mu.Lock()
			at := time.Since(p.start)
			heard := probe.Heard
			if probe.Limit != 0 {
				p.announced = append(p.announced, probe.Limit)
			}
			if heard {
				p.heard = append(p.heard, at)
			} else {
				p.bare = append(p.bare, at)
			}
			p.mu.Unlock()
			if heard && p.onHeard != nil {
				p.onHeard(pk.Counter)
			}
			if i := p.probes.Add(1); p.lose == nil || !p.lose(i) {
				if !p.sizes {
					p.answer(nativeudp.KindProbeAck, nil)
					break
				}
				if probe.Limit != 0 {
					if p.legacyLimits {
						p.server.SetLimit(probe.Limit)
					} else {
						p.server.ApplyProbeLimit(probe)
					}
				}
				p.reflect(probe, extended, n)
			}
		case nativeudp.KindData:
			p.data.Add(1)
		}
	}
	return len(b), nil
}

func TestLocalProbeWriteFailuresAreVisibleAndRecoveryKeepsWorking(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := startLiveness(t, nil)
		l.at(time.Millisecond)
		if !l.client.up.Load() {
			t.Fatal("path was not verified")
		}
		accepted := l.client.stats.probesSent.Load()
		l.path.writeFailure.Store(true)
		l.client.used(l.client.clock(time.Now()))
		l.at(2 * time.Second)
		if l.client.stats.probeWriteErrors.Load() == 0 || l.client.stats.probesSent.Load() != accepted {
			t.Fatal("local failures were hidden or counted as successful sends")
		}
		if l.client.up.Load() {
			t.Fatal("failed probes no longer mark the path unavailable")
		}
		errors := l.client.stats.probeWriteErrors.Load()
		l.path.writeFailure.Store(false)
		l.at(12 * time.Second)
		if !l.client.up.Load() || l.client.stats.probesSent.Load() <= accepted || l.client.stats.probeWriteErrors.Load() != errors {
			t.Fatal("a recovered socket did not restore the native path")
		}
	})
}

func TestNativeRecoversAfterNinetyMinutesOfInitialUDPBlock(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var current atomic.Pointer[liveness]
		var syncs atomic.Int64
		signal := func() {
			l := current.Load()
			syncs.Add(1)
			l.path.server.Resync(l.client.tellNext.Load())
			l.client.session.Resync(l.path.server.Next())
		}
		l := startLivenessPath(t, nil, 0, signal, nil, func(path *memPath) { path.dropUp.Store(true) })
		current.Store(l)
		l.at(90 * time.Minute)
		if next := l.client.session.Next(); next < 500 || next > 550 {
			t.Fatalf("initial-block probe cadence changed: next=%d", next)
		}
		if l.client.up.Load() {
			t.Fatal("blocked UDP was marked up")
		}
		l.path.dropUp.Store(false)
		l.at(90*time.Minute + nativeRetryMax + time.Second)
		if !l.client.up.Load() || syncs.Load() == 0 {
			t.Fatalf("path stayed down after initial block: syncs=%d", syncs.Load())
		}
	})
}

func TestSizeProbeEMSGSIZEIsNotAPathWriteFailure(t *testing.T) {
	psk, secret := bytes.Repeat([]byte{7}, 32), bytes.Repeat([]byte{9}, 40)
	keys, err := veil.DeriveDatagram(psk, secret, veil.Context{}, veil.RoleClient)
	if err != nil {
		t.Fatal(err)
	}
	n := newNativeClient(&failingProbeSocket{}, nativeudp.NewSession(keys), func() {})
	if err := n.sendProbe(nativeudp.ExtendedProbe{Size: 1400, Generation: 1}); !errors.Is(err, syscall.EMSGSIZE) {
		t.Fatalf("size probe error: %v", err)
	}
	if n.stats.probeWriteErrors.Load() != 0 {
		t.Fatal("MTU boundary reported as a path write error")
	}
}

type failingProbeSocket struct{}

func (*failingProbeSocket) Write([]byte) (int, error) { return 0, syscall.EMSGSIZE }
func (*failingProbeSocket) Read([]byte) (int, error)  { return 0, net.ErrClosed }
func (*failingProbeSocket) LocalAddr() net.Addr       { return memClient }
func (*failingProbeSocket) RemoteAddr() net.Addr      { return memServer }
func (*failingProbeSocket) Close() error              { return nil }

func (p *memPath) answer(kind byte, d []byte) {
	// A path that drops everything spends no counter of the server: the
	// window of the client would move past it, and nothing here resyncs.
	if p.dropDown.Load() {
		return
	}
	wire, err := p.server.Seal(nil, kind, d)
	if err != nil {
		panic(err)
	}
	p.down(wire)
}

// reflect answers a probe as a server with the search does.
func (p *memPath) reflect(probe nativeudp.ExtendedProbe, extended bool, n int) {
	if p.loseLimitACK != nil && p.loseLimitACK(probe) {
		return
	}
	if p.legacyLimits {
		probe.Generation = 0
	}
	if p.dropDown.Load() {
		return
	}
	if err := p.server.SealWriteExtendedAnswer(probe, extended, n, func(w []byte) error { p.down(bytes.Clone(w)); return nil }); err != nil {
		panic(err)
	}
}

// routeProven reports whether the route of the probes is proven, and
// challenges the first ordinary probe that comes by it.
func (p *memPath) routeProven(probe nativeudp.ExtendedProbe, n int) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	switch {
	case p.proven:
	case probe.RouteEcho && p.challenged:
		p.proven = true
	case probe.Size == 0 && !p.challenged:
		p.challenged = true
		if err := p.server.SealWriteChallenge([16]byte{}, n, func(w []byte) error { p.down(bytes.Clone(w)); return nil }); err != nil {
			panic(err)
		}
		return false
	default:
		return false
	}
	return true
}

func (p *memPath) down(wire []byte) {
	if p.limit != 0 && len(wire) > p.limit {
		return
	}
	if d := p.delay + time.Duration(p.lag.Load()); d > 0 {
		time.AfterFunc(d, func() { p.toClient <- wire })
		return
	}
	p.toClient <- wire
}

func (p *memPath) Read(b []byte) (int, error) {
	select {
	case err := <-p.errs:
		return 0, err
	case w := <-p.toClient:
		return copy(b, w), nil
	case <-p.closed:
		return 0, net.ErrClosed
	}
}

// memServer is where the probes of a memPath go, memClient where they come
// from.
var (
	memServer = &net.UDPAddr{IP: net.IPv4(192, 0, 2, 1), Port: 4000}
	memClient = &net.UDPAddr{IP: net.IPv4(192, 0, 2, 2), Port: 5000}
)

func (p *memPath) LocalAddr() net.Addr  { return memClient }
func (p *memPath) RemoteAddr() net.Addr { return memServer }

// Close is the end of the association, by the client or by the test.
func (p *memPath) Close() error {
	p.closeOnce.Do(func() { close(p.closed) })
	return nil
}

// logged counts the lines of logs that contain every one of parts.
func logged(logs *syncBuffer, parts ...string) int {
	n := 0
lines:
	for _, line := range strings.Split(logs.String(), "\n") {
		for _, part := range parts {
			if !strings.Contains(line, part) {
				continue lines
			}
		}
		n++
	}
	return n
}

type liveness struct {
	t       *testing.T
	start   time.Time
	path    *memPath
	client  *nativeClient
	signals chan time.Time
}

// startLiveness must run inside the bubble.
func startLiveness(t *testing.T, lose func(int64) bool) *liveness {
	t.Helper()
	return startLivenessWith(t, lose, 0)
}

// startLivenessWith draws every probe interval at the given point of its
// jitter range.
func startLivenessWith(t *testing.T, lose func(int64) bool, jitter float64) *liveness {
	t.Helper()
	return startLivenessSignalling(t, lose, jitter, nil)
}

// startLivenessSignalling tells the server through signal, or through the
// signals channel when signal is nil.
func startLivenessSignalling(t *testing.T, lose func(int64) bool, jitter float64, signal func()) *liveness {
	t.Helper()
	return startLivenessOn(t, lose, jitter, signal, nil)
}

// startLivenessOn lets onHeard see the heard probes from the first.
func startLivenessOn(t *testing.T, lose func(int64) bool, jitter float64, signal func(), onHeard func(uint64)) *liveness {
	t.Helper()
	return startLivenessPath(t, lose, jitter, signal, onHeard, nil)
}

// startLivenessPath lets setup change the path before the first probe.
func startLivenessPath(t *testing.T, lose func(int64) bool, jitter float64, signal func(), onHeard func(uint64), setup func(*memPath)) *liveness {
	t.Helper()
	l := newLiveness(t, lose, jitter, signal, onHeard, setup)
	go l.client.run(func([]byte) {})
	return l
}

// newLiveness is startLivenessPath without the start of the client.
func newLiveness(t *testing.T, lose func(int64) bool, jitter float64, signal func(), onHeard func(uint64), setup func(*memPath)) *liveness {
	t.Helper()
	psk, secret := bytes.Repeat([]byte{7}, 32), bytes.Repeat([]byte{9}, 40)
	ck, err := veil.DeriveDatagram(psk, secret, veil.Context{}, veil.RoleClient)
	if err != nil {
		t.Fatal(err)
	}
	sk, err := veil.DeriveDatagram(psk, secret, veil.Context{}, veil.RoleServer)
	if err != nil {
		t.Fatal(err)
	}
	p := &memPath{server: nativeudp.NewSession(sk), toClient: make(chan []byte, 4096), errs: make(chan error, 16), closed: make(chan struct{}), lose: lose, onHeard: onHeard, start: time.Now()}
	if setup != nil {
		setup(p)
	}
	l := &liveness{t: t, start: p.start, path: p, signals: make(chan time.Time, 64)}
	if signal == nil {
		signal = func() { l.signals <- time.Now() }
	}
	l.client = newNativeClient(p, nativeudp.NewSession(ck), signal)
	l.client.jitter = func() float64 { return jitter }
	t.Cleanup(func() { _ = p.Close(); synctest.Wait() })
	return l
}

// at sleeps until the given offset from the start of the association.
func (l *liveness) at(d time.Duration) {
	time.Sleep(time.Until(l.start.Add(d)))
	synctest.Wait()
}

// stream has the server send state every 10 ms, as a game server does to a
// client that only listens, until stop is closed.
func (l *liveness) stream(stop <-chan struct{}) {
	go func() {
		for {
			select {
			case <-stop:
				return
			case <-time.After(10 * time.Millisecond):
				l.path.answer(nativeudp.KindData, []byte("state"))
			}
		}
	}()
}

// input has the application send a datagram every 10 ms until stop is closed.
func (l *liveness) input(stop <-chan struct{}) {
	go func() {
		for {
			select {
			case <-stop:
				return
			case <-time.After(10 * time.Millisecond):
				l.client.carry([]byte("input"))
			}
		}
	}()
}

func (l *liveness) signalled() []time.Duration {
	var at []time.Duration
	for {
		select {
		case s := <-l.signals:
			at = append(at, s.Sub(l.start))
		default:
			return at
		}
	}
}

// Probes at 0.4 and 0.8 s are answered; the break at 1.0 s loses the ones at
// 1.2, 1.6 and 2.0 s, and at 2.4 s three are unanswered, the first of them
// 1.2 s ago. The server is told then and again with the first retry, which
// finds the break healed and verifies the path. Where the server's datagrams
// stop, it is told at 2.0 s as well: the client has not heard it for a
// second, and the answers go by TCP from there rather than from the verdict.
func TestThePathIsDownExactlyThreeProbesAfterItBreaks(t *testing.T) {
	told := map[string][]time.Duration{
		"server to client": {2 * time.Second, 2400 * time.Millisecond},
		"client to server": {2400 * time.Millisecond},
	}
	for _, direction := range []string{"server to client", "client to server"} {
		t.Run(direction, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				l := startLiveness(t, nil)
				stop := make(chan struct{})
				defer close(stop)
				l.stream(stop)
				cut := &l.path.dropDown
				if direction == "client to server" {
					cut = &l.path.dropUp
				}
				l.at(time.Second)
				if !l.client.up.Load() {
					t.Fatal("the path was not verified")
				}
				cut.Store(true)
				l.at(2400*time.Millisecond - time.Nanosecond)
				if !l.client.up.Load() {
					t.Fatal("down before the third unanswered probe")
				}
				l.at(2400 * time.Millisecond)
				if got := l.signalled(); !slices.Equal(got, told[direction]) {
					t.Fatalf("the server was told at %v, want %v", got, told[direction])
				}
				if l.client.up.Load() {
					t.Fatal("the path is still up")
				}
				if l.client.carry([]byte("input")) == byNative {
					t.Fatal("a datagram went native on a path that is down")
				}
				// The retry after the break is at 3.4 s.
				cut.Store(false)
				l.at(3400*time.Millisecond - time.Nanosecond)
				if l.client.up.Load() {
					t.Fatal("up before the retry")
				}
				l.at(3400 * time.Millisecond)
				if !l.client.up.Load() {
					t.Fatal("the retry did not verify the path")
				}
				if got := l.signalled(); len(got) != 1 || got[0] != 3400*time.Millisecond {
					t.Fatalf("the server was told at %v, want once more at 3.4s", got)
				}
			})
		})
	}
}

// A native datagram sent just before the loss can reach the server after the
// signal and turn its answers back to native, and an application that only
// listens then hears nothing until the path is verified again. So every retry
// of a lost path tells the server again: with the verdict at 2.4 s, with the
// retries at 3.4, 5.4, 9.4 and 17.4 s, and with the one at 27.4 s that finds
// the path healed. The first signal is at 2.0 s, a second after the server
// was last heard. From there on the path is up and the server is told
// nothing.
func TestEveryRetryOfALostPathTellsTheServer(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := startLiveness(t, nil)
		stop := make(chan struct{})
		defer close(stop)
		l.stream(stop)
		l.at(time.Second)
		l.path.dropDown.Store(true)
		l.at(20 * time.Second)
		l.path.dropDown.Store(false)
		l.at(27400*time.Millisecond - time.Nanosecond)
		if l.client.up.Load() {
			t.Fatal("up before the retry")
		}
		l.at(27400 * time.Millisecond)
		if !l.client.up.Load() {
			t.Fatal("the retry did not verify the path")
		}
		l.at(time.Minute)
		want := []time.Duration{2 * time.Second, 2400 * time.Millisecond, 3400 * time.Millisecond, 5400 * time.Millisecond,
			9400 * time.Millisecond, 17400 * time.Millisecond, 27400 * time.Millisecond}
		if got := l.signalled(); !slices.Equal(got, want) {
			t.Fatalf("the server was told at %v, want %v", got, want)
		}
	})
}

// A path whose probes are never answered, as behind a front on another host,
// meets the rule of a lost path at 7 s: the probes at 0, 1 and 3 s are
// unanswered, the first of them 7 s ago. The client says so once, naming
// where the probes go. Counter-sync repeats at the existing retry cadence,
// so an initial long block cannot permanently exhaust the server window.
func TestAPathThatNeverAnswersIsReportedOnce(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		logs := captureLogs(t)
		l := startLiveness(t, func(int64) bool { return true })
		line := []string{`msg="Native UDP not answering; association using 0x83"`, "addr=" + memServer.String()}
		l.at(7*time.Second - time.Nanosecond)
		if n := logged(logs, line...); n != 0 {
			t.Fatalf("reported before the rule was met:\n%s", logs)
		}
		l.at(7 * time.Second)
		if n := logged(logs, line...); n != 1 {
			t.Fatalf("%d reports at 7 s, want 1:\n%s", n, logs)
		}
		l.at(time.Minute)
		if n := logged(logs, line...); n != 1 {
			t.Fatalf("%d reports in a minute, want 1:\n%s", n, logs)
		}
		want := []time.Duration{7 * time.Second, 15 * time.Second, 25 * time.Second, 35 * time.Second, 45 * time.Second, 55 * time.Second}
		if got := l.signalled(); !slices.Equal(got, want) {
			t.Fatalf("counter-sync at %v, want %v", got, want)
		}
	})
}

// A path that was verified is not reported as never answering: not when its
// first two probes are lost and the third, at 3 s, is answered, and not when
// it is lost later, where the warning says so and its retries meet the rule
// again at 9.4 s.
func TestAVerifiedPathIsNotReportedAsNeverAnswering(t *testing.T) {
	for name, lose := range map[string]func(int64) bool{
		"verified by the third probe": func(i int64) bool { return i <= 2 },
		"lost after it was verified":  nil,
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				logs := captureLogs(t)
				l := startLiveness(t, lose)
				stop := make(chan struct{})
				defer close(stop)
				l.stream(stop)
				if lose == nil {
					l.at(time.Second)
					l.path.dropDown.Store(true)
				}
				l.at(30 * time.Second)
				if n := logged(logs, "Native UDP not answering"); n != 0 {
					t.Fatalf("a verified path was reported as never answering:\n%s", logs)
				}
				if lost := logged(logs, "Native UDP path lost"); (lose == nil) != (lost == 1) {
					t.Fatalf("%d losses logged:\n%s", lost, logs)
				}
			})
		})
	}
}

// The same break under the application's own traffic, with probes every
// 500 ms. The probes at 1.5 and 2.0 s are lost, and the second of them is
// overdue at 2.25 s: from there every datagram finds the client deaf and
// pokes the watcher, and a poke probes 400 ms after the last probe, before
// the timer would. The poke at 2.4 s sends the third, and the one at 2.8 s
// finds three unanswered. The rule was checked only when the timer fired,
// and under traffic it never did. The first of those datagrams, at 2.25 s,
// tells the server too: its answers go by TCP from the moment the client
// stops hearing it, as its own datagrams do. It used to be 2.1 s, a second
// after the last packet, which one lost answer reaches as well (finding F3
// of docs/reports/v2.3-rc1-audit-2026-09-26.md).
func TestAPathThatBreaksUnderTrafficIsDown(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := startLivenessWith(t, nil, 0.5)
		stop := make(chan struct{})
		defer close(stop)
		l.stream(stop)
		l.input(stop)
		l.at(1100 * time.Millisecond)
		l.path.dropDown.Store(true)
		l.at(2800*time.Millisecond - time.Nanosecond)
		if !l.client.up.Load() {
			t.Fatal("down before the third unanswered probe")
		}
		l.at(2800 * time.Millisecond)
		if got, want := l.signalled(), []time.Duration{2250 * time.Millisecond, 2800 * time.Millisecond}; !slices.Equal(got, want) {
			t.Fatalf("the server was told at %v, want %v", got, want)
		}
		// The retry probe went with the verdict, and the next is 1 s later.
		l.at(3 * time.Second)
		l.path.dropDown.Store(false)
		l.at(3800*time.Millisecond - time.Nanosecond)
		if l.client.up.Load() {
			t.Fatal("up before the retry")
		}
		l.at(3800 * time.Millisecond)
		if !l.client.up.Load() || l.client.carry([]byte("input")) != byNative {
			t.Fatal("the retry did not bring native back")
		}
	})
}

// Two probes lost out of every three, on an active association for a minute:
// never three in a row, so never down. The first two are lost before the path
// is verified (at 0 and 1 s), the third verifies it at 3 s and is followed at
// once by the probe that says the client hears the server, and from there a
// probe goes every 400 ms: 4 + 142 by the end of the minute.
func TestLostProbesAreNotALostPath(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := startLiveness(t, func(i int64) bool { return i%3 != 0 })
		stop := make(chan struct{})
		defer close(stop)
		l.stream(stop)
		l.at(time.Minute)
		if got := l.signalled(); len(got) != 0 {
			t.Fatalf("down at %v", got)
		}
		if !l.client.up.Load() {
			t.Fatal("the path is not up")
		}
		if n := l.path.probes.Load(); n != 146 {
			t.Fatalf("%d probes in a minute of traffic, want 146", n)
		}
	})
}

// srtt takes no round trip the latency recorder would not. On a path of
// 300 ms, traffic at 10 s probes at once, and that probe is answered 1 s
// late: the answer to the probe at 10.4 s comes while both are out, and the
// late one comes at 11.3 s, while the probe at 11.2 s is out alone. Taken for
// that one's, 100 ms would have cut 2 x srtt from 600 ms to 550 ms, the wait
// set when the probe at 12 s is the second unanswered.
func TestALateAnswerDoesNotShortenTheWaitForTheNext(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := startLivenessPath(t, nil, 0, nil, nil, func(p *memPath) { p.delay = 300 * time.Millisecond })
		l.at(10 * time.Second)
		l.path.lag.Store(int64(time.Second))
		l.client.used(l.client.clock(time.Now()))
		l.at(10*time.Second + time.Millisecond)
		l.path.lag.Store(0)
		l.at(11550 * time.Millisecond)
		l.path.dropDown.Store(true)
		l.at(12*time.Second + time.Millisecond)
		if got, want := l.client.deafAt.Load(), l.client.clock(l.start.Add(12600*time.Millisecond)); got != want {
			t.Fatalf("overdue at %v, want 12.6s", time.Duration(got-1))
		}
	})
}

// srtt still follows a round trip that grows while the window stays open:
// a lone answer that lengthens it is taken. Every tenth probe is lost, so an
// answer comes while two are out every 4 s; the path goes from 100 to 300 ms
// at 20 s, and at 40 s the wait set when the second probe is unanswered is
// no shorter than the round trip. With the window closed to srtt it stayed
// at 100 ms, and the wait at 250.
func TestSrttFollowsALongerRoundTripWhileTheWindowIsOpen(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := startLivenessPath(t, func(i int64) bool { return i%10 == 0 }, 0, nil, nil, func(p *memPath) {
			p.delay = 100 * time.Millisecond
		})
		stop := make(chan struct{})
		defer close(stop)
		l.input(stop)
		l.at(20 * time.Second)
		l.path.lag.Store(int64(200 * time.Millisecond))
		l.at(40 * time.Second)
		l.path.dropDown.Store(true)
		l.at(41100 * time.Millisecond)
		if wait := l.waitAfter(40 * time.Second); wait < 300*time.Millisecond {
			t.Fatalf("the second unanswered probe is overdue after %v on a path of 300 ms", wait)
		}
	})
}

// waitAfter is how long after it went out the second probe after from is
// overdue: from is when the path stopped answering.
func (l *liveness) waitAfter(from time.Duration) time.Duration {
	l.t.Helper()
	l.path.mu.Lock()
	var after []time.Duration
	for _, at := range slices.Concat(l.path.heard, l.path.bare) {
		if at > from {
			after = append(after, at)
		}
	}
	l.path.mu.Unlock()
	slices.Sort(after)
	if len(after) < 2 {
		l.t.Fatalf("probes after %v: %v", from, after)
	}
	return time.Duration(l.client.deafAt.Load() - l.client.clock(l.start.Add(after[1])))
}

// The client tells the answer to its echo by generation 0, so every other
// probe of the path has a later one, from the first, which goes before any
// answer says whether the server reads generations.
func TestEveryProbeButTheEchoHasAGeneration(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var mu sync.Mutex
		var probes []nativeudp.ExtendedProbe
		l := startLivenessPath(t, nil, 0, nil, nil, func(p *memPath) {
			p.sizes, p.proveRoute, p.delay = true, true, 20*time.Millisecond
			p.seen = func(probe nativeudp.ExtendedProbe) {
				mu.Lock()
				defer mu.Unlock()
				probes = append(probes, probe)
			}
		})
		stop := make(chan struct{})
		defer close(stop)
		l.input(stop)
		l.at(5 * time.Second)
		mu.Lock()
		defer mu.Unlock()
		if len(probes) == 0 || probes[0].RouteEcho || probes[0].Size != 0 || probes[0].Generation == 0 {
			t.Fatalf("the first probe was %+v", probes)
		}
		echoes := 0
		for i, probe := range probes {
			switch {
			case probe.Size != 0:
			case probe.RouteEcho:
				echoes++
				if probe.Generation != 0 {
					t.Fatalf("the echo has generation %d", probe.Generation)
				}
			case probe.Generation == 0:
				t.Fatalf("probe %d of the path has no generation: %+v", i, probe)
			}
		}
		if echoes != 1 {
			t.Fatalf("%d echoes", echoes)
		}
	})
}

// An idle association sends one probe every 10 s for the NAT and nothing
// else, past the one that follows the first answer and brings the server's
// answers native.
func TestAnIdleAssociationOnlyKeepsTheNATOpen(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := startLiveness(t, nil)
		l.at(35 * time.Second)
		if n := l.path.probes.Load(); n != 5 {
			t.Fatalf("%d probes in 35 s of idle, want 5 (two at 0, then 10, 20 and 30 s)", n)
		}
		if got := l.signalled(); len(got) != 0 {
			t.Fatalf("an idle association told the server at %v", got)
		}
		if !l.client.up.Load() {
			t.Fatal("the path is not up")
		}
	})
}

// The first datagram after a pause probes at once. The watcher had the idle
// keepalive due at 10 s, and a path that broke under the traffic that
// followed went unnoticed until then.
func TestTrafficAfterAPauseIsProbedAtOnce(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := startLiveness(t, nil)
		l.at(5 * time.Second)
		stop := make(chan struct{})
		defer close(stop)
		l.stream(stop)
		// The stream's first datagram lands at 5.01 s and is probed at once;
		// the break at 5.1 s loses the probes at 5.41, 5.81 and 6.21 s. The
		// second of them is overdue at 6.06 s, and at 6.1 s the server was
		// last heard a second ago: the watcher wakes then to tell it, and
		// the verdict at 6.61 s tells it again.
		l.at(5100 * time.Millisecond)
		l.path.dropDown.Store(true)
		l.at(6610 * time.Millisecond)
		if got, want := l.signalled(), []time.Duration{6100 * time.Millisecond, 6610 * time.Millisecond}; !slices.Equal(got, want) {
			t.Fatalf("the server was told at %v, want %v", got, want)
		}
	})
}

// A flow that speaks every 1.5 s stays native: while it is active the probes
// keep the path fresh between its datagrams.
func TestASparseFlowIsCarriedNatively(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := startLiveness(t, nil)
		for i := 0; i < 6; i++ {
			l.at(100*time.Millisecond + time.Duration(i)*1500*time.Millisecond)
			if l.client.carry([]byte("input")) != byNative {
				t.Fatalf("datagram %d went by 0x83", i)
			}
		}
		synctest.Wait()
		if n := l.path.data.Load(); n != 6 {
			t.Fatalf("%d datagrams reached the server natively, want 6", n)
		}
	})
}

// An ICMP error on the socket, or several in a row, does not stop the reader,
// and with it the probes.
func TestAnErrorOnTheSocketIsNotTheEndOfIt(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := startLiveness(t, func(i int64) bool { return i == 1 })
		for i := 0; i < 5; i++ {
			l.path.errs <- &net.OpError{Op: "read", Net: "udp", Err: syscall.ECONNREFUSED}
		}
		l.at(time.Second)
		if !l.client.up.Load() {
			t.Fatal("the retry at 1 s was not heard after the errors")
		}
	})
}

// A probe says the client hears the server only while it does: the server
// takes the answers back to native on it, and a probe of a path the client
// no longer hears arrives right after the signal that took them off. The
// probe at 0 s verifies the path and is followed at once by one that hears;
// those at 0.4-1.6 s hear the stream, which stops at 1.0 s; from 2.0 s the
// client has not heard the server for a second. The retry at 3.4 s finds the
// break healed and is followed at once by one that hears.
func TestAProbeSaysWhenTheClientHearsTheServer(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := startLiveness(t, nil)
		stop := make(chan struct{})
		defer close(stop)
		l.stream(stop)
		l.at(time.Second)
		l.path.dropDown.Store(true)
		l.at(3 * time.Second)
		l.path.dropDown.Store(false)
		l.at(3400 * time.Millisecond)
		ms := func(v ...int) []time.Duration {
			d := make([]time.Duration, len(v))
			for i, m := range v {
				d[i] = time.Duration(m) * time.Millisecond
			}
			return d
		}
		l.path.mu.Lock()
		heard, bare := slices.Clone(l.path.heard), slices.Clone(l.path.bare)
		l.path.mu.Unlock()
		if want := ms(0, 400, 800, 1200, 1600, 3400); !slices.Equal(heard, want) {
			t.Fatalf("probes that hear at %v, want %v", heard, want)
		}
		if want := ms(0, 2000, 2400, 3400); !slices.Equal(bare, want) {
			t.Fatalf("bare probes at %v, want %v", bare, want)
		}
	})
}

// A datagram too big for native is dropped and says nothing to the server:
// the path is fine, and the answers stay where they are.
func TestADatagramTooBigForNativeTellsTheServerNothing(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := startLiveness(t, nil)
		stop := make(chan struct{})
		defer close(stop)
		l.stream(stop)
		l.at(100 * time.Millisecond)
		if got := l.client.carry(make([]byte, l.client.session.MaxPayload()+1)); got != dropped {
			t.Fatalf("a datagram too big for native was carried (%d)", got)
		}
		if l.client.carry([]byte("input")) != byNative {
			t.Fatal("the next datagram did not go native")
		}
		l.at(time.Second)
		if got := l.signalled(); len(got) != 0 {
			t.Fatalf("the server was told at %v", got)
		}
	})
}

// stuckWriter is a tunnel behind a full send buffer: every write waits until
// release is closed.
type stuckWriter struct {
	release chan struct{}
	tries   atomic.Int32
}

func (w *stuckWriter) Write(b []byte) (int, error) {
	w.tries.Add(1)
	<-w.release
	return len(b), nil
}

// A signal the tunnel cannot take, as behind a full send buffer, does not hold
// the probes: the path breaks at 1.0 s, the signal at 2.0 s never gets
// written, and the retry at 3.4 s still finds the break healed. The watcher
// used to write the signal itself and stopped there until the stream drained
// (finding 5 of the third review).
func TestAStuckSignalDoesNotStopTheProbes(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		stuck := &stuckWriter{release: make(chan struct{})}
		var writer atomic.Pointer[socks5.TunnelWriter]
		l := startLivenessSignalling(t, nil, 0, func() { writer.Load().Control() })
		w := socks5.NewTunnelWriter(stuck, l.client.signalFrame, nil)
		writer.Store(w)
		go func() { _ = w.Run() }()
		t.Cleanup(func() { w.Stop(); close(stuck.release) })
		tries := &stuck.tries
		stop := make(chan struct{})
		defer close(stop)
		l.stream(stop)
		l.at(time.Second)
		l.path.dropDown.Store(true)
		l.at(3 * time.Second)
		if l.client.up.Load() {
			t.Fatal("the path is still up")
		}
		l.path.dropDown.Store(false)
		l.at(3400 * time.Millisecond)
		if !l.client.up.Load() {
			t.Fatal("the retry did not verify the path while a signal was stuck")
		}
		if n := tries.Load(); n != 1 {
			t.Fatalf("%d signals were written, want the one that is stuck", n)
		}
	})
}
