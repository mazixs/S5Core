package s5client

import (
	"testing"
	"testing/synctest"
	"time"
)

func TestActivePathRecoveryWithoutAProfile(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := startLivenessPath(t, nil, 0, nil, nil, func(p *memPath) { p.delay = 20 * time.Millisecond })
		n := l.client
		stop := make(chan struct{})
		defer close(stop)
		l.input(stop)
		l.at(time.Second)
		if !n.up.Load() || n.carry(make([]byte, n.session.MaxPayload()+1)) != byTunnel {
			t.Fatal("oversized update missed TCP")
		}
		l.path.dropUp.Store(true)
		l.at(1300 * time.Millisecond)
		if !n.hears(n.clock(time.Now())) {
			t.Fatal("switched after a short interruption")
		}
		l.at(1900 * time.Millisecond)
		if n.hears(n.clock(time.Now())) {
			t.Fatal("still sending traffic to an unheard path")
		}
		l.at(2500 * time.Millisecond)
		if n.up.Load() {
			t.Fatal("still on lost path after 1.5s")
		}
		l.at(13 * time.Second)
		if n.up.Load() {
			t.Fatal("no TCP fallback")
		}
		l.path.dropUp.Store(false)
		l.at(15100 * time.Millisecond)
		if !n.up.Load() {
			t.Fatal("active association waited over two seconds to retry UDP")
		}
	})
}
