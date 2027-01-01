package s5client

import (
	"bytes"
	"context"
	"encoding/binary"
	"net"
	"slices"
	"time"

	"github.com/mazixs/S5Core/internal/socks5"
)

// The only request we can predict exactly contains no application address.
// Normal SOCKS authentication and any local UDP source port check still run
// before the new client can claim the association.
var nativeHandoffRequest = []byte{socks5Ver, socks5.UDPNativeCommand, 0, addrIPv4, 0, 0, 0, 0, 0, 0}

func canHandoff(cfg clientParams, req []byte) bool {
	return cfg.Prewarm && cfg.sessionCtx != nil && cfg.via == nil && !cfg.IngressRotation &&
		!cfg.OptimisticConnect && cfg.requestNativeExtensions && bytes.Equal(req, nativeHandoffRequest) &&
		udpCommandFor(cfg) == socks5.UDPNativeCommand
}

// One speculative association per pool, including setup. It has no local
// socket, native probes or data until claimed. Its short lifetime is
// independent of the ordinary transport spare used by concurrent CONNECTs.
type udpHandoff struct {
	next   udpCadence
	cfg    clientParams
	source context.Context
	cancel context.CancelFunc
	stop   func() bool
	expire *time.Timer
	conn   net.Conn
	reply  []byte
}

func (h *udpHandoff) matches(cfg clientParams) bool {
	// Each pool belongs to one client with immutable credentials. Bind the
	// accepted tunnel to its identity as well as the current route and advice.
	prev := h.cfg
	return spareKey(cfg) == h.next.key && cfg.policy == prev.policy &&
		cfg.PSK == prev.PSK && cfg.NodeID == prev.NodeID && cfg.AuthMode == prev.AuthMode &&
		cfg.MemberID == prev.MemberID && cfg.MemberKey == prev.MemberKey &&
		cfg.ProxyUser == prev.ProxyUser && cfg.ProxyPass == prev.ProxyPass &&
		cfg.MTU == prev.MTU && cfg.Cipher == prev.Cipher && cfg.Format == prev.Format &&
		cfg.ServerName == prev.ServerName && cfg.WSHost == prev.WSHost &&
		cfg.MaxPadding == prev.MaxPadding && cfg.KeepaliveMin == prev.KeepaliveMin && cfg.KeepaliveMax == prev.KeepaliveMax
}

// Called with p.mu held. Never probe a different ingress or retry a
// speculative request. The actual caller goes through waitForCheck as usual.
func (p *prewarmPool) prepareUDP(ctx context.Context, cfg clientParams, next udpCadence) {
	if p.handoff != nil || !canHandoff(cfg, nativeHandoffRequest) {
		return
	}
	if pool := cfg.ingress; pool != nil {
		pool.mu.Lock()
		s := pool.state(cfg)
		now := time.Now()
		ready := s.active == cfg.ingressIndex && s.checking == nil && !s.coolingDown(now) && !now.Before(pool.authRetryAfter)
		pool.mu.Unlock()
		if !ready {
			return
		}
	}
	h := &udpHandoff{source: ctx, next: next, cfg: cfg}
	// A claim transfers cancellation from the previous association to the
	// new one. In particular, closing the old socket must not kill the new.
	h.cfg.sessionCtx, h.cancel = context.WithCancel(context.Background())
	h.cfg.noFastOpen, h.cfg.awaitUpgrade = true, true
	p.handoff = h
	h.stop = context.AfterFunc(ctx, func() { p.dropUDP(h) })
	left := next.gap + udpGapTolerance - next.at.since(p.stamp())
	h.expire = time.AfterFunc(left, func() { p.dropUDP(h) })
	go p.fillUDP(h)
}

func (p *prewarmPool) fillUDP(h *udpHandoff) {
	c, _, err := handshakeTunnel(h.cfg, nativeHandoffRequest, dialFresh)
	if err != nil {
		p.dropUDP(h)
		return
	}
	reply, err := readSOCKSReply(c)
	if err != nil || reply[1] != socks5Success || binary.BigEndian.Uint16(reply[len(reply)-2:]) == 0 ||
		c.SetDeadline(time.Time{}) != nil {
		_ = c.Close()
		p.dropUDP(h)
		return
	}
	p.mu.Lock()
	if p.handoff == h {
		h.conn, h.reply = c, reply
		p.mu.Unlock()
		return
	}
	p.mu.Unlock()
	_ = c.Close()
}

func (p *prewarmPool) dropUDP(h *udpHandoff) {
	p.mu.Lock()
	if p.handoff != h {
		p.mu.Unlock()
		return
	}
	p.handoff = nil
	p.mu.Unlock()
	h.discard()
}

func (h *udpHandoff) discard() {
	if h == nil {
		return
	}
	h.stop()
	h.expire.Stop()
	if h.conn != nil {
		finishControl(h.conn)
		_ = h.conn.Close()
	}
	h.cancel()
	h.cfg.state().minutes.prewarmWasted.Add(1)
}

// Never wait for a prediction or tell the application success for an
// unconfirmed request. A miss goes through the normal dial and reply path.
func (p *prewarmPool) takeUDP(cfg clientParams, req []byte) net.Conn {
	setup, ok := cfg.setup.(*udpSetup)
	if !ok || !canHandoff(cfg, req) || cfg.sessionCtx.Err() != nil || setup.hasLeft() {
		return nil
	}
	p.mu.Lock()
	h := p.handoff
	if h == nil || h.conn == nil || !h.matches(cfg) {
		p.mu.Unlock()
		return nil
	}
	offset := h.next.at.since(p.stamp()) - h.next.gap
	if offset < -udpGapTolerance {
		p.mu.Unlock()
		return nil
	}
	p.handoff = nil
	valid := p.on && p.ctx.Err() == nil && offset < udpGapTolerance && h.source.Err() == nil && slices.Contains(p.activeUDP[:], h.next)
	p.mu.Unlock()
	if !valid || hungUp(h.conn) {
		// The pool has detached this reservation. Its FIN can block and
		// must not spend the real request's setup budget.
		go h.discard()
		return nil
	}
	h.stop()
	h.expire.Stop()
	context.AfterFunc(cfg.sessionCtx, h.cancel)
	setup.handoffReply = h.reply
	cfg.sentRequest(h.conn)
	cfg.state().minutes.prewarmUsed.Add(1)
	return h.conn
}
