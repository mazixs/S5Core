package s5client

import (
	"context"
	"encoding/binary"
	"log/slog"
	"net"
	"net/netip"
	"sync"
	"time"

	"github.com/mazixs/S5Core/internal/socks5"
	"github.com/mazixs/S5Core/pkg/nativeudp"
)

const (
	ingressNativeFlows   = 3
	ingressNativeTimeout = 900 * time.Millisecond
)

// Start the optional comparison only after finding a usable TCP path.
// Bound all further work, including TCP checks of subsequent alternates.
// Leave time for the initiating request to use its authenticated connection.
func ingressComparison(ctx context.Context, offer *checkedIngress) (context.Context, context.CancelFunc) {
	until := time.Now().Add(2*ingressNativeTimeout + ingressProbeConnect)
	if offer != nil && offer.ctx.Err() == nil {
		if d, ok := offer.ctx.Deadline(); ok && d.Before(until.Add(ingressProbeConnect)) {
			until = d.Add(-ingressProbeConnect)
		}
	}
	return context.WithDeadline(ctx, until)
}

// One association owns a single return route. Using it to test several
// source ports would measure the server's route-change throttle instead.
// Give each short-lived flow its own authenticated association, counting
// a local address and port at most once even if the kernel reuses a port.
func (p *ingressPool) nativeScore(ctx context.Context, cfg clientParams) (heard int, rejected bool) {
	if ctx.Err() != nil || udpCommandFor(cfg) != socks5.UDPNativeCommand {
		return 0, false
	}
	ctx, cancel := context.WithTimeout(ctx, ingressNativeTimeout)
	defer cancel()
	var replies [ingressNativeFlows]netip.AddrPort
	var refused [ingressNativeFlows]bool
	var wg sync.WaitGroup
	for i := range replies {
		wg.Go(func() {
			p.mu.Lock()
			paused := time.Now().Before(p.authRetryAfter)
			p.mu.Unlock()
			if paused || ctx.Err() != nil {
				return
			}
			addr, err := p.nativeProbe(ctx, cfg)
			if tunnelPhaseOf(err) == phaseAuthRejected {
				p.pauseAfterRejection()
				refused[i] = true
				cancel()
			} else if err == nil {
				replies[i] = addr
			}
		})
	}
	wg.Wait()
	paths := make(map[netip.AddrPort]bool)
	for i, addr := range replies {
		if refused[i] {
			return 0, true
		}
		if addr.IsValid() {
			paths[addr] = true
		}
	}
	slog.Info("Ingress native UDP check", "transport", cfg.effectiveTransport(),
		"index", cfg.ingressIndex, "answered", len(paths), "flows", ingressNativeFlows)
	return len(paths), false
}

// A probe carries no application request or target. Use the same socket
// control, route proof and authenticated ACK handling as a real association,
// without starting its data relay, MTU search or route recovery.
func probeNativeIngress(ctx context.Context, attempt clientParams) (netip.AddrPort, error) {
	cfg := ingressProbeConfig(attempt)
	cfg.sessionCtx, cfg.HandshakeTimeout = ctx, ingressNativeTimeout
	cfg.requestNativeExtensions = true
	c, _, err := handshakeTunnel(cfg, nativeHandoffRequest, dialFresh)
	if err != nil {
		return netip.AddrPort{}, err
	}
	defer closeIngressProbe(c)
	reply, err := readSOCKSReply(c)
	if err != nil || reply[1] != socks5Success {
		return netip.AddrPort{}, err
	}
	port := binary.BigEndian.Uint16(reply[len(reply)-2:])
	if port == 0 {
		return netip.AddrPort{}, nil
	}
	// Finish an unanswered probe with an authenticated FIN before the
	// hard deadline closes the control tunnel and looks like a reset.
	if until, ok := ctx.Deadline(); ok {
		var cancel context.CancelFunc
		ctx, cancel = context.WithDeadline(ctx, until.Add(-controlFINBudget))
		defer cancel()
		cfg.sessionCtx = ctx
	}
	n, err := cfg.dialNative(c, port)
	if err != nil {
		return netip.AddrPort{}, err
	}
	defer n.readers.Wait()
	defer n.close()
	stop := context.AfterFunc(ctx, n.close)
	defer stop()
	n.deliver = func([]byte) {}
	socket := n.current()
	if !n.listen(socket) {
		return netip.AddrPort{}, ctx.Err()
	}
	if err := n.sendProbe(nativeudp.ExtendedProbe{}); err != nil {
		return netip.AddrPort{}, err
	}
	select {
	case <-n.acked:
		return socket.LocalAddr().(*net.UDPAddr).AddrPort(), nil
	case <-n.done:
		return netip.AddrPort{}, net.ErrClosed
	case <-ctx.Done():
		return netip.AddrPort{}, ctx.Err()
	}
}
