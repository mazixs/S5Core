package ws

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"net/http/httptrace"
	"sync/atomic"

	"github.com/mazixs/S5Core/internal/utls"
	utlslib "github.com/refraction-networking/utls"
)

type dialStage uint32

const (
	stageUnknown dialStage = iota
	stageDNS
	stageTCP
	stageTLS
	stageVerify
	stageUpgrade
)

type stageError struct {
	stage dialStage
	err   error
}

func (e *stageError) Error() string { return e.err.Error() }
func (e *stageError) Unwrap() error { return e.err }

type verificationError struct{ error }

func (e *verificationError) Unwrap() error { return e.error }

func verificationFailure(err error) error {
	if err == nil {
		return nil
	}
	return &verificationError{err}
}

// DialFailureStage returns the observed stage of a WebSocket setup failure.
// An empty result means no stage could be established. The stage describes
// local progress; it does not identify a network device or a remote cause.
func DialFailureStage(err error) string {
	if e, ok := errors.AsType[*stageError](err); ok {
		return [...]string{
			stageDNS:     "dns",
			stageTCP:     "tcp_connect",
			stageTLS:     "tls_handshake",
			stageVerify:  "tls_verify",
			stageUpgrade: "ws_upgrade",
		}[e.stage]
	}
	if _, ok := errors.AsType[*UpgradeError](err); ok {
		return "ws_upgrade"
	}
	return ""
}

// Resolution and Happy Eyeballs may complete on different goroutines.
// A late event from a losing address must not move an attempt backwards.
type dialProgress struct{ current atomic.Uint32 }

func (p *dialProgress) advance(stage dialStage) {
	for old := p.current.Load(); old < uint32(stage); old = p.current.Load() {
		if p.current.CompareAndSwap(old, uint32(stage)) {
			return
		}
	}
}

func (p *dialProgress) trace(ctx context.Context, secure, ownedTLS bool) context.Context {
	return httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{
		DNSStart:     func(httptrace.DNSStartInfo) { p.advance(stageDNS) },
		ConnectStart: func(_, _ string) { p.advance(stageTCP) },
		GotConn: func(httptrace.GotConnInfo) {
			if !secure || ownedTLS {
				p.advance(stageUpgrade)
			}
		},
		TLSHandshakeStart: func() { p.advance(stageTLS) },
		TLSHandshakeDone: func(_ tls.ConnectionState, err error) {
			if err == nil {
				p.advance(stageUpgrade)
			}
		},
	})
}

func (p *dialProgress) failure(err, ctxErr error) error {
	if err == nil {
		return ctxErr
	}
	stage := dialStage(p.current.Load())
	// Both custom TLS dialers return handshake errors only after TCP succeeds.
	// Individual Happy Eyeballs connect results cannot establish that fact.
	if e, ok := errors.AsType[*stageError](err); ok {
		stage = e.stage
	} else if _, ok := errors.AsType[*utls.HandshakeError](err); ok {
		stage = stageTLS
	} else if _, ok := errors.AsType[*net.DNSError](err); ok && stage <= stageTCP {
		stage = stageDNS
	}
	if stage == stageTLS {
		_, defaultVerify := errors.AsType[*tls.CertificateVerificationError](err)
		_, browserVerify := errors.AsType[*utlslib.CertificateVerificationError](err)
		_, hostname := errors.AsType[x509.HostnameError](err)
		_, custom := errors.AsType[*verificationError](err)
		if defaultVerify || browserVerify || hostname || custom || errors.Is(err, utls.ErrPinMismatch) {
			stage = stageVerify
		}
	}
	if ctxErr != nil {
		err = ctxErr
	}
	if stage == stageUnknown {
		return err
	}
	return &stageError{stage: stage, err: err}
}
