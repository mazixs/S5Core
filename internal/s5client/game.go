package s5client

import (
	"errors"
	"time"

	"github.com/mazixs/S5Core/internal/socks5"
)

const (
	gameLowLatency   = "low-latency"
	gameStableRoute  = "stable-route"
	gameDialTimeout  = 1250 * time.Millisecond
	gameProbeTimeout = 750 * time.Millisecond
)

func (cfg *clientParams) prepareGameProfile() error {
	switch cfg.GameProfile {
	case "":
		return nil
	case gameStableRoute:
		if cfg.IngressRotation {
			return errors.New("GAME_PROFILE=stable-route cannot be combined with INGRESS_CAROUSEL")
		}
		cfg.UDPRouteCandidates = 0
	case gameLowLatency:
	default:
		return errors.New("GAME_PROFILE must be empty, low-latency or stable-route")
	}
	cfg.UDPNative = true
	cfg.WSMaxJitterMs = 0
	return nil
}

// Only shorten the TCP dial when there is an alternative. WSS needs
// time for TLS and the HTTP upgrade even on a working network.
func (cfg clientParams) fastGameDial() bool {
	return cfg.GameProfile == gameLowLatency && cfg.ingress != nil && !cfg.ingress.rotate && !cfg.usesWS()
}

// Called before publishing the native path to the application reader.
func (n *nativeClient) applyGameProfile(profile string) {
	if profile == "" {
		return
	}
	n.gameProfile = profile
	// A game update may have no replacement. Send it over the stream
	// immediately when it exceeds the verified native path size.
	n.bounded.Store(false)
	if profile == gameLowLatency {
		n.writer.LimitAge(socks5.GameQueueAge)
	}
}
