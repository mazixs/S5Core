package s5client

import (
	"errors"
	"fmt"
	"net/url"

	"github.com/mazixs/S5Core/internal/utls"
	"github.com/mazixs/S5Core/pkg/obfs"
)

// Validation errors name settings, never an untrusted URL or credential.
func validateClientWireConfig(cfg clientParams) error {
	if err := obfs.ValidateMTU(cfg.MTU); err != nil {
		return err
	}
	if cfg.MaxPadding < 0 || cfg.MaxPadding > 4096 {
		return errors.New("OBFS_MAX_PADDING must be between 0 and 4096")
	}
	if len(cfg.ProxyUser) > 255 || len(cfg.ProxyPass) > 255 {
		return errors.New("PROXY_USER and PROXY_PASS must not exceed 255 bytes")
	}
	if cfg.UDPRouteCandidates < 0 || cfg.UDPRouteCandidates > maxRouteCandidates {
		return fmt.Errorf("UDP_NATIVE_ROUTE_CANDIDATES must be between 0 and %d", maxRouteCandidates)
	}
	if cfg.WSUrl != "" {
		u, err := url.Parse(cfg.WSUrl)
		if err != nil || u == nil || u.Hostname() == "" || u.User != nil || u.Fragment != "" || (u.Scheme != "ws" && u.Scheme != "wss") {
			return errors.New("WS_URL requires a ws/wss URL without credentials or fragment")
		}
		if u.Scheme == "ws" && len(cfg.WSPins) > 0 {
			return errors.New("WS_PIN_SHA256 requires wss TLS")
		}
	}
	if _, err := utls.NewPinChecker(cfg.WSPins); err != nil {
		return fmt.Errorf("WS_PIN_SHA256: %w", err)
	}
	return nil
}
