package s5client

import "github.com/mazixs/S5Core/pkg/transport/ws"

func (cfg clientParams) wsOptions() ws.DialOpts {
	opts := ws.DialOpts{
		URL: cfg.WSUrl, Host: cfg.WSHost, ServerName: cfg.ServerName,
		Origin: cfg.WSOrigin, UserAgent: cfg.WSUserAgent, TLSFingerprint: cfg.TLSFingerprint,
		RootCAs: cfg.rootCAs, PinSHA256: cfg.WSPins, WriteBufferSize: cfg.WSMaxFrame,
		ConnectTimeout: cfg.ingressConnectLimit(), Control: cfg.tunnelTCPControl(),
	}
	if cfg.via != nil {
		opts.Control = nil
		opts.DialContext = cfg.via.dialNext
	}
	return opts
}
