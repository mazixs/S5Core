package s5client

import (
	"context"
	"net"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/mazixs/S5Core/internal/quality"
)

// DefaultConfig returns the client defaults with an empty upstream and credentials.
func DefaultConfig() Config {
	return Config{
		ListenAddr: "127.0.0.1:1080", MaxConnections: 1024, AuthMode: "auto",
		MaxPadding: 256, MTU: 1400, Prologue: "printable",
		KeepaliveMin: 10 * time.Second, KeepaliveMax: 20 * time.Second,
		UDPTunnelTCPTuning: true, UDPRouteCandidates: 3, TunnelDeadTimeout: 45 * time.Second,
		ShutdownTimeout: 10 * time.Second, WSTLSSessionCache: true,
		WSMinFrame: 256, WSMaxFrame: 4096,
		DialTimeout: 10 * time.Second, HandshakeTimeout: 15 * time.Second, Prewarm: true,
		Transport: "auto", TransportCooldown: 5 * time.Minute, Format: "auto",
	}
}

// Client is a running local SOCKS5 adapter. Start creates it.
type Client struct {
	addr   string
	cancel context.CancelFunc
	done   chan struct{}
	err    error // published by closing done
	state  *clientState
}

// Status describes the local listener and currently open sessions.
// ActiveTunnels counts sessions the upstream accepted.
type Status struct {
	Running           bool
	ListenAddr        string
	ActiveConnections int64
	ActiveTunnels     int64
}

// Start validates cfg, binds the local SOCKS5 listener, and starts serving
// until ctx is canceled or Close is called. It uses no environment config.
// An empty ListenAddr uses the loopback address in DefaultConfig.
func Start(ctx context.Context, cfg Config) (*Client, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if cfg.ListenAddr == "" {
		cfg.ListenAddr = DefaultConfig().ListenAddr
	}
	return start(ctx, cfg, nil)
}

func start(ctx context.Context, cfg Config, via previousHop) (*Client, error) {
	cfg.WSPins = slices.Clone(cfg.WSPins)
	params := clientParams{Config: cfg, instance: new(clientState), via: via}
	if err := prepareConfig(&params); err != nil {
		return nil, err
	}
	var lc net.ListenConfig
	listener, err := lc.Listen(ctx, "tcp", params.ListenAddr)
	if err != nil {
		return nil, err
	}
	serveCtx, cancel := context.WithCancel(ctx)
	c := &Client{
		addr: listener.Addr().String(), cancel: cancel, done: make(chan struct{}), state: params.instance,
	}
	go func() {
		defer close(c.done)
		defer cancel()
		c.err = serve(serveCtx, listener, params, false, false)
	}()
	return c, nil
}

// Addr returns the bound address of the local SOCKS5 listener.
func (c *Client) Addr() string { return c.addr }

// Status returns a snapshot of the client's local state. A running listener
// does not imply that an upstream connection has already authenticated.
func (c *Client) Status() Status {
	status := Status{
		ListenAddr:        c.addr,
		ActiveConnections: c.state.minutes.open.Load(),
		ActiveTunnels:     c.state.tunnels.Load(),
	}
	select {
	case <-c.done:
	default:
		status.Running = true
	}
	return status
}

// Wait waits for serving to stop and returns its error, if any.
func (c *Client) Wait() error {
	<-c.done
	return c.err
}

// Close stops accepting connections and gives existing sessions up to
// Config.ShutdownTimeout to drain. It is safe to call more than once.
func (c *Client) Close() error {
	c.cancel()
	return c.Wait()
}

type clientState struct {
	quality      quality.Monitor
	minutes      minuteCounts
	tunnels      atomic.Int64
	spares       prewarmPool
	noNative     sync.Map
	noFastOpenAt sync.Map
	earlyData    sync.Map
	earlyFailed  earlyFailures
}

var defaultState clientState

func (cfg clientParams) state() *clientState {
	if cfg.instance != nil {
		return cfg.instance
	}
	return &defaultState
}
