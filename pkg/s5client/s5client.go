// Package s5client embeds the S5Core client as a local SOCKS5 adapter.
package s5client

import (
	"context"

	client "github.com/mazixs/S5Core/internal/s5client"
)

// Config describes the local listener and caller-supplied upstream settings.
type Config = client.Config

// Client manages a running local SOCKS5 adapter.
type Client = client.Client

// Status is a snapshot of the local listener and its open connections.
type Status = client.Status

// DefaultConfig returns defaults with no upstream address or credentials.
func DefaultConfig() Config { return client.DefaultConfig() }

// Start binds the configured local SOCKS5 listener and serves until ctx
// is canceled or the returned Client is closed.
func Start(ctx context.Context, cfg Config) (*Client, error) {
	return client.Start(ctx, cfg)
}
