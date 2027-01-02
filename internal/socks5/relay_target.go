package socks5

import (
	"net"
	"os"
	"sync"
	"time"

	"github.com/mazixs/S5Core/internal/relay"
	"github.com/mazixs/S5Core/internal/session"
)

// relayTarget arms the destination's remaining read when the client sends
// FIN. Before FIN an upload may legitimately wait for its first response;
// after FIN each received chunk refreshes the configured idle budget.
type relayTarget struct {
	net.Conn
	session    *session.Session
	mu         sync.Mutex
	halfClosed bool
	until      time.Time
	guard      *time.Timer
	expired    bool
}

func (c *relayTarget) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if n > 0 || err != nil {
		c.mu.Lock()
		if c.expired {
			err = os.ErrDeadlineExceeded
		} else if c.halfClosed && err == nil {
			c.armReadLocked(true)
		}
		c.mu.Unlock()
	}
	return n, err
}

func (c *relayTarget) Write(p []byte) (int, error) {
	deadline, _ := c.session.WriteDeadline(time.Now())
	if err := c.SetWriteDeadline(deadline); err != nil {
		return 0, err
	}
	return c.Conn.Write(p)
}

func (c *relayTarget) boundRemainingRead() {
	c.mu.Lock()
	c.halfClosed = true
	c.armReadLocked(false)
	c.mu.Unlock()
}

func (c *relayTarget) armReadLocked(activity bool) {
	var deadline time.Time
	if idle := c.session.SLA().ReadIdle; idle > 0 {
		deadline = time.Now().Add(idle)
	}
	if grace, ok := c.session.GraceDeadline(); ok && (deadline.IsZero() || grace.Before(deadline)) {
		deadline = grace
	}
	// Revocation can shorten an existing drain. Only data can extend it.
	if !c.until.IsZero() && (deadline.IsZero() || deadline.Equal(c.until) || !activity && deadline.After(c.until)) {
		return
	}
	c.until = deadline
	if c.guard != nil {
		c.guard.Reset(time.Until(deadline))
		return
	}
	if err := c.SetReadDeadline(deadline); err == nil || deadline.IsZero() {
		return
	}
	// A custom dialer can return a stream without deadline support. Leave
	// the peer time to finish its reply, then wake any blocked reader.
	c.guard = time.AfterFunc(time.Until(deadline), func() {
		c.mu.Lock()
		// Reset can race an earlier callback waiting on the same lock.
		due := c.guard != nil && !c.expired && !time.Now().Before(c.until)
		if due {
			c.expired = true
		}
		c.mu.Unlock()
		if due {
			_ = c.Close()
		}
	})
}

func (c *relayTarget) stopGuard() {
	c.mu.Lock()
	if c.guard != nil {
		c.guard.Stop()
		c.guard = nil
	}
	c.mu.Unlock()
}

func (c *relayTarget) CloseWrite() error {
	if cw, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return relay.ErrHalfCloseUnsupported
}
