package s5session

import (
	"context"
	"net"
	"sync"
	"time"
)

// Path is one replaceable transport. A second Connect supplies another
// physical route. Shared streams prefer the lower RTT and lighter load.
type Path struct {
	s          *Session
	slot       int
	exclusive  bool
	dial       Route
	live       *wire
	busy, used bool
	retry      time.Time
}

// Stats is a snapshot for the current transport only. No endpoint or
// session identifier is exposed.
type Stats struct {
	Connected      bool
	RTT            time.Duration
	Streams        int
	Sent, Received uint64
}

func (p *Path) Stats() Stats {
	p.s.mu.Lock()
	defer p.s.mu.Unlock()
	if w := p.live; w != nil {
		return Stats{Connected: true, RTT: w.rtt, Streams: w.load, Sent: w.sent, Received: w.received}
	}
	return Stats{}
}

type wire struct {
	path           *Path
	raw, conn      net.Conn
	born, expires  time.Time
	rtt            time.Duration
	sent, received uint64
	ping           time.Time
	load, cursor   int
	control        []record
	wake           chan struct{}
	done           chan struct{}
	once           sync.Once
}

func (w *wire) run() {
	go w.readLoop()
	go w.writeLoop()
}

func (w *wire) close() {
	w.once.Do(func() {
		close(w.done)
		closeEndpoint(w.raw)
		closeEndpoint(w.conn)
	})
}

func (w *wire) signal() {
	select {
	case w.wake <- struct{}{}:
	default:
	}
}

// Connect adds a route. After a temporary outage the initiator calls
// the last successful Route again, with a bounded setup context.
func (s *Session) Connect(ctx context.Context, dial Route) (*Path, error) {
	return s.connect(ctx, dial, false)
}

func (s *Session) connect(ctx context.Context, dial Route, exclusive bool) (*Path, error) {
	if !s.client || dial == nil {
		return nil, ErrPath
	}
	s.mu.Lock()
	if s.err != nil {
		s.mu.Unlock()
		return nil, s.err
	}
	var p *Path
	for i, existing := range s.paths {
		if existing != nil {
			if !s.started {
				s.mu.Unlock()
				return nil, ErrPath
			}
			continue
		}
		p = &Path{s: s, slot: i, exclusive: exclusive}
		s.paths[i] = p
		break
	}
	s.mu.Unlock()
	if p == nil {
		return nil, ErrLimit
	}
	if err := p.Migrate(ctx, dial); err != nil {
		s.mu.Lock()
		if s.paths[p.slot] == p {
			s.paths[p.slot] = nil
		}
		s.mu.Unlock()
		return nil, err
	}
	return p, nil
}

// Migrate replaces the route only after authenticating the new connection.
// An authentication or dial failure leaves the current path untouched.
func (p *Path) Migrate(ctx context.Context, dial Route) error {
	if dial == nil {
		return ErrPath
	}
	return p.replace(ctx, dial)
}

// Rotate obtains fresh TLS and S5Veil traffic keys for this path.
func (p *Path) Rotate(ctx context.Context) error { return p.replace(ctx, nil) }

func (p *Path) replace(ctx context.Context, dial Route) error {
	s := p.s
	s.mu.Lock()
	if dial == nil {
		dial = p.dial
	}
	if dial == nil || !s.client || s.paths[p.slot] != p || s.err != nil || p.busy || s.expired(time.Now()) {
		s.mu.Unlock()
		return ErrPath
	}
	p.busy = true
	s.epochs[p.slot]++
	o := offer{id: s.id, epoch: s.epochs[p.slot], slot: p.slot, initial: !s.started, exclusive: p.exclusive, fresh: p.dial == nil}
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		p.busy = false
		s.mu.Unlock()
	}()
	ctx, cancel := context.WithTimeout(ctx, handshakeBudget)
	defer cancel()
	detach := context.AfterFunc(s.ctx, cancel)
	defer detach()
	raw, err := dial(ctx)
	if err != nil {
		return err
	}
	if raw == nil {
		return ErrPath
	}
	stop := context.AfterFunc(ctx, func() { closeEndpoint(raw) })
	w, err := s.secure(ctx, raw)
	if err == nil {
		err = o.send(w)
	}
	if !stop() && err == nil {
		err = ctx.Err()
	}
	if err != nil {
		closeEndpoint(raw)
		return err
	}
	s.mu.Lock()
	if s.paths[p.slot] != p || s.err != nil || s.expired(time.Now()) {
		s.mu.Unlock()
		w.close()
		return ErrPath
	}
	p.dial = dial
	old := p.install(w)
	s.mu.Unlock()
	if old != nil {
		old.close()
	}
	w.run()
	return nil
}

func (p *Path) install(w *wire) *wire {
	s := p.s
	old := p.live
	p.live = w
	w.path = p
	if !s.started {
		s.started = true
		close(s.ready)
	}
	s.offline = time.Time{}
	for _, st := range s.streams {
		if st == nil {
			continue
		}
		if st.path == p || (st.w == nil && st.private == p.exclusive && !p.exclusive) {
			st.move(w)
		}
	}
	return old
}

func (s *Session) choose() *wire {
	var best *wire
	var score time.Duration
	for _, p := range s.paths {
		if p == nil || p.exclusive || p.live == nil {
			continue
		}
		w := p.live
		cost := w.rtt * time.Duration(1+w.load)
		if best == nil || cost < score {
			best, score = w, cost
		}
	}
	return best
}

func (s *Session) expired(now time.Time) bool {
	return !s.offline.IsZero() && now.Sub(s.offline) >= resumeWindow
}

// detach runs with the session lock. Stream offsets are independent of
// the replacement socket, so only unacknowledged bytes need resending.
func (p *Path) detach() {
	s := p.s
	p.live = nil
	for _, st := range s.streams {
		if st == nil || st.path != p {
			continue
		}
		var next *wire
		if !p.exclusive {
			next = s.choose()
		}
		st.move(next)
	}
	for _, other := range s.paths {
		if other != nil && other.live != nil {
			return
		}
	}
	if s.started && s.offline.IsZero() {
		s.offline = time.Now()
	}
}

func (w *wire) failed() {
	p := w.path
	p.s.mu.Lock()
	if p.live == w {
		p.detach()
		p.refresh(time.Now())
	}
	p.s.mu.Unlock()
	w.close()
}

// Close retires a path. Other shared paths immediately take its streams.
func (p *Path) Close() error {
	s := p.s
	s.mu.Lock()
	if s.paths[p.slot] != p {
		s.mu.Unlock()
		return nil
	}
	old := p.live
	p.remove()
	s.mu.Unlock()
	if old != nil {
		old.close()
	}
	return nil
}

func (p *Path) remove() {
	p.detach()
	p.s.paths[p.slot] = nil
	for _, st := range p.s.streams {
		if st != nil && st.path == p && p.exclusive {
			st.finish(ErrPath)
		}
	}
}

// Hold s.mu. A single cut can recover immediately. Repeated failures
// cannot trigger more than one automatic dial per second per path.
func (p *Path) refresh(now time.Time) {
	if !p.s.client || p.busy || p.dial == nil || p.s.err != nil || now.Before(p.retry) {
		return
	}
	p.retry = now.Add(time.Second)
	go func() {
		if err := p.Rotate(p.s.ctx); err != nil {
			p.s.mu.Lock()
			p.retry = time.Now().Add(time.Second)
			p.s.mu.Unlock()
		}
	}()
}

func (s *Session) maintain() {
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	for {
		select {
		case <-s.ctx.Done():
			s.shutdown(s.ctx.Err())
			return
		case now := <-tick.C:
			s.mu.Lock()
			if s.expired(now) {
				s.mu.Unlock()
				s.shutdown(ErrExpired)
				return
			}
			for _, st := range s.streams {
				if st != nil && !st.until.IsZero() && !now.Before(st.until) {
					st.abort(ErrExpired)
				}
			}
			for _, p := range s.paths {
				if p == nil {
					continue
				}
				w := p.live
				if p.exclusive && p.used && !p.busy && (w == nil || w.load == 0) {
					inUse := false
					for _, st := range s.streams {
						if st != nil && st.path == p {
							inUse = true
							break
						}
					}
					if !inUse {
						p.remove()
						if w != nil {
							go w.close()
						}
						continue
					}
				}
				if w != nil && (!now.Before(w.expires) || (!w.ping.IsZero() && now.Sub(w.ping) > 7*time.Second)) {
					p.detach()
					go w.close()
					w = nil
				}
				if w != nil && w.ping.IsZero() && now.Sub(w.born) > time.Second {
					w.ping = now
					w.queue(record{kind: opPing, at: uint64(now.UnixNano())})
				}
				if w == nil || now.Sub(w.born) >= 30*time.Minute || w.sent+w.received >= 1<<30 {
					p.refresh(now)
				}
			}
			s.mu.Unlock()
		}
	}
}
