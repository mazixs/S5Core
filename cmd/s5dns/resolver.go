package main

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"sync"
	"time"

	dns "golang.org/x/net/dns/dnsmessage"
)

const (
	primaryBudget = 1500 * time.Millisecond
	probeInterval = 5 * time.Second
	cacheSize     = 512
)

var errServfail = errors.New("resolver returned SERVFAIL")

type exchange func(context.Context, []byte, dns.Question) ([]byte, error)

type flight struct {
	done   chan struct{}
	result []byte // immutable, published by closing done
}

type cached struct {
	wire []byte
	at   time.Time
	ttl  uint32
}

type resolver struct {
	primary, backup exchange
	timeout         time.Duration
	private         []string

	mu      sync.Mutex
	pending map[string]*flight
	answers map[string]cached
	// An odd generation means the primary is down. Ignore results from
	// requests that started before the last transition.
	generation uint64
	good       int
	retryAfter time.Time
}

func (r *resolver) lookup(ctx context.Context, wire []byte, question dns.Question) []byte {
	ctx, cancel := context.WithTimeout(ctx, r.timeout)
	defer cancel()
	key := string(wire)
	r.mu.Lock()
	if hit, ok := r.answers[key]; ok {
		age := time.Since(hit.at)
		if age < time.Duration(hit.ttl)*time.Second {
			r.mu.Unlock()
			return hit.remaining(uint32(age / time.Second))
		}
		delete(r.answers, key)
	}
	if f := r.pending[key]; f != nil {
		r.mu.Unlock()
		select {
		case <-ctx.Done():
			return nil
		case <-f.done:
			return bytes.Clone(f.result)
		}
	}
	f := &flight{done: make(chan struct{})}
	if r.pending == nil {
		r.pending = make(map[string]*flight)
		r.answers = make(map[string]cached)
	}
	r.pending[key] = f
	generation := r.generation
	r.mu.Unlock()

	f.result = r.resolve(ctx, wire, question, generation)
	ttl := cacheTTL(f.result)
	r.mu.Lock()
	if ttl > 0 {
		if len(r.answers) >= cacheSize {
			for k := range r.answers {
				delete(r.answers, k)
				break
			}
		}
		r.answers[key] = cached{wire: f.result, at: time.Now(), ttl: ttl}
	}
	delete(r.pending, key)
	close(f.done)
	r.mu.Unlock()
	return bytes.Clone(f.result)
}

// Only repack simple positive address answers. Pass DNSSEC, negative and
// unfamiliar records through unchanged, including any compression pointers.
func cacheTTL(wire []byte) uint32 {
	var m dns.Message
	if len(wire) > 4096 || m.Unpack(wire) != nil || m.RCode != dns.RCodeSuccess ||
		len(m.Answers) == 0 || len(m.Authorities) != 0 {
		return 0
	}
	for _, rr := range m.Additionals {
		if rr.Header.Type != dns.TypeOPT || rr.Header.Length != 0 || rr.Header.ExtendedRCode(m.RCode) != 0 {
			return 0
		}
	}
	var address bool
	ttl := uint32(3600)
	for _, rr := range m.Answers {
		if rr.Header.TTL > 1<<31-1 {
			return 0
		}
		switch rr.Header.Type {
		case dns.TypeA, dns.TypeAAAA:
			address = true
		case dns.TypeCNAME:
		default:
			return 0
		}
		ttl = min(ttl, rr.Header.TTL)
	}
	if !address {
		return 0
	}
	return ttl
}

func (c cached) remaining(age uint32) []byte {
	var m dns.Message
	if err := m.Unpack(c.wire); err != nil {
		return nil
	}
	for i := range m.Answers {
		m.Answers[i].Header.TTL -= age
	}
	wire, err := m.Pack()
	if err != nil {
		return nil
	}
	return wire
}

func (r *resolver) resolve(ctx context.Context, wire []byte, q dns.Question, generation uint64) []byte {
	if generation%2 == 0 {
		first, cancel := context.WithTimeout(ctx, primaryBudget)
		answer, err := r.primary(first, wire, q)
		cancel()
		if err == nil {
			return answer
		}
		if ctx.Err() != nil {
			return nil
		}
		// A single name can fail validation on an otherwise healthy server.
		// Retry it, but only transport failures take other names off primary.
		if !errors.Is(err, errServfail) {
			r.mu.Lock()
			if r.generation == generation {
				r.generation++
				slog.Warn("Primary DNS unavailable, using tunneled backup", "timeout", errors.Is(err, context.DeadlineExceeded))
			}
			r.mu.Unlock()
		}
	}

	r.mu.Lock()
	blocked := time.Now().Before(r.retryAfter)
	r.mu.Unlock()
	if blocked || ctx.Err() != nil {
		return nil
	}
	answer, err := r.backup(ctx, wire, q)
	if err == nil {
		return answer
	}
	if !errors.Is(err, errServfail) && !errors.Is(err, context.Canceled) {
		r.mu.Lock()
		if !time.Now().Before(r.retryAfter) {
			r.retryAfter = time.Now().Add(time.Second)
			slog.Warn("Tunneled DNS unavailable", "timeout", errors.Is(err, context.DeadlineExceeded))
		}
		r.mu.Unlock()
	}
	return nil
}

func (r *resolver) watch(ctx context.Context) {
	t := time.NewTicker(probeInterval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			r.probe(ctx)
		}
	}
}

func (r *resolver) probe(ctx context.Context) {
	r.mu.Lock()
	down := r.generation%2 != 0
	r.mu.Unlock()
	if !down {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, primaryBudget)
	defer cancel()
	q := dns.Question{Name: dns.MustNewName("example.org."), Type: dns.TypeA, Class: dns.ClassINET}
	msg := dns.Message{Header: dns.Header{RecursionDesired: true}, Questions: []dns.Question{q}}
	wire, err := msg.Pack()
	if err != nil {
		return
	}
	raw, err := r.primary(ctx, wire, q)
	var m dns.Message
	ok := false
	if err == nil && m.Unpack(raw) == nil && m.RCode == dns.RCodeSuccess {
		for _, rr := range m.Answers {
			if rr.Header.Type == dns.TypeA {
				ok = true
				break
			}
		}
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if !ok {
		r.good = 0
		return
	}
	r.good++
	if r.good == 2 {
		r.good = 0
		r.generation++
		r.retryAfter = time.Time{}
		slog.Info("Primary DNS restored")
	}
}
