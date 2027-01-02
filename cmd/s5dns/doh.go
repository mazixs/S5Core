package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	dns "golang.org/x/net/dns/dnsmessage"
	"golang.org/x/net/proxy"
)

const (
	mediaType = "application/dns-message"
	quad9URL  = "https://dns.quad9.net/dns-query"
	quad9Addr = "9.9.9.9:443"
)

type upstream struct {
	url       string
	transport *http.Transport
	refresh   atomic.Bool
}

// Keep the HTTPS authority for TLS verification. The dialer only receives
// the configured IP. RoundTrip never follows redirects or uses $HTTPS_PROXY.
func newUpstream(endpoint, addr string, dialer proxy.ContextDialer) (*upstream, error) {
	u, err := url.Parse(endpoint)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.Fragment != "" {
		return nil, errors.New("expected an HTTPS resolver URL without credentials or fragment")
	}
	target, err := netip.ParseAddrPort(addr)
	if err != nil || target.Port() == 0 || target.Addr().IsUnspecified() || target.Addr().IsMulticast() || target.Addr().Zone() != "" {
		return nil, errors.New("expected a fixed resolver IP and port")
	}
	return &upstream{url: endpoint, transport: &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			// A pooled dial can outlive the first request while ingress changes.
			ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
			defer cancel()
			return dialer.DialContext(ctx, "tcp", target.String())
		},
		ForceAttemptHTTP2: true, DisableCompression: true,
		IdleConnTimeout: 90 * time.Second, TLSHandshakeTimeout: 5 * time.Second,
		MaxConnsPerHost: 4, MaxIdleConnsPerHost: 2, MaxResponseHeaderBytes: 16 << 10,
	}}, nil
}

func quad9(socks string) (*upstream, error) {
	if !loopback(socks) {
		return nil, errors.New("SOCKS must use a loopback IP and port")
	}
	d, err := proxy.SOCKS5("tcp", socks, nil, &net.Dialer{})
	if err != nil {
		return nil, err
	}
	dialer, ok := d.(proxy.ContextDialer)
	if !ok {
		return nil, errors.New("SOCKS dialer does not support cancellation")
	}
	return newUpstream(quad9URL, quad9Addr, dialer)
}

// Use a second local proxy only after a transport failure. A successful
// SOCKS greeting can precede a broken TLS path, so switch on the complete
// DoH exchange. Both routes authenticate the same Quad9 endpoint.
func alternateRelay(a, b exchange) exchange {
	var preferB atomic.Bool
	return func(ctx context.Context, wire []byte, q dns.Question) ([]byte, error) {
		first, second := a, b
		reversed := preferB.Load()
		if reversed {
			first, second = b, a
		}
		budget := 2500 * time.Millisecond
		if end, ok := ctx.Deadline(); ok {
			budget = min(budget, time.Until(end)/2)
		}
		attempt, cancel := context.WithTimeout(ctx, budget)
		reply, err := first(attempt, wire, q)
		cancel()
		if err == nil || errors.Is(err, errServfail) || ctx.Err() != nil {
			return reply, err
		}
		reply, err = second(ctx, wire, q)
		if err == nil {
			preferB.CompareAndSwap(reversed, !reversed)
		}
		return reply, err
	}
}

func (u *upstream) exchange(ctx context.Context, wire []byte, question dns.Question) (reply []byte, err error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u.url, bytes.NewReader(wire))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", mediaType)
	req.Header.Set("Content-Type", mediaType)
	// A timed-out HTTP/2 stream can leave a stale connection in the pool.
	// Stream cancellation is asynchronous, so discard idle sockets just
	// before the next request. Other in-flight queries keep their streams.
	if u.refresh.Swap(false) {
		u.transport.CloseIdleConnections()
	}
	defer func() {
		if errors.Is(err, context.DeadlineExceeded) {
			u.refresh.Store(true)
		}
	}()
	resp, err := u.transport.RoundTrip(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("DoH status %d", resp.StatusCode)
	}
	if typ, _, err := mime.ParseMediaType(resp.Header.Get("Content-Type")); err != nil || typ != mediaType {
		return nil, errors.New("invalid DoH content type")
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 65536))
	if err != nil {
		return nil, err
	}
	var answer dns.Message
	if len(body) > 65535 || answer.Unpack(body) != nil || !answer.Response || answer.ID != 0 ||
		answer.OpCode != 0 || answer.Truncated || len(answer.Questions) != 1 {
		return nil, errors.New("invalid DoH answer")
	}
	q := answer.Questions[0]
	if question.Class != q.Class || question.Type != q.Type || !strings.EqualFold(q.Name.String(), question.Name.String()) {
		return nil, errors.New("mismatched DoH question")
	}
	if answer.RCode == dns.RCodeServerFailure {
		return nil, errServfail
	}
	age, limit := freshness(resp.Header)
	if (age != 0 || limit != maxTTL) && !adjustTTLs(body, age, limit) {
		return nil, errors.New("invalid DoH record layout")
	}
	return body, nil
}

// Account for time already spent in an HTTP cache (RFC 8484 section 5.1).
// Without a revalidation mechanism, prefer an uncached answer when upstream
// freshness is restricted or ambiguous.
func freshness(h http.Header) (age, limit uint32) {
	limit = maxTTL
	if s := h.Get("Age"); s != "" {
		n, err := strconv.ParseUint(strings.TrimSpace(s), 10, 32)
		if err != nil {
			return 0, 0
		}
		age = uint32(n)
	}
	for _, line := range h.Values("Cache-Control") {
		for part := range strings.SplitSeq(line, ",") {
			name, value, _ := strings.Cut(strings.TrimSpace(part), "=")
			switch strings.ToLower(strings.TrimSpace(name)) {
			case "no-store", "no-cache", "private":
				return 0, 0
			case "max-age", "s-maxage":
				n, err := strconv.ParseUint(strings.Trim(strings.TrimSpace(value), "\""), 10, 32)
				if err != nil {
					return 0, 0
				}
				limit = min(limit, uint32(n))
			}
		}
	}
	return age, limit
}
