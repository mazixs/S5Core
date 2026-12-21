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
	"strings"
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

func (u *upstream) exchange(ctx context.Context, wire []byte, question dns.Question) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u.url, bytes.NewReader(wire))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", mediaType)
	req.Header.Set("Content-Type", mediaType)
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
	return body, nil
}
