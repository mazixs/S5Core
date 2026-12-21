package main

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestWebProbeRejectsRedirectsAndInvalidDestinations(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/redirect" {
			http.Redirect(w, r, "/other", http.StatusTemporaryRedirect)
			return
		}
		_, _ = w.Write([]byte("1"))
	}))
	defer srv.Close()
	p := &prober{dial: func(ctx context.Context, network, addr string) (net.Conn, error) {
		if deadline, ok := ctx.Deadline(); !ok || time.Until(deadline) > time.Minute {
			t.Error("unbounded dial")
		}
		var d net.Dialer
		return d.DialContext(ctx, network, addr)
	}}
	c := p.client(web{kind: "http"}, true, 1, nil)
	defer c.CloseIdleConnections()
	for _, url := range []string{srv.URL + "/redirect", "http://[invalid"} {
		if _, _, err := get(t.Context(), c, url, []byte("1")); err == nil {
			t.Errorf("GET accepted %s", url)
		}
		if _, err := post(t.Context(), c, url, []byte("x")); err == nil {
			t.Errorf("POST accepted %s", url)
		}
	}
}
