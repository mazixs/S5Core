package main

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestFailedScrapeCannotConfirmNativeDelivery(t *testing.T) {
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/moved":
			http.Redirect(w, r, "/metrics", http.StatusFound)
		case "/failed":
			w.WriteHeader(http.StatusBadGateway)
		case "/truncated":
			w.Header().Set("Content-Length", "200")
		}
		_, _ = fmt.Fprintln(w, "s5core_native_udp_datagrams_total 25")
	}))
	defer s.Close()
	good := scrape(s.URL + "/metrics")
	if good["s5core_native_udp_datagrams_total"] != 25 {
		t.Fatal(good)
	}
	for _, path := range []string{"/moved", "/failed", "/truncated"} {
		bad := scrape(s.URL + path)
		for _, delta := range []map[string]float64{metricDelta(bad, good), metricDelta(good, bad)} {
			if len(delta) != 1 || delta["scrape_error"] != 1 {
				t.Errorf("%s returned a usable counter delta: %v", path, delta)
			}
		}
	}
}
