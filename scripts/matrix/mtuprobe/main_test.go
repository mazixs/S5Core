package main

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"
)

func TestSweepCountsUniqueRepliesByRunAndSize(t *testing.T) {
	r := replies{got: map[countKey]*replyCount{}}
	b := make([]byte, 64)
	for _, seq := range []uint32{64, 0, 64, 63, 0} {
		putHeader(b, kindBack, 5, 64, seq)
		r.add(b)
	}
	r.add(b[:60])
	putHeader(b, kindBack, 6, 64, 1)
	r.add(b)
	result := sweepResult{Size: 64}
	r.collect(&result, 5, map[string]count{"64": {Up: 3, Asked: 3, UpDup: 1, ReplyErr: 1}})
	if result.Down != 3 || result.DownDup != 2 || result.DownBad != 1 || result.Up != 3 || result.UpDup != 1 || result.Asked != 3 || result.ReplyErr != 1 {
		t.Fatal(result)
	}
}

func TestSweepArguments(t *testing.T) {
	for spec, want := range map[string][]int{"1001,1300,1364,1400": {1001, 1300, 1364, 1400}, "64": {64}, "1280:1290:4": {1280, 1284, 1288}} {
		if got, err := payloadSizes(spec); err != nil || !slices.Equal(got, want) {
			t.Errorf("%s: %v, %v", spec, got, err)
		}
	}
	for _, bad := range []string{"", "1", "64,64", "64:100:0", "64:64:1x", "1400,65536", "1280:1200:4"} {
		if _, err := payloadSizes(bad); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
	if _, err := probeTarget(":0"); err == nil {
		t.Error("accepted a missing endpoint")
	}
	if c, err := directSocket("bad-ip"); err == nil {
		c.Close()
		t.Error("invalid -bind opened a wildcard socket")
	}
}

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
