package s5server

import (
	"bytes"
	"log/slog"
	"maps"
	"net/netip"
	"strings"
	"testing"

	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"
)

func TestKnownExitSettings(t *testing.T) {
	if w, err := newExitWatch("", nil, nil); w != nil || err != nil {
		t.Fatalf("disabled: watch=%v err=%v", w, err)
	}
	for _, value := range []string{"private.example", "192.0.2.1/32", "192.0.2.1,", "ff02::1", "2001:db8::1%net0", "::", "::ffff:0.0.0.0"} {
		err := ValidateConfigWithOptions(DefaultConfig(), ServerOptions{KnownExitIPs: value})
		if err == nil || !strings.Contains(err.Error(), "KNOWN_EXIT_IPS") || strings.Contains(err.Error(), value) {
			t.Errorf("expected a redacted configuration error for %q, got %v", value, err)
		}
	}
}

func TestKnownExitMatches(t *testing.T) {
	reader := sdkmetric.NewManualReader()
	provider := sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader))
	tel, err := InitTelemetry(provider)
	if err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	w, err := newExitWatch("192.0.2.1, 2001:db8::1", slog.New(slog.NewTextHandler(&buf, nil)), tel)
	if err != nil {
		t.Fatal(err)
	}
	ctx := t.Context()
	other := netip.MustParseAddr("192.0.2.2")
	w.observeTCP(ctx, other)
	if w.observeNative(ctx, other) || buf.Len() != 0 {
		t.Fatal("warned on an unmatched source")
	}
	for range 3 {
		w.observeTCP(ctx, netip.MustParseAddr("::ffff:192.0.2.1"))
	}
	if !w.observeNative(ctx, netip.MustParseAddr("2001:db8::1")) {
		t.Fatal("missed IPv6 exit")
	}
	log := buf.String()
	if strings.Count(log, "matches a known exit") != 2 || strings.Contains(log, "192.0.2") || strings.Contains(log, "2001:db8") {
		t.Fatalf("expected one address-free warning per leg, got %q", log)
	}
	var rm metricdata.ResourceMetrics
	if err := reader.Collect(ctx, &rm); err != nil {
		t.Fatal(err)
	}
	got := make(map[string]int64)
	for _, scope := range rm.ScopeMetrics {
		for _, m := range scope.Metrics {
			if m.Name != "s5core_known_exit_matches_total" {
				continue
			}
			for _, p := range m.Data.(metricdata.Sum[int64]).DataPoints {
				leg, ok := p.Attributes.Value("leg")
				if !ok || p.Attributes.Len() != 1 {
					t.Fatalf("unexpected metric labels %v", p.Attributes)
				}
				got[leg.AsString()] = p.Value
			}
		}
	}
	if !maps.Equal(got, map[string]int64{"tcp": 3, "native": 1}) {
		t.Fatalf("unexpected counts %v", got)
	}
}
