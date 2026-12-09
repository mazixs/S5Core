package s5client

import (
	"reflect"
	"testing"

	"github.com/caarlos0/env/v11"
)

// Internal protocol tests can assemble attempts directly without starting a listener.
var (
	minutes      = &defaultState.minutes
	spares       = &defaultState.spares
	noNative     = &defaultState.noNative
	noFastOpenAt = &defaultState.noFastOpenAt
	earlyData    = &defaultState.earlyData
	earlyFailed  = &defaultState.earlyFailed
)

func TestSDKDefaultsMatchCLI(t *testing.T) {
	var cli clientParams
	if err := env.ParseWithOptions(&cli, env.Options{Environment: map[string]string{}}); err != nil {
		t.Fatal(err)
	}
	if sdk := DefaultConfig(); !reflect.DeepEqual(sdk, cli.Config) {
		t.Fatalf("SDK defaults differ from CLI defaults: SDK %+v, CLI %+v", sdk, cli.Config)
	}
}
