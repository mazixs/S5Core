package s5client

import (
	"context"
	"log/slog"
	"os"
	"os/signal"

	"github.com/caarlos0/env/v11"
	"github.com/mazixs/S5Core/internal/diagnostics"
	"github.com/mazixs/S5Core/internal/logging"
	"github.com/mazixs/S5Core/internal/signals"
)

// Main runs the standalone command and returns its exit code.
func Main(checkTimezone func(string)) int {
	stopProfiles, err := diagnostics.Start()
	if err != nil {
		slog.Error("Failed to start profiling", "error", err)
		return 1
	}
	defer stopProfiles()
	if _, err := logging.Setup(os.Stdout); err != nil {
		slog.Warn("Invalid LOG_LEVEL, falling back to info", "error", err)
	}

	var cfg clientParams
	if err := env.Parse(&cfg); err != nil {
		slog.Error("Failed to parse env config", "error", err)
		return 1
	}

	// "s5client timezone" runs the GeoIP lookup and nothing else: the check is
	// still available to anyone who wants it, it just no longer happens behind
	// the user's back on every start.
	if len(os.Args) > 1 && os.Args[1] == "timezone" {
		if cfg.ServerAddr == "" {
			slog.Error("SERVER_ADDR is required")
			return 1
		}
		checkTimezone(cfg.ServerAddr)
		return 0
	}

	if !prepare(&cfg) {
		return 1
	}

	if cfg.TimezoneCheck {
		checkTimezone(cfg.ServerAddr)
	}

	ctx, stop := signal.NotifyContext(context.Background(), signals.Terminate...)
	defer stop()
	if err := run(ctx, cfg); err != nil {
		return 1
	}
	return 0
}
