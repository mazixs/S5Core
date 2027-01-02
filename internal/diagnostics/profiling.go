//go:build profiling

package diagnostics

import (
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"runtime"
	"runtime/pprof"
	"runtime/trace"
)

// Start writes profiles only with -tags=profiling and S5_PROFILE_DIR.
// No HTTP handler is registered. Each process needs a fresh directory and
// graceful termination. These builds are for measurement, not deployment.
func Start() (func(), error) {
	dir := os.Getenv("S5_PROFILE_DIR")
	if dir == "" {
		return func() {}, nil
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(filepath.Join(dir, "cpu.pprof"), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return nil, err
	}
	if err := pprof.StartCPUProfile(f); err != nil {
		return nil, errors.Join(fmt.Errorf("start CPU profile: %w", err), f.Close())
	}
	stopCPU := func() error {
		pprof.StopCPUProfile()
		return f.Close()
	}
	stopTrace := func() {}
	if os.Getenv("S5_TRACE") == "1" {
		tf, e := os.OpenFile(filepath.Join(dir, "trace.out"), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
		if e != nil {
			return nil, errors.Join(e, stopCPU())
		}
		if e := trace.Start(tf); e != nil {
			return nil, errors.Join(fmt.Errorf("start trace: %w", e), tf.Close(), stopCPU())
		}
		stopTrace = func() {
			trace.Stop()
			if err := tf.Close(); err != nil {
				slog.Error("Trace close failed", "error", err)
			}
		}
	}
	oldMutex := runtime.SetMutexProfileFraction(10)
	runtime.SetBlockProfileRate(1000000)
	slog.Info("Diagnostic profiles enabled", "directory", dir)
	return func() {
		stopTrace()
		if err := stopCPU(); err != nil {
			slog.Error("CPU profile close failed", "error", err)
		}
		runtime.SetMutexProfileFraction(oldMutex)
		runtime.SetBlockProfileRate(0)
		// A profile this runtime does not have is skipped.
		for _, name := range []string{"allocs", "heap", "mutex", "block", "goroutine", "goroutineleak"} {
			profile := pprof.Lookup(name)
			if profile == nil {
				continue
			}
			out, err := os.OpenFile(filepath.Join(dir, name+".pprof"), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
			if err != nil {
				slog.Error("Profile create failed", "error", err)
				continue
			}
			if err := profile.WriteTo(out, 0); err != nil {
				slog.Error("Profile write failed", "error", err)
			}
			if err := out.Close(); err != nil {
				slog.Error("Profile close failed", "error", err)
			}
		}
	}, nil
}
