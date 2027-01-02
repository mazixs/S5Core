package arch

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"
)

// F09 in docs/reports/code-quality-audit-2026-09-20.md: both binaries named
// syscall.SIGUSR1, which does not exist on Windows. Nothing said so until a
// tag was pushed, because CI builds on Linux and the release workflow builds
// Windows in the job *after* the one that pushes the Docker image. The
// release was therefore half published before the failure was known.
//
// This test is the missing statement: every platform the release workflow
// promises a binary for must compile. The list is read out of the workflow
// rather than written here, because two lists is how they drift - a platform
// added to the release and not to the test is exactly the case that got us
// here.

var releaseBuild = regexp.MustCompile(`(?m)^\s*GOOS=(\w+)\s+GOARCH=(\w+)(?:\s+GOMIPS=(\w+))?\s+go build\b.*\s(\./cmd/\S+)\s*$`)

type platform struct{ goos, goarch, gomips string }

type releaseTarget struct {
	platform
	pkgs []string
}

// promisedTargets reads the release workflow and returns every platform paired
// with the exact command packages that workflow builds for it.
func promisedTargets(t *testing.T) []releaseTarget {
	t.Helper()

	workflow := filepath.Join("..", "..", ".github", "workflows", "release.yml")
	body, err := os.ReadFile(workflow)
	if err != nil {
		t.Fatalf("read %s: %v", workflow, err)
	}

	byPlatform := map[platform]map[string]bool{}
	for _, m := range releaseBuild.FindAllStringSubmatch(string(body), -1) {
		p := platform{goos: m[1], goarch: m[2], gomips: m[3]}
		if byPlatform[p] == nil {
			byPlatform[p] = map[string]bool{}
		}
		byPlatform[p][m[4]] = true
	}
	if len(byPlatform) == 0 {
		t.Fatalf("%s promises no binaries; either the workflow changed shape or this test stopped reading it", workflow)
	}

	out := make([]releaseTarget, 0, len(byPlatform))
	for p, pkgSet := range byPlatform {
		pkgs := make([]string, 0, len(pkgSet))
		for pkg := range pkgSet {
			pkgs = append(pkgs, pkg)
		}
		sort.Strings(pkgs)
		out = append(out, releaseTarget{platform: p, pkgs: pkgs})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].goos != out[j].goos {
			return out[i].goos < out[j].goos
		}
		if out[i].goarch != out[j].goarch {
			return out[i].goarch < out[j].goarch
		}
		return out[i].gomips < out[j].gomips
	})
	return out
}

func TestEveryPlatformTheReleasePromisesCompiles(t *testing.T) {
	if testing.Short() {
		t.Skip("cross-compiles the release binaries for every released platform")
	}

	targets := promisedTargets(t)
	// The host's own platform is built by every other test in the tree; the
	// ones worth the seconds are the ones nothing else compiles.
	t.Logf("release promises %d platforms", len(targets))

	// Run one cross-compile at a time: go build already parallelizes across all
	// CPU cores internally, and spawning seven concurrent go build subprocesses
	// alongside the rest of `go test ./...` starves latency-sensitive tests on
	// small CI runners.
	for _, target := range targets {
		name := target.goos + "/" + target.goarch
		if target.gomips != "" {
			name += "/" + target.gomips
		}
		t.Run(name, func(t *testing.T) {
			args := append([]string{"build", "-o", os.DevNull}, target.pkgs...)
			cmd := exec.Command("go", args...)
			cmd.Dir = filepath.Join("..", "..")
			env := append(os.Environ(),
				"GOOS="+target.goos,
				"GOARCH="+target.goarch,
				"CGO_ENABLED=0",
			)
			if target.gomips != "" {
				env = append(env, "GOMIPS="+target.gomips)
			}
			cmd.Env = env
			out, err := cmd.CombinedOutput()
			if err != nil {
				t.Fatalf("the release workflow builds %s (%s), but it does not compile:\n%s",
					name, strings.Join(target.pkgs, " "), strings.TrimSpace(string(out)))
			}
		})
	}
}
