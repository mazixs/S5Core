#!/bin/sh
# Keep the audit tool outside both runtime module graphs.
set -eu
cd "$(dirname "$0")/.."
tool=github.com/boracomet/ohmyGO/cmd/ohmygo@v0.3.2-0.20261208231651-da37be8e19d9
if [ "$#" -gt 0 ]; then
    exec go run "$tool" "$@"
fi

# Local benchmark archives include old releases and third-party sources.
go run "$tool" audit --exclude bench
# This version treats root-only binary ignores such as /s5client as
# directory names at every depth. Include those source trees explicitly.
for dir in cmd internal/s5core internal/s5client pkg/s5client; do
    echo "Checking $dir"
    go run "$tool" audit --cwd "$dir"
done
