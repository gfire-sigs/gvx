#!/usr/bin/env bash
# Runs the darwin/arm64 tests on hvf, in the root module and in the nested ext/
# module that builds the darwin/arm64-ext release archive. A hosted macOS runner
# cannot create a nested VM, so CI skips every test that needs
# Hypervisor.framework. Run this script on a physical Apple Silicon Mac before
# each release (AGENTS.md 5.3).
# It clears every exported GVX_* variable and sets GOFLAGS, so no setting in the
# caller's shell can skip, narrow, or replace what runs. A hypervisor that does
# not start, or a registry or download that fails, then fails the run.
set -euo pipefail

cd "$(dirname "$0")/.."

if [ "$(uname -s)/$(uname -m)" != Darwin/arm64 ]; then
	echo "test-darwin-hvf.sh: run on a physical Apple Silicon Mac, not $(uname -s)/$(uname -m)" >&2
	exit 2
fi
dirty=$(git status --porcelain)
if [ -n "$dirty" ]; then
	echo "test-darwin-hvf.sh: commit, discard, or remove these changes; the result must describe one commit:" >&2
	printf '%s\n' "$dirty" >&2
	exit 2
fi

for name in $(compgen -e); do
	case $name in GVX_*) unset "$name" ;; esac
done
unset GOOS GOARCH GOARM64 GOAMD64 CGO_ENABLED GOWORK GOENV
export GVX_E2E_REQUIRE_NETWORK=1 GOFLAGS=-mod=readonly
exec_signed="$PWD/scripts/codesign-exec.sh"
owned=$(scripts/ci-owned.sh)

# shellcheck disable=SC2086
go test -race -count=1 -timeout 60m -exec "$exec_signed" $owned ./pkg/sentry/platform/systrap/...
go test -count=1 -timeout 60m -exec "$exec_signed" ./pkg/hostlockdown/ ./pkg/gvx/ ./e2e/
go -C ext test -race -count=1 -timeout 60m -tags ext_all -exec "$exec_signed" ./...

printf 'hvf tests pass: commit %s, %s, macOS %s, %s\n' \
	"$(git rev-parse HEAD)" "$(sysctl -n machdep.cpu.brand_string)" "$(sw_vers -productVersion)" "$(go version)"
