#!/usr/bin/env bash
# Runs the darwin/arm64 tests on hvf. A hosted macOS runner cannot create a
# nested VM, so CI skips every test that needs Hypervisor.framework. Run this
# script on a physical Apple Silicon Mac before each release (AGENTS.md 5.3).
# It unsets GVX_ALLOW_NO_HYPERVISOR, so a hypervisor that does not start fails
# the run instead of skipping the tests.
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

unset GVX_ALLOW_NO_HYPERVISOR
exec_signed="$PWD/scripts/codesign-exec.sh"
owned=$(scripts/ci-owned.sh)

# shellcheck disable=SC2086
go test -race -count=1 -exec "$exec_signed" $owned ./pkg/sentry/platform/systrap/...
go test -count=1 -timeout 60m -exec "$exec_signed" ./pkg/hostlockdown/ ./pkg/gvx/ ./e2e/

printf 'hvf tests pass: commit %s, %s, macOS %s, %s\n' \
	"$(git rev-parse HEAD)" "$(sysctl -n machdep.cpu.brand_string)" "$(sw_vers -productVersion)" "$(go version)"
