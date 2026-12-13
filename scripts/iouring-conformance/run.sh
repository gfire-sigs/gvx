#!/usr/bin/env bash
# Runs the Linux 6.18 io_uring equivalence and conformance suite.
#
# Tiers:
#   --tier=fast : strict Linux parity and regression tests under -race (PR gate)
#   --tier=full : complete pkg/sentry/iouring race suite + differential/liburing
#                 oracle verification once Wave 2+ syscalls are wired in rungvx
#
# Known unimplemented Wave 2/3 cases are tracked in known-failures.txt so
# regressions fail immediately while expected gaps stay explicit.
set -euo pipefail

root=$(cd "$(dirname "$0")/../.." && pwd)
cd "$root"

tier="fast"
while [ $# -gt 0 ]; do
	case "$1" in
		--tier=*)
			tier="${1#--tier=}"
			;;
		--tier)
			if [ $# -lt 2 ]; then
				echo "usage: $0 [--tier fast|full]" >&2
				exit 2
			fi
			shift
			tier="$1"
			;;
		*)
			echo "usage: $0 [--tier fast|full]" >&2
			exit 2
			;;
	esac
	shift
done

if [ "$tier" != "fast" ] && [ "$tier" != "full" ]; then
	echo "iouring-conformance: invalid tier '$tier' (want fast or full)" >&2
	exit 2
fi

known_file="scripts/iouring-conformance/known-failures.txt"
if [ ! -f "$known_file" ]; then
	echo "iouring-conformance: missing $known_file" >&2
	exit 1
fi

# Validate known-failures.txt format (non-comment lines: <case-id> <non-empty reason>).
bad_lines=$(grep -nEv '^[[:space:]]*(#|$)|^[A-Za-z0-9_./-]+[[:space:]]+[^[:space:]].*' "$known_file" || true)
if [ -n "$bad_lines" ]; then
	echo "iouring-conformance: malformed entries in $known_file:" >&2
	echo "$bad_lines" >&2
	exit 1
fi

race_flag=()
if [ "${IOURING_CONFORMANCE_RACE:-1}" = "1" ]; then
	race_flag=(-race)
fi

if [ "$tier" = "fast" ]; then
	echo "=== io_uring Linux 6.18 parity & regression suite (fast tier) ==="
	go test "${race_flag[@]}" -count=1 -timeout=10m \
		-run 'TestLinuxParity|TestShutdownDrainsHardlinkBehindClosedWorkerGate|TestRestoredTimerDestroySafeResumesUninitTimer|TestQuiesceScrubsDeadBufferAndPbufRingMMs|TestRingDeniesSCMRights|TestPostRemoteCQEDeferTaskrunPendingCountBalanced|TestSharedMemoryRegionsRespectHostAllocAlign|TestRestrictionsWideSQEOpMaskAbove63|TestPbufRingOutOfOrderRecycleAndStatusHead|TestPbufRingPoisonEntryConsumedNotWedged|TestImmediateLinkTimeoutPostsMasterBeforeTimeout|TestTimeoutUpdateRacesCountTargetCompletion|TestPollAddMultiNonPollableFileCompletesImmediately|TestTwoRingEventFDMultishotCycleTerminates|TestPopChainRollsBackAtomicallyOnMidChainBacklogFull|TestGetIssueErrPreservesUnmappedErrno|TestTimeoutRemoveRejectsInvalidFlagsAndDurationOverflow' \
		./pkg/sentry/iouring/...
else
	echo "=== io_uring full Linux 6.18 parity & engine suite (full tier) ==="
	go test "${race_flag[@]}" -count=1 -timeout=15m ./pkg/sentry/iouring/...
fi

# Auto-detect Wave 2+ syscall wiring in non-test, non-comment Go sources under
# pkg/sentry/syscalls/linux/. Once wired, run guest differential tests with
# platform-appropriate execution flags (matching ci.yml).
if grep -rnE '^[[:space:]]*[^/].*iouring\.New\(' --include='*.go' --exclude='*_test.go' pkg/sentry/syscalls/linux/ >/dev/null 2>&1; then
	echo "=== Wave 2+ io_uring syscalls detected: running guest differential tests ==="
	extra_flags=()
	if [ "$(go env GOOS)" = "darwin" ]; then
		export GVX_ALLOW_NO_HYPERVISOR=1
		extra_flags=(-exec "$root/scripts/codesign-exec.sh")
	fi
	GVX_E2E_OFFLINE=1 go test "${race_flag[@]}" "${extra_flags[@]}" -count=1 -timeout=15m -run 'TestIOUring' ./pkg/gvx/... ./e2e/...
else
	echo "=== Wave 1 engine-only stage: guest syscall differential harness armed and waiting for Wave 2 wiring ==="
fi
