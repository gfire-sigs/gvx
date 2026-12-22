#!/usr/bin/env bash
# Copyright 2026 The gVisor Authors.
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

# Runs one stage of the guest tests of gvx-viewer. The stage client starts a small
# Linux guest and runs execprobe against it.
#
# Run it from the root of the repository: bash cmd/gvx-viewer/gate/android.sh STAGE
# GVX_RUNGVX names the program rungvx. GVX_CACHE_DIR sets the image cache.
set -euo pipefail

here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
mod=$(cd "$here/.." && pwd)
linux_image=alpine@sha256:d9e853e87e55526f6b2917df91a2115c36dd7c696a35be12163d44e6e2a4b6bc

# Git Bash must not change a guest path such as /bin/true. So each host path in an
# argument has the native form.
export MSYS_NO_PATHCONV=1

case "$(uname -s)" in
MINGW* | MSYS* | CYGWIN*) exe=".exe" ;;
*) exe="" ;;
esac

TMP=""
sandbox_pid=""

# native prints a path in the form that a native program reads.
native() {
	if command -v cygpath >/dev/null 2>&1; then
		cygpath -m "$1"
	else
		printf '%s\n' "$1"
	fi
}

# fail prints the reason of a failure, then exits with 1.
fail() {
	printf 'android gate: %s\n' "$1" >&2
	exit 1
}

# limited runs a command for at most $1 seconds, and then it kills the command.
# rungvx exec and rungvx stop have no limit while the guest does not start.
limited() {
	local end=$((SECONDS + $1)) pid
	shift
	"$@" &
	pid=$!
	while kill -0 "$pid" 2>/dev/null; do
		if [ "$SECONDS" -ge "$end" ]; then
			kill -9 "$pid" 2>/dev/null || true
			break
		fi
		sleep 0.2
	done
	wait "$pid" 2>/dev/null
}

# stop_sandbox stops the sandbox. It waits at most 30 seconds for the end, and
# then it kills the process of the sandbox.
stop_sandbox() {
	if [ -z "$sandbox_pid" ]; then
		return 0
	fi
	local end=$((SECONDS + 30))
	limited 30 "$GVX_RUNGVX" stop -S "$sock" >>"$TMP/stop.log" 2>&1 || true
	while kill -0 "$sandbox_pid" 2>/dev/null && [ "$SECONDS" -lt "$end" ]; do
		sleep 1
	done
	if kill -0 "$sandbox_pid" 2>/dev/null; then
		kill "$sandbox_pid" 2>/dev/null || true
		sleep 2
		kill -9 "$sandbox_pid" 2>/dev/null || true
	fi
	wait "$sandbox_pid" 2>/dev/null || true
	sandbox_pid=""
}

# finish runs on every exit. It stops the sandbox. After a success it removes the
# work directory. After a failure it prints the end of the sandbox log and the
# path of the work directory. A second INT or TERM does not stop it.
finish() {
	local rc=$? pid
	trap - EXIT
	trap '' INT TERM
	set +e
	stop_sandbox
	# After a signal, a command of limited can still run.
	for pid in $(jobs -p); do
		kill -9 "$pid" 2>/dev/null
	done
	if [ "$rc" -eq 0 ]; then
		if [ -n "$TMP" ]; then
			rm -rf "$TMP" 2>/dev/null
		fi
	else
		if [ -n "$TMP" ] && [ -f "$TMP/rungvx.log" ]; then
			echo "last 30 lines of the sandbox log:"
			tail -n 30 "$TMP/rungvx.log"
		fi
		if [ -n "$TMP" ]; then
			echo "work directory: $TMP"
		fi
	fi
	exit "$rc"
}
trap finish EXIT
trap 'exit 130' INT TERM

stage=${1:-}
if [ "$stage" != client ]; then
	fail "the stage is '$stage', want client"
fi
if [ -z "${GVX_RUNGVX:-}" ]; then
	fail "GVX_RUNGVX is empty, and it must name the program rungvx"
fi

work=$(mktemp -d)
TMP=$(native "$work")
printf '%s\n' "$TMP"
# A Unix socket has a path limit of about 100 bytes.
sock=$TMP/c.sock
if [ "$(printf '%s' "$sock" | wc -c)" -gt 100 ]; then
	fail "the path $sock has more than 100 bytes, so set TMPDIR to a shorter folder"
fi

args=(run --name android-gate -S "$sock")
if [ -n "${GVX_CACHE_DIR:-}" ]; then
	args+=(-cache-dir "$GVX_CACHE_DIR")
fi

(cd "$mod" && go build -o "$TMP/execprobe$exe" ./gate/execprobe)
"$GVX_RUNGVX" "${args[@]}" "$linux_image" sleep 3600 >"$TMP/rungvx.log" 2>&1 </dev/null &
sandbox_pid=$!

# started succeeds when the guest runs commands.
started() {
	limited 10 "$GVX_RUNGVX" exec -S "$sock" /bin/true >/dev/null 2>&1
}

# wait_started waits about 300 seconds at most for the guest. It stops at once
# when the sandbox ends.
wait_started() {
	local end=$((SECONDS + 300))
	until started; do
		if ! kill -0 "$sandbox_pid" 2>/dev/null; then
			fail "the sandbox ended before the guest started"
		fi
		if [ "$SECONDS" -ge "$end" ]; then
			fail "the guest did not start in 300 s"
		fi
		sleep 1
	done
}

wait_started
"$TMP/execprobe$exe" -control "$sock" || fail "execprobe failed"

stop_sandbox
echo "ANDROID-GATE-OK $stage"
