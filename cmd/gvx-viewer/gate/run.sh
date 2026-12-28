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

# Runs the VNC guest gate of gvx-viewer. The gate starts a Debian guest with an
# X server, runs the viewer against it, and compares pixels of the snapshot. It
# then sends input with sendkeys and reads the event log of the guest.
#
# Run it from the root of the repository: bash cmd/gvx-viewer/gate/run.sh
# GVX_CACHE_DIR sets the image cache. GVX_GATE_PORT sets the host port.
set -euo pipefail

here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
root=$(cd "$here/../../.." && pwd)
mod="$root/cmd/gvx-viewer"
port=${GVX_GATE_PORT:-5901}

case "$(uname -s)" in
MINGW* | MSYS* | CYGWIN*) exe=".exe" ;;
*) exe="" ;;
esac

TMP=""
guest_pid=""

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
	printf 'viewer gate: %s\n' "$1" >&2
	exit 1
}

# stop_guest writes the stop file. It waits at most 30 seconds for the guest, and
# it kills the guest when the guest still runs.
stop_guest() {
	if [ -z "$guest_pid" ]; then
		return 0
	fi
	: >"$TMP/out/stop"
	local i=0
	while kill -0 "$guest_pid" 2>/dev/null && [ "$i" -lt 30 ]; do
		sleep 1
		i=$((i + 1))
	done
	if kill -0 "$guest_pid" 2>/dev/null; then
		kill "$guest_pid" 2>/dev/null || true
		sleep 2
		kill -9 "$guest_pid" 2>/dev/null || true
	fi
	wait "$guest_pid" 2>/dev/null || true
}

# finish runs on every exit. It stops the guest. After a success it removes the
# work directory. After a failure it prints the end of the guest log and the path
# of the work directory.
finish() {
	local rc=$?
	trap - EXIT
	set +e
	stop_guest
	if [ "$rc" -eq 0 ]; then
		if [ -n "$TMP" ]; then
			rm -rf "$TMP" 2>/dev/null
		fi
	else
		if [ -n "$TMP" ] && [ -f "$TMP/rungvx.log" ]; then
			echo "last 30 lines of the guest log:"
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

TMP=$(mktemp -d)
printf '%s\n' "$TMP"
mkdir -p "$TMP/out"

# wait_ready waits at most 300 seconds for GUEST-READY in the guest log. It stops at
# once when the guest ends or when the log holds GUEST-FAILED.
wait_ready() {
	local i=0
	while ! grep -q 'GUEST-READY' "$TMP/rungvx.log" 2>/dev/null; do
		if grep -q 'GUEST-FAILED' "$TMP/rungvx.log" 2>/dev/null; then
			fail "the guest failed before it was ready"
		fi
		if ! kill -0 "$guest_pid" 2>/dev/null; then
			fail "the guest ended before it was ready"
		fi
		if [ "$i" -ge 300 ]; then
			fail "the guest was not ready after 300 seconds"
		fi
		sleep 1
		i=$((i + 1))
	done
}

(cd "$root" && go build -o "$TMP/rungvx$exe" ./cmd/rungvx)
(cd "$mod" && GOWORK=off go build -o "$TMP/gvx-viewer$exe" . &&
	GOWORK=off go build -o "$TMP/checkpng$exe" ./gate/checkpng &&
	GOWORK=off go build -o "$TMP/sendkeys$exe" ./gate/sendkeys)

cp "$here/guest.sh" "$TMP/out/guest.sh"
cache_args=()
if [ -n "${GVX_CACHE_DIR:-}" ]; then
	cache_args=(-cache-dir "$GVX_CACHE_DIR")
fi
MSYS_NO_PATHCONV=1 "$TMP/rungvx$exe" ${cache_args[@]+"${cache_args[@]}"} \
	-net nat -p "127.0.0.1:$port:5901" \
	--mount "type=bind,src=$(native "$TMP/out"),dst=/out" \
	--entrypoint /bin/sh debian:trixie /out/guest.sh \
	>"$TMP/rungvx.log" 2>&1 </dev/null &
guest_pid=$!
wait_ready

# run_viewer takes the snapshot. A run that takes more than 120 seconds fails.
run_viewer() {
	local -a limit=()
	if command -v timeout >/dev/null 2>&1; then
		limit=(timeout 120)
	fi
	"${limit[@]+"${limit[@]}"}" "$TMP/gvx-viewer$exe" -connect "127.0.0.1:$port" \
		-snapshot "$(native "$TMP/out.png")" -snapshot-after 5s
}
if ! run_viewer; then
	fail "the viewer did not write the snapshot"
fi

png=$(native "$TMP/out.png")
if ! "$TMP/checkpng$exe" "$png" 600 440 336699 1; then
	fail "the pixel at 600, 440 is not the root colour"
fi
if ! "$TMP/checkpng$exe" "$png" 150 100 ffffff 1; then
	fail "the pixel at 150, 100 is not the window colour"
fi
if ! "$TMP/checkpng$exe" "$png" 0 0 336699 1; then
	fail "the pixel at 0, 0 is not the root colour"
fi
if ! "$TMP/checkpng$exe" "$png" 639 479 336699 1; then
	fail "the pixel at 639, 479 is not the root colour"
fi

if ! "$TMP/sendkeys$exe" "127.0.0.1:$port"; then
	fail "sendkeys did not get the frame reply of the server"
fi

# xev_logged succeeds when the xev log holds a key press of the letter a and a
# button press. The keysym line follows the KeyPress line within four lines.
xev_logged() {
	awk '
		/^KeyPress event/ { press = NR }
		press && NR - press <= 4 && /keysym 0x61, a\)/ { key = 1 }
		/^ButtonPress event/ { button = 1 }
		END { exit !(key && button) }
	' "$1"
}

i=0
until xev_logged "$TMP/out/xev.log" 2>/dev/null; do
	if [ "$i" -ge 10 ]; then
		fail "the xev log lacks the key press of a or the button press"
	fi
	sleep 1
	i=$((i + 1))
done

: >"$TMP/out/stop"
echo "VIEWER-GATE-OK"
