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
# Linux guest and runs execprobe against it. The other stages start Android. The stage
# panel runs each action of the control panel without a window. The stages rotation and
# early open viewer windows. They need Windows, because they close a window as the user
# does.
#
# Run it from the root of the repository: bash cmd/gvx-viewer/gate/android.sh STAGE
# GVX_RUNGVX names the program rungvx, and GVX_GPU_RENDERER names its GPU worker.
# GVX_CACHE_DIR sets the image cache. GVX_GATE_PORT sets the host port.
set -euo pipefail

here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
mod=$(cd "$here/.." && pwd)
port=${GVX_GATE_PORT:-5901}
android_image=redroid/redroid:16.0.0_64only-latest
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
viewer_pid=""
panel_pid=""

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

# wait_limited waits for the background process $2 for at most $1 seconds, and then it
# kills the process. It returns the exit code of the process.
wait_limited() {
	local end=$((SECONDS + $1)) pid=$2
	while kill -0 "$pid" 2>/dev/null; do
		if [ "$SECONDS" -ge "$end" ]; then
			kill -9 "$pid" 2>/dev/null || true
			break
		fi
		sleep 0.2
	done
	wait "$pid" 2>/dev/null
}

# limited runs a command for at most $1 seconds, and then it kills the command.
# rungvx exec and rungvx stop have no limit while the guest does not start.
limited() {
	local limit=$1
	shift
	"$@" &
	wait_limited "$limit" $!
}

# kill_viewer kills the viewer that start_viewer started.
kill_viewer() {
	if [ -n "$viewer_pid" ]; then
		kill -9 "$viewer_pid" 2>/dev/null || true
		wait "$viewer_pid" 2>/dev/null || true
		viewer_pid=""
	fi
}

# kill_panel kills the control panel that expect_panel found.
kill_panel() {
	if [ -n "$panel_pid" ]; then
		powershell "Stop-Process -Force -Id $panel_pid" >/dev/null 2>&1 || true
		panel_pid=""
	fi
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

# finish runs on every exit. It stops the viewer, its control panel, and the sandbox. After a success it
# removes the work directory. After a failure it prints the end of the sandbox log
# and the path of the work directory. A second INT or TERM does not stop it.
finish() {
	local rc=$? pid
	trap - EXIT
	trap '' INT TERM
	set +e
	kill_viewer
	kill_panel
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
case "$stage" in
client | panel) ;;
rotation | early)
	if [ -z "$exe" ]; then
		fail "the stage $stage needs Windows"
	fi
	;;
*) fail "the stage is '$stage', want client, rotation, early, or panel" ;;
esac
if [ -z "${GVX_RUNGVX:-}" ]; then
	fail "GVX_RUNGVX is empty, and it must name the program rungvx"
fi
if [ -z "${GVX_GPU_RENDERER:-}" ]; then
	fail "GVX_GPU_RENDERER is empty, and it must name the GPU worker"
fi
export GVX_GPU_RENDERER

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

# start_linux starts the small Linux guest.
start_linux() {
	guest="the Linux guest"
	"$GVX_RUNGVX" "${args[@]}" "$linux_image" sleep 3600 >"$TMP/rungvx.log" 2>&1 </dev/null &
	sandbox_pid=$!
}

# start_android starts Android with its screen server on the host port. It has no
# volume, so each run starts with empty data.
start_android() {
	guest=Android
	"$GVX_RUNGVX" "${args[@]}" -android-devices -gpu virgl \
		-p "127.0.0.1:$port:5900" "$android_image" androidboot.use_memfd=true \
		androidboot.redroid_gpu_mode=host androidboot.redroid_gpu_node=/dev/dri/renderD128 \
		androidboot.use_redroid_stream=1 androidboot.use_redroid_vnc=1 \
		>"$TMP/rungvx.log" 2>&1 </dev/null &
	sandbox_pid=$!
}

# in_guest runs a command in the guest for at most 60 seconds.
in_guest() {
	limited 60 "$GVX_RUNGVX" exec -S "$sock" "$@"
}

# boot_completed prints the property that Android sets to 1 after its boot.
boot_completed() {
	limited 10 "$GVX_RUNGVX" exec -S "$sock" /system/bin/getprop sys.boot_completed 2>/dev/null
}

# started succeeds when the guest runs commands. Android must also have completed
# its boot.
started() {
	if [ "$guest" = Android ]; then
		[ "$(boot_completed | tr -d '\r\n')" = 1 ]
	else
		limited 10 "$GVX_RUNGVX" exec -S "$sock" /bin/true >/dev/null 2>&1
	fi
}

# need_sandbox fails when the sandbox has ended.
need_sandbox() {
	kill -0 "$sandbox_pid" 2>/dev/null || fail "the sandbox ended before $guest started"
}

# wait_started waits about 300 seconds at most for the guest. It stops at once
# when the sandbox ends.
wait_started() {
	local end=$((SECONDS + 300))
	until started; do
		need_sandbox
		if [ "$SECONDS" -ge "$end" ]; then
			fail "$guest did not start in 300 s"
		fi
		sleep 1
	done
}

# within runs a command each second until it succeeds, for about $1 seconds at most.
within() {
	local end=$((SECONDS + $1))
	shift
	until "$@"; do
		if [ "$SECONDS" -ge "$end" ]; then
			return 1
		fi
		sleep 1
	done
}

# powershell runs a command of Windows PowerShell for at most 30 seconds.
powershell() {
	limited 30 powershell.exe -NoProfile -NonInteractive -Command "$1" | tr -d '\r'
}

# start_viewer opens the viewer with a window that follows Android.
start_viewer() {
	"$TMP/gvx-viewer$exe" -connect "127.0.0.1:$port" -control "$sock" -android >"$TMP/viewer.log" 2>&1 </dev/null &
	viewer_pid=$!
}

# viewer_window runs a PowerShell command with the process of the viewer in $p.
viewer_window() {
	powershell "\$p = Get-Process -Id $(cat "/proc/$viewer_pid/winpid"); $1"
}

# viewer_ended succeeds when the process of the viewer has ended.
viewer_ended() {
	! kill -0 "$viewer_pid" 2>/dev/null
}

# close_viewer sends WM_CLOSE to the window of the viewer, and it expects the exit
# code 0 within 10 seconds.
close_viewer() {
	local rc=0
	if [ "$(viewer_window '$p.CloseMainWindow()')" != True ]; then
		fail "the viewer has no window to close: $(cat "$TMP/viewer.log")"
	fi
	within 10 viewer_ended || fail "the viewer did not end in 10 s after WM_CLOSE"
	wait "$viewer_pid" || rc=$?
	viewer_pid=""
	if [ "$rc" -ne 0 ]; then
		fail "the viewer ended with the exit code $rc: $(cat "$TMP/viewer.log")"
	fi
}

# panel_shown succeeds when the viewer has a control panel with a window. The process of
# the panel is then in $panel_pid.
panel_shown() {
	panel_pid=$(viewer_window 'foreach ($c in Get-CimInstance Win32_Process -Filter "ParentProcessId=$($p.Id)") { if ((Get-Process -Id $c.ProcessId).MainWindowTitle -eq "Android controls") { $c.ProcessId } }' 2>"$TMP/powershell.log")
	[ -n "$panel_pid" ]
}

# expect_panel fails when the viewer shows no control panel within 30 seconds.
expect_panel() {
	within 30 panel_shown || fail "the viewer has no control panel: $(cat "$TMP/viewer.log")"
}

# panel_ended succeeds when the process of the control panel has ended.
panel_ended() {
	[ "$(powershell "@(Get-Process | Where-Object Id -eq $panel_pid).Count")" = 0 ]
}

# expect_no_panel fails when the control panel runs 20 seconds after the end of the viewer
# by $1, or when it wrote an error.
expect_no_panel() {
	within 20 panel_ended || fail "the control panel did not end after $1"
	panel_pid=""
	if grep '^gvx-viewer: panel: ' "$TMP/viewer.log"; then
		fail "the control panel failed before $1"
	fi
}

# has_shape succeeds when the window of the viewer has the shape $1: landscape or
# portrait. A window without a rectangle has no shape. The viewer can have no window yet,
# and PowerShell then prints only an error, to powershell.log.
has_shape() {
	[ "$(viewer_window '$ErrorActionPreference = "Stop"; Add-Type -AssemblyName UIAutomationClient; $r = [Windows.Automation.AutomationElement]::FromHandle($p.MainWindowHandle).Current.BoundingRectangle; if ($r.Width -gt $r.Height) { "landscape" } elseif ($r.Height -gt $r.Width) { "portrait" } else { "none" }' 2>"$TMP/powershell.log")" = "$1" ]
}

# logcat_runs succeeds when the logcat of a viewer runs in Android. The brackets keep
# the pattern from its own command line.
logcat_runs() {
	in_guest /system/bin/pgrep -f '[r]otation changed to' >/dev/null 2>&1
}

# expect_no_logcat fails when a logcat of a viewer runs 3 seconds after its end. pgrep
# finds nothing with the exit code 1 and no text. An error of rungvx has a text.
expect_no_logcat() {
	local rc=0
	sleep 3
	in_guest /system/bin/pgrep -f '[r]otation changed to' >"$TMP/pgrep.log" 2>&1 || rc=$?
	if [ "$rc" -ne 1 ] || [ -s "$TMP/pgrep.log" ]; then
		fail "after $1, pgrep ended with $rc, want 1 and no text for no logcat: $(cat "$TMP/pgrep.log")"
	fi
}

# has_rotation succeeds when the first display of Android has the rotation $1. awk
# reads all of the text, because an early end of the pipe is a failure.
has_rotation() {
	in_guest /system/bin/dumpsys window displays 2>/dev/null | tr -d '\r' |
		awk -v want="mRotation=$1" '/^ *mRotation=/ && !seen { seen = 1; ok = $1 == want } END { exit !ok }'
}

# screenshot writes the screen of Android to the PNG file $1.
screenshot() {
	in_guest /system/bin/screencap -p >"$1" || fail "screencap failed"
}

# is_still succeeds when two screenshots are equal. The last one is still.png.
is_still() {
	screenshot "$TMP/before.png"
	sleep 2
	screenshot "$TMP/still.png"
	"$TMP/comparepng$exe" "$TMP/before.png" "$TMP/still.png" >/dev/null
}

# rotate turns the screen of Android to the rotation $1 and waits for a still picture.
rotate() {
	in_guest /system/bin/cmd window user-rotation lock "$1" || fail "cmd window failed"
	within 20 has_rotation "$1" || fail "Android did not turn to the rotation $1"
	within 60 is_still || fail "the screen of Android does not become still"
}

# point presses at the point $3,$4 of Android with the device $1 in the rotation $2.
# It adds the device and the rotation to wrong_points when the point is wrong.
point() {
	in_guest /system/bin/input keyevent HOME || fail "input failed"
	sleep 1
	limited 90 "$TMP/pointer$exe" -connect "127.0.0.1:$port" -control "$sock" \
		-device "$1" -rotation "$2" -x "$3" -y "$4" || wrong_points+=" $1/$2"
}

# show_pointer turns the pointer display of Android on with 1 and off with 0.
show_pointer() {
	in_guest /system/bin/settings put system pointer_location "$1" || fail "settings failed"
	sleep 1
}

# expect_points fails when a call of point found a wrong point.
expect_points() {
	if [ -n "$wrong_points" ]; then
		fail "the pointer failed for DEVICE/ROTATION:$wrong_points"
	fi
}

# expect_snapshot compares the snapshot of the viewer with the screen of Android in the
# rotation $1. The other arguments are flags of the viewer. Android can still move its
# icons after the last still picture. So a different snapshot is a failure only when
# Android shows the same screen before and after it.
expect_snapshot() {
	local n=$1 try
	shift
	for try in 1 2 3 4 5; do
		limited 90 "$TMP/gvx-viewer$exe" -connect "127.0.0.1:$port" -control "$sock" -android -snapshot "$TMP/viewer-$n.png" "$@" ||
			fail "the snapshot with the rotation $n failed"
		screenshot "$TMP/after.png"
		if "$TMP/comparepng$exe" "$TMP/viewer-$n.png" "$TMP/after.png"; then
			return 0
		fi
		if "$TMP/comparepng$exe" "$TMP/still.png" "$TMP/after.png" >/dev/null; then
			fail "the snapshot with the rotation $n differs from the screen of Android"
		fi
		echo "the screen of Android changed during the snapshot $try with the rotation $n"
		mv "$TMP/after.png" "$TMP/still.png"
	done
	fail "the screen of Android changed during each of 5 snapshots"
}

# rotation_stage compares the picture and the input of the viewer with Android in
# each rotation. It also turns Android while a viewer runs, and it verifies the end of
# logcat.
rotation_stage() {
	local n since
	in_guest /system/bin/cmd window fixed-to-user-rotation enabled || fail "cmd window failed"
	# With animations, the icons of the home screen can move for about two seconds after a
	# new screen connection.
	for n in window_animation_scale transition_animation_scale animator_duration_scale; do
		in_guest /system/bin/settings put global "$n" 0 || fail "settings failed"
	done

	for n in 1 2 3; do
		rotate "$n"
		if [ "$n" -eq 1 ]; then
			expect_snapshot "$n" -snapshot-after 0s
		else
			expect_snapshot "$n"
		fi
	done

	# The viewer must start correctly after an event and 200 other lines of the same tag.
	# Four loops write them at the same time, because logcat reads only the last 10
	# seconds. dumpsys gives this rotation too, so the turn alone proves no event.
	rotate 0
	since=$SECONDS
	in_guest /system/bin/sh -c 'cmd window user-rotation lock 1; for j in 1 2 3 4; do (i=0; while [ $i -lt 50 ]; do log -p i -t WindowManager "gate line $j $i"; i=$((i + 1)); done) & done; wait' ||
		fail "the log lines failed"
	start_viewer
	within 30 logcat_runs || fail "the viewer started no logcat"
	if [ $((SECONDS - since)) -ge 10 ]; then
		fail "logcat started $((SECONDS - since)) s after the event, and the test needs less than 10 s"
	fi
	within 30 has_shape landscape || fail "the window of the viewer did not turn: $(cat "$TMP/viewer.log")"
	expect_panel
	# The viewer knows the rotation 1 now. It asks dumpsys again only after a new start of
	# logcat. So an event of logcat must turn the window.
	in_guest /system/bin/cmd window user-rotation lock 0 || fail "cmd window failed"
	within 20 has_shape portrait || fail "the window of the viewer did not follow a new rotation: $(cat "$TMP/viewer.log")"
	close_viewer
	expect_no_panel "WM_CLOSE"
	expect_no_logcat "WM_CLOSE"

	start_viewer
	within 60 logcat_runs || fail "the second viewer started no logcat: $(cat "$TMP/viewer.log")"
	expect_panel
	kill_viewer
	expect_no_panel "the kill of the viewer"
	expect_no_logcat "the kill of the viewer"

	limited 180 "$TMP/viewer.test$exe" -test.run '^TestGuestInputEnd$' -test.v -guest-control "$sock" ||
		fail "a logcat stays after the end of its input"

	wrong_points=""
	show_pointer 1
	for n in 1 2 3; do
		rotate "$n"
		if [ "$n" -eq 2 ]; then
			point mouse "$n" 200 900
			point touch "$n" 200 900
		else
			point mouse "$n" 900 200
			point touch "$n" 900 200
		fi
	done
	show_pointer 0
	expect_points
}

# has_devices succeeds when Android has its own input device first and the touch
# screen of the viewer second.
has_devices() {
	in_guest /system/bin/getevent -i >"$TMP/devices.log" 2>&1 || true
	[ "$(tr -d '\r' <"$TMP/devices.log" | awk '
		/^add device/ { path = $4 }
		/^ +name:/ { sub(/^ +name: +/, ""); print path, $0 }
	' | grep -cE '^/dev/input/(event0 "redroid vinput"|event1 "gvx touchscreen")$')" -eq 2 ]
}

# early_stage starts the viewer during the boot of Android. The viewer must not take
# the place of the first input device.
early_stage() {
	local end=$((SECONDS + 60)) text
	until text=$(boot_completed); do
		need_sandbox
		if [ "$SECONDS" -ge "$end" ]; then
			fail "Android ran no command in 60 s"
		fi
		sleep 1
	done
	if [ "$(printf '%s' "$text" | tr -d '\r')" = 1 ]; then
		fail "the viewer started too late"
	fi
	start_viewer
	wait_started
	if viewer_ended; then
		fail "the viewer ended during the boot: $(cat "$TMP/viewer.log")"
	fi
	within 30 has_devices || fail "the input devices are wrong: $(cat "$TMP/devices.log")"
	expect_panel
	close_viewer
	expect_no_panel "WM_CLOSE"

	wrong_points=""
	show_pointer 1
	point mouse 0 200 900
	point touch 0 200 900
	show_pointer 0
	expect_points
}

# gives succeeds when a line of the output of a command in the guest has the pattern $1.
# The file guest.log keeps the output.
gives() {
	local pattern=$1
	shift
	in_guest "$@" 2>&1 | tr -d '\r' >"$TMP/guest.log" || return 1
	grep -qE -- "$pattern" "$TMP/guest.log"
}

# expect fails when a command in the guest does not give the pattern $2 within 20
# seconds. $1 names the action.
expect() {
	local what=$1
	shift
	within 20 gives "$@" || fail "$what: guest.log has no line with '$1' from the command: ${*:2}"
}

# action runs one action of the control panel and prints the status line of the panel.
action() {
	limited 200 "$TMP/actions$exe" -control "$sock" -out "$TMP/files" "$@" >"$TMP/action.log" ||
		fail "the action '$*' failed"
	cat "$TMP/action.log"
}

# expect_front fails when the activity $2 does not come to the front of Android.
expect_front() {
	expect "$1" "topResumedActivity=.*$2" /system/bin/dumpsys activity activities
	sleep 2
}

# music_volume prints the volume of the music.
music_volume() {
	in_guest /system/bin/cmd media_session volume --stream 3 --get | tr -d '\r' | sed -n 's/.*volume is \([0-9][0-9]*\).*/\1/p'
}

# expect_volume presses the volume key $1 two times. The first press only shows the
# volume, so the second one must change it from $2 to $3. The screen must show no volume
# before the first press.
expect_volume() {
	local now
	sleep 6
	action key "$1"
	sleep 1
	action key "$1"
	sleep 1
	now=$(music_volume)
	if [ "$now" != "$3" ]; then
		fail "$1: the volume is '$now' after two presses, and it was $2, want $3"
	fi
}

# open_settings opens a page of the settings app. $1 is the end of the intent, and $2 is
# the end of the activity.
open_settings() {
	in_guest /system/bin/am start -W -a "android.settings.$1" >/dev/null || fail "am start failed"
	expect_front "the page $1" "$2"
}

# panel_keys tests the keys of the panel except Power.
panel_keys() {
	local home='[Ll]auncher' settings=SettingsHomepageActivity volume
	open_settings SETTINGS "$settings"
	open_settings DISPLAY_SETTINGS DisplaySettingsActivity
	action key Back
	expect_front Back "$settings"
	action key Overview
	expect_front Overview "$home"
	action key Back
	expect_front "Back after Overview" "$settings"
	action key Home
	expect_front Home "$home"
	action key Back
	sleep 3
	gives "topResumedActivity=.*$home" /system/bin/dumpsys activity activities ||
		fail "the launcher did not stay after Home and Back"

	volume=$(music_volume)
	if [ -z "$volume" ]; then
		fail "Android gave no volume"
	fi
	expect_volume "Volume up" "$volume" $((volume + 1))
	expect_volume "Volume down" $((volume + 1)) "$volume"
}

# png_size prints the size of the PNG file $1 in the form 1280x720.
png_size() {
	od -An -v -tu1 -j16 -N8 "$1" | awk '{ print ($1 * 256 + $2) * 65536 + $3 * 256 + $4 "x" ($5 * 256 + $6) * 65536 + $7 * 256 + $8 }'
}

# expect_rotation fails when Android does not turn to the rotation $2.
expect_rotation() {
	within 20 has_rotation "$2" || fail "$1: Android did not turn to the rotation $2"
}

# panel_rotation tests the buttons of the rotation. The launcher is in front.
panel_rotation() {
	local size
	expect_rotation "the start" 0
	action rotate left
	expect_rotation "Rotate left" 1
	action rotate right
	expect_rotation "Rotate right" 0
	action rotate left
	expect_rotation "Rotate left again" 1
	screenshot "$TMP/turned.png"
	size=$(png_size "$TMP/turned.png")
	if [ "$size" != 1280x720 ]; then
		fail "the screen has the size $size in the rotation 1, want 1280x720"
	fi
	action rotate automatic
	expect_rotation Automatic 0
	expect Automatic '^free$' /system/bin/cmd window user-rotation
}

# has_density succeeds when wm density gives only the lines $1.
has_density() {
	[ "$(in_guest /system/bin/wm density | tr -d '\r')" = "$1" ]
}

# expect_profile applies the profile $1. The screen must then have the size $2, and wm
# density must give the lines $3.
expect_profile() {
	action profile "$1"
	expect "the profile $1" "cur=$2( |\$)" /system/bin/dumpsys window displays
	within 20 has_density "$3" || fail "the profile $1: wm density does not give '$3'"
}

# panel_profiles tests each profile and the reset.
panel_profiles() {
	local device="Physical density: 320" high=$'\nOverride density: 420'
	expect_profile Phone 1080x2400 "$device$high"
	expect_profile "Small phone" 720x1280 "$device"
	expect_profile Tablet 1600x2560 "$device"
	expect_profile "Foldable open" 2208x1840 "$device$high"
	expect_profile Default 720x1280 "$device"
}

# panel_location tests the location. The mark [mock] must first be there, so its absence
# after Clear has a meaning.
panel_location() {
	local name
	action location 37.5 127.25
	for name in gps network; do
		expect "the location of $name" "last location=.*$name 37\.500000,127\.250000" /system/bin/dumpsys location
	done
	expect "the location" '\[mock\]' /system/bin/dumpsys location
	action location clear
	gives 'last location' /system/bin/dumpsys location || fail "dumpsys location failed after Clear"
	if grep -qF '[mock]' "$TMP/guest.log"; then
		fail "a provider has the mark [mock] after Clear, see guest.log"
	fi
}

# expect_battery fails when the battery does not have the level $2, the status $3, and
# the charger $4.
expect_battery() {
	expect "$1" "^ *level: $2\$" /system/bin/dumpsys battery
	expect "$1" "^ *status: $3\$" /system/bin/dumpsys battery
	expect "$1" "^ *AC powered: $4\$" /system/bin/dumpsys battery
}

# panel_battery tests the battery. The battery of this Android has the level 0 and the
# status 1, which is an unknown one.
panel_battery() {
	action battery 37 Discharging
	expect_battery Discharging 37 3 false
	action battery 37 Charging
	expect_battery Charging 37 2 true
	action battery reset
	expect "the reset of the battery" '^ *level: 0$' /system/bin/dumpsys battery
	expect "the reset of the battery" '^ *status: 1$' /system/bin/dumpsys battery
}

# recordings prints the names of the files with the text gvx-record- in the guest.
recordings() {
	in_guest /system/bin/find /data/local/tmp -name '*gvx-record-*' | tr -d '\r' | sed 's,.*/,,' | sort
}

# panel_old_recordings tests the removal of the old recordings. The start of the panel
# must remove only the old file with the name of a recording.
panel_old_recordings() {
	local dir=/data/local/tmp id=0123456789abcdef left
	local old=gvx-record-20200101-000000-$id.mp4
	local fresh=(gvx-record-20261222-205500-$id.mp4 gvx-record-20261222-205501-$id.mp4)
	local other=(gvx-record-note.mp4 "my-$old" "x$old")
	in_guest /system/bin/touch "${fresh[@]/#/$dir/}" || fail "touch failed"
	in_guest /system/bin/touch -d "2020-01-01 00:00:00" "$dir/$old" "${other[@]/#/$dir/}" || fail "touch failed"
	action start
	left=$(recordings) || fail "find failed"
	if [ "$left" != "$(printf '%s\n' "${fresh[@]}" "${other[@]}" | sort)" ]; then
		fail "the start of the panel left these files, want all files except $old: $left"
	fi
	in_guest /system/bin/rm "${fresh[@]/#/$dir/}" "${other[@]/#/$dir/}" || fail "rm failed"
}

# panel_record tests the recording. Android writes a frame only after a change of the
# screen, so the notifications move during the recording.
panel_record() {
	local pid n left
	"$TMP/actions$exe" -control "$sock" -out "$TMP/files" record >"$TMP/action.log" &
	pid=$!
	for n in 1 2 3 4; do
		in_guest /system/bin/cmd statusbar expand-notifications || fail "cmd statusbar failed"
		sleep 1
		in_guest /system/bin/cmd statusbar collapse || fail "cmd statusbar failed"
		sleep 1
	done
	wait_limited 200 "$pid" || fail "the action 'record' failed"
	cat "$TMP/action.log"
	left=$(recordings) || fail "find failed"
	if [ -n "$left" ]; then
		fail "the guest still has the recording $left"
	fi
}

# panel_screenshot tests the second of two screenshots with another screen.
panel_screenshot() {
	local path
	in_guest /system/bin/input keyevent HOME || fail "input failed"
	expect_front "the key HOME" '[Ll]auncher'
	action screenshot
	open_settings SETTINGS SettingsHomepageActivity
	within 60 is_still || fail "the screen of Android does not become still"
	action screenshot
	path=$(sed 's/^Screenshot: //' "$TMP/action.log")
	screenshot "$TMP/screen.png"
	"$TMP/comparepng$exe" "$path" "$TMP/screen.png" || fail "the screenshot of the panel differs from the screen of Android"
}

# panel_pause tests the button of the sandbox. After the program ends, the pause stays.
panel_pause() {
	action pause
	if in_guest /system/bin/getprop sys.boot_completed >"$TMP/guest.log" 2>&1 ||
		! grep -qF ALREADY_PAUSED "$TMP/guest.log"; then
		fail "the sandbox is not paused: $(cat "$TMP/guest.log")"
	fi
	action continue
	expect Continue '^1$' /system/bin/getprop sys.boot_completed
}

# panel_stage runs each action of the control panel, and it reads the effect with other
# commands of Android.
panel_stage() {
	# The screen must stay on without an input.
	in_guest /system/bin/settings put system screen_off_timeout 1800000 || fail "settings failed"
	within 60 is_still || fail "the screen of Android does not become still"
	panel_keys
	panel_rotation
	panel_profiles
	panel_location
	panel_battery
	panel_old_recordings
	panel_record
	panel_screenshot
	action key Power
	expect Power 'mWakefulness=Asleep' /system/bin/dumpsys power
	action key Power
	expect "Power again" 'mWakefulness=Awake' /system/bin/dumpsys power
	panel_pause
}

case "$stage" in
client)
	(cd "$mod" && go build -o "$TMP/execprobe$exe" ./gate/execprobe)
	start_linux
	wait_started
	"$TMP/execprobe$exe" -control "$sock" || fail "execprobe failed"
	;;
panel)
	(cd "$mod" && go build -o "$TMP/actions$exe" ./gate/actions && go build -o "$TMP/comparepng$exe" ./gate/comparepng)
	start_android
	wait_started
	panel_stage
	;;
*)
	(cd "$mod" && go build -o "$TMP/gvx-viewer$exe" . && go build -o "$TMP/pointer$exe" ./gate/pointer &&
		go build -o "$TMP/comparepng$exe" ./gate/comparepng && go test -c -o "$TMP/viewer.test$exe" .)
	start_android
	if [ "$stage" = early ]; then
		early_stage
	else
		wait_started
		rotation_stage
	fi
	;;
esac

stop_sandbox
echo "ANDROID-GATE-OK $stage"
