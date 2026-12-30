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
# panel runs each action of the control panel without a window. The stage drop sends files as
# a drop on the window of the viewer, also without a window. The stage helper tests the
# sound, the clipboard, and the microphone, also without a window. The stage bluetooth
# starts two Androids and joins their Bluetooth, also without a window. The stages rotation
# and early open viewer windows. They need Windows, because they close a window as the user
# does.
#
# Run it from the root of the repository: bash cmd/gvx-viewer/gate/android.sh STAGE
# GVX_RUNGVX names the program rungvx, and GVX_GPU_RENDERER names its GPU worker.
# GVX_CACHE_DIR sets the image cache. GVX_GATE_PORT sets the host port.
set -euo pipefail
export GOWORK=off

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
sock=""
sandbox_pid=""
# The stage bluetooth has another sandbox, see swap_sandbox.
other_sock=""
other_pid=""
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

# swap_sandbox makes the functions use the other sandbox.
swap_sandbox() {
	local path=$sock pid=$sandbox_pid
	sock=$other_sock
	sandbox_pid=$other_pid
	other_sock=$path
	other_pid=$pid
}

# stop_sandboxes stops both sandboxes.
stop_sandboxes() {
	stop_sandbox
	swap_sandbox
	stop_sandbox
}

# finish runs on every exit. It stops the viewer, its control panel, and the sandboxes. After a success it
# removes the work directory. After a failure it prints the end of each sandbox log
# and the path of the work directory. A second INT or TERM does not stop it.
finish() {
	local rc=$? pid log
	trap - EXIT
	trap '' INT TERM
	set +e
	kill_viewer
	kill_panel
	stop_sandboxes
	# After a signal, a command of limited can still run.
	for pid in $(jobs -p); do
		kill -9 "$pid" 2>/dev/null
	done
	if [ "$rc" -eq 0 ]; then
		if [ -n "$TMP" ]; then
			rm -rf "$TMP" 2>/dev/null
		fi
	else
		if [ -n "$TMP" ]; then
			for log in "$TMP"/*.sock.log; do
				if [ -f "$log" ]; then
					echo "last 30 lines of the sandbox log $log:"
					tail -n 30 "$log"
				fi
			done
			echo "work directory: $TMP"
		fi
	fi
	exit "$rc"
}
trap finish EXIT
trap 'exit 130' INT TERM

stage=${1:-}
case "$stage" in
client | panel | drop | helper | bluetooth) ;;
rotation | early)
	if [ -z "$exe" ]; then
		fail "the stage $stage needs Windows"
	fi
	;;
*) fail "the stage is '$stage', want client, rotation, early, panel, drop, helper, or bluetooth" ;;
esac
if [ -z "${GVX_RUNGVX:-}" ]; then
	fail "GVX_RUNGVX is empty, and it must name the program rungvx"
fi
if [ "$stage" != client ] && [ -z "${GVX_GPU_RENDERER:-}" ]; then
	fail "GVX_GPU_RENDERER is empty, and it must name the GPU worker"
fi
export GVX_GPU_RENDERER

work=$(mktemp -d)
TMP=$(native "$work")
printf '%s\n' "$TMP"
# A Unix socket has a path limit of about 100 bytes.
sock=$TMP/c.sock
other_sock=$TMP/o.sock
if [ "$(printf '%s' "$sock" | wc -c)" -gt 100 ]; then
	fail "the path $sock has more than 100 bytes, so set TMPDIR to a shorter folder"
fi

args=(run --name android-gate)
if [ -n "${GVX_CACHE_DIR:-}" ]; then
	args+=(-cache-dir "$GVX_CACHE_DIR")
fi

# start_linux starts the small Linux guest.
start_linux() {
	guest="the Linux guest"
	"$GVX_RUNGVX" "${args[@]}" -S "$sock" "$linux_image" sleep 3600 >"$sock.log" 2>&1 </dev/null &
	sandbox_pid=$!
}

# start_android starts Android with its screen server on the host port. It has no
# volume for its data, so each run starts with empty data. In the stage panel, the device folds.
start_android() {
	guest=Android
	if [ "$stage" = panel ]; then
		args+=(-v "$(native "$mod")/device/foldable.xml:/data/system/devicestate/device_state_configuration.xml:ro")
	fi
	"$GVX_RUNGVX" "${args[@]}" -S "$sock" -android-devices -gpu virgl \
		-p "127.0.0.1:$port:5900" "$android_image" androidboot.use_memfd=true \
		androidboot.redroid_gpu_mode=host androidboot.redroid_gpu_node=/dev/dri/renderD128 \
		androidboot.use_redroid_stream=1 androidboot.use_redroid_vnc=1 \
		>"$sock.log" 2>&1 </dev/null &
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

# has_panel_windows succeeds when $1 windows have the title of the control panel. They belong
# to a browser.
has_panel_windows() {
	[ "$(powershell 'Add-Type -AssemblyName UIAutomationClient, UIAutomationTypes; $title = New-Object Windows.Automation.PropertyCondition ([Windows.Automation.AutomationElement]::NameProperty), "Android controls"; [Windows.Automation.AutomationElement]::RootElement.FindAll([Windows.Automation.TreeScope]::Children, $title).Count' 2>"$TMP/powershell.log")" = "$1" ]
}

# need_no_panel fails when a control panel is open before the start of the sandbox.
need_no_panel() {
	has_panel_windows 0 || fail "close each window with the title Android controls first"
}

# panel_shown succeeds when the viewer has a control panel, and a browser shows its window. The
# process of the panel is then in $panel_pid.
panel_shown() {
	panel_pid=$(viewer_window 'Get-CimInstance Win32_Process -Filter "ParentProcessId=$($p.Id)" | Where-Object CommandLine -match " panel " | ForEach-Object ProcessId' 2>"$TMP/powershell.log")
	[ -n "$panel_pid" ] && has_panel_windows 1
}

# panel_beside succeeds when the window of the control panel is beside that of the viewer and does
# not have the keyboard focus. The panel can be higher than a viewer that is low on its monitor. A
# new window of a browser can first take the focus.
panel_beside() {
	[ "$(viewer_window '$ErrorActionPreference = "Stop"; Add-Type -AssemblyName UIAutomationClient, UIAutomationTypes; Add-Type -Namespace Gate -Name User32 -MemberDefinition "[DllImport(`"user32.dll`")] public static extern IntPtr GetForegroundWindow();"; $title = New-Object Windows.Automation.PropertyCondition ([Windows.Automation.AutomationElement]::NameProperty), "Android controls"; $panel = [Windows.Automation.AutomationElement]::RootElement.FindFirst([Windows.Automation.TreeScope]::Children, $title).Current; $a = $panel.BoundingRectangle; $b = [Windows.Automation.AutomationElement]::FromHandle($p.MainWindowHandle).Current.BoundingRectangle; $space = [Math]::Max($a.Left - $b.Right, $b.Left - $a.Right); $focus = [Gate.User32]::GetForegroundWindow() -eq [IntPtr]$panel.NativeWindowHandle; [Console]::Error.WriteLine("viewer $b, panel $a, space $space, focus $focus"); $space -gt -20 -and $space -lt 60 -and $a.Top -lt $b.Top + 20 -and $a.Bottom -gt $b.Top -and -not $focus' 2>"$TMP/powershell.log")" = True ]
}

# expect_panel fails when the viewer shows no control panel within 30 seconds, or when the panel is
# not in its place 2 seconds later.
expect_panel() {
	within 30 panel_shown || fail "the viewer has no control panel: $(cat "$TMP/viewer.log")"
	sleep 2
	panel_beside || fail "the control panel is not beside the viewer, or it has the focus: $(cat "$TMP/powershell.log")"
}

# panel_ended succeeds when the process of the control panel has ended and its window is
# closed. Only a page with a connection to the process closes its window at the end.
panel_ended() {
	[ "$(powershell "@(Get-Process | Where-Object Id -eq $panel_pid).Count")" = 0 ] && has_panel_windows 0
}

# expect_no_panel fails when the control panel is open 20 seconds after the end of the viewer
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
	limited "${action_limit:-200}" "$TMP/actions$exe" -control "$sock" -out "$TMP/files" "$@" >"$TMP/action.log" ||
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

# expect_posture gives the device the posture $1. Android must then have the device state $2 and a
# screen with the size $3.
expect_posture() {
	action posture "$1"
	expect "the posture $1" "^$2\$" /system/bin/cmd device_state print-state
	expect "the posture $1" "cur=$3( |\$)" /system/bin/dumpsys window displays
}

# panel_postures folds the device and opens it. After a restart of Android, a closed device has its
# size but not its state, and the start of the panel gives the state back.
panel_postures() {
	expect "the start" '^0$' /system/bin/cmd device_state print-state
	expect_posture "Half open" 1 720x1280
	expect_posture Closed 2 1080x2092
	in_guest /system/bin/cmd device_state state 0 || fail "cmd device_state failed"
	action start
	expect "the start with a closed device" '^2$' /system/bin/cmd device_state print-state
	expect_posture Open 0 720x1280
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

# panel_route tests a route with three places at 0, 40, and 60 seconds and with the speed 2. The
# second place must be there while the route plays, and the last one after its end.
panel_route() {
	local pid name
	{
		printf '<gpx><trk><trkseg>'
		for name in 37.51,127.01,00:00 37.52,127.02,00:40 37.53,127.03,01:00; do
			printf '<trkpt lat="%s" lon="%s"><time>2026-01-02T03:%sZ</time></trkpt>' $(echo "$name" | tr , ' ')
		done
		printf '</trkseg></trk></gpx>'
	} >"$TMP/route.gpx"
	"$TMP/actions$exe" -control "$sock" -out "$TMP/files" route "$TMP/route.gpx" 2 >"$TMP/action.log" &
	pid=$!
	within 30 gives 'last location=.*gps 37\.510000,127\.010000' /system/bin/dumpsys location || fail "the first place of the route did not come"
	within 30 gives 'last location=.*gps 37\.520000,127\.020000' /system/bin/dumpsys location || fail "the second place of the route did not come"
	wait_limited 60 "$pid" || fail "the action 'route' failed"
	cat "$TMP/action.log"
	for name in gps network; do
		expect "the last place of the route" "last location=.*$name 37\.530000,127\.030000" /system/bin/dumpsys location
	done
	action location clear
}

# panel_thermal tests the thermal state.
panel_thermal() {
	action thermal Severe
	expect "the thermal state" '^Thermal Status: 3$' /system/bin/dumpsys thermalservice
	expect "the thermal state" '^IsStatusOverride: true$' /system/bin/dumpsys thermalservice
	action thermal reset
	expect "the reset of the thermal state" '^IsStatusOverride: false$' /system/bin/dumpsys thermalservice
	expect "the reset of the thermal state" '^Thermal Status: 0$' /system/bin/dumpsys thermalservice
}

# exchange_time prints how many milliseconds a message of 1000 bytes to the DNS address of the NAT takes,
# from the connection to its end. It prints nothing after a failure. The NAT does not answer a ping.
exchange_time() {
	local times
	times=$(in_guest /system/bin/sh -c 'date +%s%N; { printf "\003\350"; head -c 1000 /dev/zero; } |
		nc -w 9 10.0.2.3 53 >/dev/null && date +%s%N' | tr -d '\r')
	# shellcheck disable=SC2086 # two numbers
	set -- $times
	if [ $# = 2 ]; then
		echo $((($2 - $1) / 1000000))
	fi
}

# panel_network tests the speed, the delay, and the airplane mode. With GSM, the 1000 bytes need 555 ms.
# The connection and its end wait 350 ms each.
panel_network() {
	local ms
	action network GSM
	ms=$(exchange_time)
	if [ "${ms:-0}" -lt 1255 ]; then
		fail "with GSM, an exchange takes '$ms' ms, want 1255 or more"
	fi
	action network Airplane mode
	expect "the airplane mode" '^Active default network: none' /system/bin/dumpsys connectivity
	action network reset
	expect "the reset of the network" '^Active default network: [0-9]' /system/bin/dumpsys connectivity
	ms=$(exchange_time)
	if [ "${ms:-9999}" -ge 1000 ]; then
		fail "after the reset, an exchange takes '$ms' ms"
	fi
}

# panel_report tests the bug report. Android needs some minutes for it. The program actions tests
# the file, and the guest must keep no file of the report. Android itself keeps a file with statistics.
panel_report() {
	local dir=/data/user_de/0/com.android.shell/files/bugreports left
	action_limit=700 action report
	left=$(in_guest /system/bin/find "$dir" -type f ! -name dumpstate-stats.txt | tr -d '\r') || fail "find failed"
	if [ -n "$left" ]; then
		fail "the guest still has the files of a bug report: $left"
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
	panel_postures
	panel_location
	panel_route
	panel_battery
	panel_thermal
	panel_network
	panel_old_recordings
	panel_record
	panel_screenshot
	panel_report
	action key Power
	expect Power 'mWakefulness=Asleep' /system/bin/dumpsys power
	action key Power
	expect "Power again" 'mWakefulness=Awake' /system/bin/dumpsys power
	panel_pause
}

# The folder of the guest for the files of a drop.
downloads=/sdcard/Download

# has_downloads succeeds when the folder for the files of a drop exists. Android makes it
# some time after its boot.
has_downloads() {
	in_guest /system/bin/sh -c "[ -d $downloads ]"
}

# send_files sends files as a drop on the window of the viewer. It fails unless send ends
# with the exit code $1 and the last title of the viewer has the pattern $2. The other
# arguments are those of send.
send_files() {
	local rc=0 code=$1 want=$2 title
	shift 2
	limited 400 "$TMP/send$exe" -control "$sock" "$@" >"$TMP/send.log" || rc=$?
	title=$(tail -n 1 "$TMP/send.log" | tr -d '\r')
	# shellcheck disable=SC2053 # $want is a pattern.
	if [ "$rc" -ne "$code" ] || [[ $title != $want ]]; then
		fail "the drop gave the exit code $rc and the title '$title', want $code and '$want'"
	fi
	printf '%s\n' "$title"
}

# sum prints the SHA-256 of its input.
sum() {
	if command -v sha256sum >/dev/null 2>&1; then
		sha256sum
	else
		shasum -a 256
	fi | cut -c1-64
}

# same_file fails when the file $2 of Android differs from the file $1 of this computer.
same_file() {
	local want got
	want=$(sum <"$1")
	got=$(in_guest /system/bin/sha256sum "$2" | tr -d '\r' | cut -c1-64) || fail "Android has no file $2"
	if [ "$got" != "$want" ]; then
		fail "the file $2 of Android has the SHA-256 $got, want $want of $1"
	fi
}

# drop_apk installs an app of Android from its own APK file. Then it drops a file with
# another content.
drop_apk() {
	local path
	in_guest /system/bin/cat /system/app/BookmarkProvider/BookmarkProvider.apk >"$TMP/files/Bookmark.APK" || fail "cat failed"
	send_files 0 "1 of 1 files arrived" "$TMP/files/Bookmark.APK"
	path=$(in_guest /system/bin/pm path com.android.bookmarkprovider | tr -d '\r' | sed 's/^package://') || fail "pm failed"
	case "$path" in
	/data/app/*) ;;
	*) fail "the app is in '$path', want a path in /data/app" ;;
	esac
	same_file "$TMP/files/Bookmark.APK" "$path"

	echo "this is no app" >"$TMP/files/text.apk"
	send_files 1 "0 of 1 files arrived: text.apk: *INSTALL_PARSE_FAILED_NOT_APK*" "$TMP/files/text.apk"
}

# drop_names tests the names and the time of the files. Two files have one name, and one
# file has the name of a folder. One name has characters of the shell.
drop_names() {
	local files=$TMP/files name='a $(id) `id` b.txt'
	mkdir "$files/a" "$files/b"
	head -c 300000 /dev/urandom >"$files/a/note.txt"
	head -c 200000 /dev/urandom >"$files/b/note.txt"
	echo folder >"$files/pictures.d"
	echo shell >"$files/$name"
	echo old >"$files/old.txt"
	touch -t 202001010000 "$files/old.txt"
	in_guest /system/bin/mkdir "$downloads/pictures.d" || fail "mkdir failed"
	send_files 0 "5 of 5 files arrived" "$files/a/note.txt" "$files/b/note.txt" "$files/pictures.d" "$files/$name" "$files/old.txt"
	same_file "$files/a/note.txt" "$downloads/note.txt"
	same_file "$files/b/note.txt" "$downloads/note-2.txt"
	same_file "$files/pictures.d" "$downloads/pictures-2.d"
	same_file "$files/$name" "$downloads/$name"
	same_file "$files/old.txt" "$downloads/old.txt"
	gives '/old\.txt$' /system/bin/find "$downloads" -name old.txt -mmin -5 ||
		fail "the file old.txt of Android does not have a time of the last 5 minutes"
}

# imports prints the files of Android with the text gvx-import- in their name. The arguments
# are more conditions of find.
imports() {
	in_guest /system/bin/find /data/local/tmp "$downloads" -name '*gvx-import-*' "$@" | tr -d '\r' | sort
}

# expect_imports fails when the files of imports are not the files after $1.
expect_imports() {
	local what=$1 left
	shift
	left=$(imports) || fail "find failed"
	if [ "$left" != "$([ $# -eq 0 ] || printf '%s\n' "$@" | sort)" ]; then
		fail "$what: Android has the temporary files '$left', want '$*'"
	fi
}

# drop_broken ends the connection after the first MiB of an import. No part of the file can
# stay. The title has the error of the read or of the write that the end stops. Its text
# can be cut after the path of the socket.
drop_broken() {
	head -c 4000000 /dev/urandom >"$TMP/files/broken.bin"
	send_files 1 "0 of 1 files arrived: broken.bin: ctrl: *: * unix *" -break "$TMP/files/broken.bin"
	grep -q '^The connection ends after 1048576 bytes of the import' "$TMP/send.log" ||
		fail "send did not end the connection after the first MiB of the import"
	expect_imports "after the end of the connection"
	if gives broken /system/bin/find "$downloads" -name 'broken*'; then
		fail "Android has a part of the file: $(cat "$TMP/guest.log")"
	fi
}

# drop_paused pauses the sandbox during an import for 5 seconds.
drop_paused() {
	head -c 67108864 /dev/urandom >"$TMP/files/paused.bin"
	send_files 0 "1 of 1 files arrived" -pause "$TMP/files/paused.bin"
	same_file "$TMP/files/paused.bin" "$downloads/paused.bin"
}

# drop_old_imports tests the removal of the old temporary files. The next drop must remove
# only the old files with the name of an import.
drop_old_imports() {
	local dir=/data/local/tmp id=0123456789abcde
	local old=("$dir/gvx-import-${id}0" "$downloads/.gvx-import-${id}0")
	local fresh=("$dir/gvx-import-${id}1" "$downloads/.gvx-import-${id}1")
	local other=("$downloads/my-gvx-import-a.txt" "$downloads/gvx-import-a.txt")
	expect_imports "before the test of the removal"
	in_guest /system/bin/touch "${fresh[@]}" || fail "touch failed"
	in_guest /system/bin/touch -d "2020-01-01 00:00:00" "${old[@]}" "${other[@]}" || fail "touch failed"
	if [ "$(imports -mmin +1440)" != "$(printf '%s\n' "${old[@]}" "${other[@]}" | sort)" ]; then
		fail "touch did not give the files an old time"
	fi
	send_files 0 "1 of 1 files arrived" "$TMP/files/old.txt"
	expect_imports "after the removal" "${fresh[@]}" "${other[@]}"
	in_guest /system/bin/rm "${fresh[@]}" "${other[@]}" || fail "rm failed"
}

# drop_full sends a file to a full disk. A file system of 1 MiB takes the place of the folder
# for the imports. So this step is the last one.
drop_full() {
	local dir=/data/local/tmp
	head -c 4000000 /dev/urandom >"$TMP/files/full.bin"
	in_guest /system/bin/mount -t tmpfs -o size=1m tmpfs "$dir" || fail "mount failed"
	send_files 1 "0 of 1 files arrived: full.bin: *no space left on device*" "$TMP/files/full.bin"
	expect_imports "after the full disk"
	in_guest /system/bin/umount "$dir" || fail "umount failed"
}

# drop_stage sends files to Android, and it reads the result with other commands of Android.
drop_stage() {
	within 60 has_downloads || fail "Android has no folder $downloads"
	mkdir "$TMP/files"
	drop_apk
	drop_names
	drop_broken
	drop_paused
	drop_old_imports
	drop_full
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
drop)
	(cd "$mod" && go build -o "$TMP/send$exe" ./gate/send)
	start_android
	wait_started
	drop_stage
	;;
helper)
	(cd "$mod" && go build -o "$TMP/helper$exe" ./gate/helper)
	start_android
	wait_started
	"$TMP/helper$exe" -control "$sock" || fail "helper failed"
	;;
bluetooth)
	(cd "$mod" && go build -o "$TMP/bluetooth$exe" ./gate/bluetooth)
	port="" # a free port for each Android, because no viewer connects
	start_android
	swap_sandbox
	start_android
	wait_started
	swap_sandbox
	wait_started
	"$TMP/bluetooth$exe" -control "$sock" -other "$other_sock" || fail "bluetooth failed"
	;;
*)
	need_no_panel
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

stop_sandboxes
echo "ANDROID-GATE-OK $stage"
