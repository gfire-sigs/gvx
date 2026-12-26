#!/bin/sh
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

# Runs in the debian:trixie guest of the viewer gate. It installs a VNC server,
# sets a blue root window, and starts an event logger. It prints GUEST-READY and
# waits for the stop file. The packages come from the Debian mirror.
set -eu
export DEBIAN_FRONTEND=noninteractive

log=/out/guest.log

# finish prints GUEST-FAILED and the end of the log when the script fails.
finish() {
	rc=$?
	if [ "$rc" -ne 0 ]; then
		echo "GUEST-FAILED"
		tail -n 30 "$log" 2>/dev/null || true
	fi
}
trap finish EXIT

apt-get update -qq >>"$log" 2>&1
apt-get install -y -qq --no-install-recommends tigervnc-standalone-server x11-xserver-utils x11-utils >>"$log" 2>&1
echo "INSTALLED"

Xvnc :1 -geometry 640x480 -depth 24 -SecurityTypes None -localhost no -AlwaysShared >>"$log" 2>&1 &
i=0
until xdpyinfo -display :1 >/dev/null 2>&1; do
	i=$((i + 1))
	if [ "$i" -gt 60 ]; then
		echo "XVNC-NOT-READY"
		exit 1
	fi
	sleep 1
done
xsetroot -display :1 -solid '#336699'

# stdbuf makes xev write each line at once, so the host reads the events in time.
stdbuf -oL xev -display :1 -geometry 200x100+20+20 >/out/xev.log 2>&1 &
sleep 1
echo "GUEST-READY"

n=0
while [ ! -e /out/stop ] && [ "$n" -lt 900 ]; do
	sleep 1
	n=$((n + 1))
done
echo "GUEST-STOP"
