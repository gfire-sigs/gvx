// Copyright 2026 The gVisor Authors.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//go:build darwin || windows || linux

package e2e

import (
	"errors"
	"fmt"
	"strings"
	"testing"
)

// androidStreamArgs are the boot arguments of the stream mode of the image. The
// mode starts uinputd, which creates its input device through /dev/uinput, and
// the VNC server of the image on port 5900.
var androidStreamArgs = []string{
	"androidboot.use_memfd=true",
	"androidboot.use_redroid_stream=1",
	"androidboot.use_redroid_vnc=1",
}

// androidStreamDevice is the name of the input device that uinputd creates.
const androidStreamDevice = "redroid vinput"

// androidStreamBootRows are the rows of the boot gate that the stream gate also
// runs.
var androidStreamBootRows = []string{"packages", "services", "crashes"}

// androidStreamChecks returns the rows of the stream gate: the rows
// androidStreamBootRows of the boot gate, and the rows of the input chain. The
// values come from a stream boot of the image on 2026-11-30. The test fails
// when the boot gate has no row of one of those names.
func androidStreamChecks(t *testing.T) []bootCheck {
	t.Helper()
	byName := map[string]bootCheck{}
	for _, bc := range androidBootChecks() {
		byName[bc.name] = bc
	}
	var checks []bootCheck
	for _, name := range androidStreamBootRows {
		bc, ok := byName[name]
		if !ok {
			t.Fatalf("the boot gate has no row %q", name)
		}
		checks = append(checks, bc)
	}
	return append(
		checks,
		bootCheck{
			name: "uinputd",
			cmd:  []string{"/system/bin/getprop", "init.svc.vendor.uinputd"},
			holds: func(out string) error {
				if got := strings.TrimSpace(out); got != "running" {
					return fmt.Errorf("init.svc.vendor.uinputd = %q, want running", got)
				}
				return nil
			},
		},
		bootCheck{
			name: "node",
			cmd:  []string{"/system/bin/ls", "-l", "/dev/input"},
			holds: func(out string) error {
				for line := range strings.SplitSeq(out, "\n") {
					f := strings.Fields(line)
					if len(f) >= 6 && f[len(f)-1] == "event0" {
						if f[0] != "crw-rw----" || f[2] != "root" || f[3] != "input" || f[4] != "13," || f[5] != "64" {
							return fmt.Errorf("the node event0 is %q, want crw-rw---- root input 13, 64", line)
						}
						return nil
					}
				}
				return errors.New("/dev/input has no node event0")
			},
		},
		bootCheck{
			name: "sysfs",
			cmd: []string{
				"/system/bin/sh", "-c",
				"/system/bin/cat /sys/devices/virtual/input/input0/name; /system/bin/readlink /sys/dev/char/13:64",
			},
			holds: func(out string) error {
				want := androidStreamDevice + "\n../../devices/virtual/input/input0/event0"
				if got := strings.TrimSpace(out); got != want {
					return fmt.Errorf("the name and the link are %q, want %q", got, want)
				}
				return nil
			},
		},
		bootCheck{
			name: "getevent",
			cmd:  []string{"/system/bin/getevent", "-p", "/dev/input/event0"},
			holds: func(out string) error {
				if lineContaining(out, `name:     "`+androidStreamDevice+`"`) == "" {
					return fmt.Errorf("event0 is not the device %q", androidStreamDevice)
				}
				for line := range strings.SplitSeq(out, "\n") {
					if strings.HasPrefix(strings.TrimSpace(line), "ABS (0003)") {
						return nil
					}
				}
				return errors.New("event0 has no line that starts with ABS (0003)")
			},
		},
		bootCheck{
			name: "input",
			cmd:  []string{"/system/bin/dumpsys", "input"},
			holds: func(out string) error {
				// The device blocks of the event hub state come first. The first
				// Classes line after the name of a device belongs to that device.
				lines := strings.Split(out, "\n")
				for i, line := range lines {
					if !strings.Contains(line, androidStreamDevice) {
						continue
					}
					for _, next := range lines[i+1:] {
						if strings.Contains(next, "Classes:") {
							if !strings.Contains(next, "TOUCH_MT") {
								return fmt.Errorf("the classes of %q are %q, want TOUCH_MT", androidStreamDevice, strings.TrimSpace(next))
							}
							return nil
						}
					}
					return fmt.Errorf("no Classes line follows %q", androidStreamDevice)
				}
				return fmt.Errorf("dumpsys input does not name %q", androidStreamDevice)
			},
		},
		bootCheck{
			name: "vnc",
			cmd: []string{
				"/system/bin/sh", "-c",
				"/system/bin/cat /proc/net/tcp; /system/bin/cat /proc/net/tcp6 2>/dev/null; true",
			},
			holds: func(out string) error {
				// Field 1 is the local address and field 3 is the state.
				// 0x170C is port 5900, and 0A is LISTEN.
				for line := range strings.SplitSeq(out, "\n") {
					f := strings.Fields(line)
					if len(f) >= 4 && strings.HasSuffix(f[1], ":170C") && f[3] == "0A" {
						return nil
					}
				}
				return errors.New("no socket listens on port 5900")
			},
		},
	)
}

// TestE2EGateAndroidStream boots the Android image in its stream mode. The
// rows verify the node, the sysfs entries, and the input reader entry of the
// device that uinputd creates. The last row verifies that the VNC server of the
// image listens.
func TestE2EGateAndroidStream(t *testing.T) {
	plat := skipUnlessAndroidGate(t)
	checks := androidStreamChecks(t)
	rungvx, sock := bootAndroidGate(t, plat, "e2e-android-stream", androidStreamArgs...)
	runGateChecks(t, rungvx, sock, checks)
}
