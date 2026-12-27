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
	"strings"
	"testing"

	"z.gfire.dev/gvx/internal/acceptprog"
)

// loopArgv is the argument list of a run of the default case. The name /bin/app
// is the program that gvx starts for a BinaryPath guest.
var loopArgv = []string{"/bin/app"}

// loopOffArgv is the argument list of a run of the case off.
var loopOffArgv = []string{"/bin/app", "-case", "off"}

// loopWant lists the output lines of the default case, in order.
var loopWant = []string{
	"control open ok",
	"get free ok",
	"backing file ok",
	"configure ok",
	"size ok",
	"mount ro ok",
	"compare files ok",
	"mmap prot exec ok",
	"mount rw ok",
	"write refused ok",
	"unmount ok",
	"autoclear ok",
	"add event ok",
	"read ahead ok",
}

// loopOffWant lists the output lines of the case off, in order.
var loopOffWant = []string{"control absent ok", "ext4 file mount ok"}

// requireLoopLines verifies that the output of loopprobe equals want, line by line.
func requireLoopLines(t *testing.T, name, stdout string, want []string) {
	t.Helper()
	got := strings.Split(strings.TrimSuffix(stdout, "\n"), "\n")
	if diff, report := diffProbeLines(got, want); diff > 0 {
		t.Errorf("%d different lines on %s:\n%s", diff, name, report)
	}
}

// TestE2ELoopProbe runs loopprobe on each backend with the Android devices. Each
// step must pass, in order.
func TestE2ELoopProbe(t *testing.T) {
	path := acceptprog.BuildLoopProbe(t, hostArch())
	for _, b := range gateBackends() {
		t.Run(b.name, func(t *testing.T) {
			requireBackend(t, b)
			code, stdout, stderr, err := runHostProgramConfig(t, b.plat, path, loopArgv, nil, androidDevicesOption(true))
			if err != nil {
				t.Fatalf("run loopprobe on %s: %v\nstdout:\n%s\nstderr:\n%s", b.name, err, stdout, stderr)
			}
			if code != 0 {
				t.Fatalf("loopprobe on %s exited with %d\nstdout:\n%s\nstderr:\n%s", b.name, code, stdout, stderr)
			}
			requireLoopLines(t, b.name, stdout, loopWant)
		})
	}
}

// TestE2ELoopOff runs the case off without the Android devices. The loop control
// is absent, and an ext4 mount of a regular file gives EINVAL.
func TestE2ELoopOff(t *testing.T) {
	path := acceptprog.BuildLoopProbe(t, hostArch())
	for _, b := range gateBackends() {
		t.Run(b.name, func(t *testing.T) {
			requireBackend(t, b)
			code, stdout, stderr, err := runHostProgramConfig(t, b.plat, path, loopOffArgv, nil, androidDevicesOption(false))
			if err != nil {
				t.Fatalf("run loopprobe on %s: %v\nstdout:\n%s\nstderr:\n%s", b.name, err, stdout, stderr)
			}
			if code != 0 {
				t.Fatalf("loopprobe -case off on %s exited with %d\nstdout:\n%s\nstderr:\n%s", b.name, code, stdout, stderr)
			}
			requireLoopLines(t, b.name, stdout, loopOffWant)
		})
	}
}
