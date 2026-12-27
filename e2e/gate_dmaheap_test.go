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

// dmaHeapArgv is the argument list of a run of the default case. The name
// /bin/app is the program that gvx starts for a BinaryPath guest.
var dmaHeapArgv = []string{"/bin/app"}

// dmaHeapOffArgv is the argument list of a run of the case off.
var dmaHeapOffArgv = []string{"/bin/app", "-case", "off"}

// dmaHeapWant lists the output lines of the default case, in order.
var dmaHeapWant = []string{
	"open heap ok",
	"node mode ok",
	"alloc ok",
	"size rounds ok",
	"lseek ok",
	"lseek refused ok",
	"mmap shared ok",
	"mmap bounds refused ok",
	"sync ok",
	"sync refused ok",
	"name ok",
	"name refused ok",
	"read write refused ok",
	"alloc flags refused ok",
	"alloc heap flags refused ok",
	"alloc zero refused ok",
	"alloc too large refused ok",
	"alloc fault ok",
	"two buffers ok",
	"child reads ok",
	"heap closed ok",
}

// dmaHeapOffWant lists the output lines of the case off, in order.
var dmaHeapOffWant = []string{"heap absent ok"}

// requireDMAHeapLines verifies that the output of dmaheapprobe equals want, line by line.
func requireDMAHeapLines(t *testing.T, name, stdout string, want []string) {
	t.Helper()
	got := strings.Split(strings.TrimSuffix(stdout, "\n"), "\n")
	if diff, report := diffProbeLines(got, want); diff > 0 {
		t.Errorf("%d different lines on %s:\n%s", diff, name, report)
	}
}

// TestE2EDMAHeapProbe runs dmaheapprobe on each backend with the Android devices.
// Each step must pass, in order.
func TestE2EDMAHeapProbe(t *testing.T) {
	path := acceptprog.BuildDMAHeapProbe(t, hostArch())
	for _, b := range gateBackends() {
		t.Run(b.name, func(t *testing.T) {
			requireBackend(t, b)
			code, stdout, stderr, err := runHostProgramConfig(t, b.plat, path, dmaHeapArgv, nil, androidDevicesOption(true))
			if err != nil {
				t.Fatalf("run dmaheapprobe on %s: %v\nstdout:\n%s\nstderr:\n%s", b.name, err, stdout, stderr)
			}
			if code != 0 {
				t.Fatalf("dmaheapprobe on %s exited with %d\nstdout:\n%s\nstderr:\n%s", b.name, code, stdout, stderr)
			}
			requireDMAHeapLines(t, b.name, stdout, dmaHeapWant)
		})
	}
}

// TestE2EDMAHeapOff runs the case off without the Android devices. The heap node
// is absent, so open gives ENOENT.
func TestE2EDMAHeapOff(t *testing.T) {
	path := acceptprog.BuildDMAHeapProbe(t, hostArch())
	for _, b := range gateBackends() {
		t.Run(b.name, func(t *testing.T) {
			requireBackend(t, b)
			code, stdout, stderr, err := runHostProgramConfig(t, b.plat, path, dmaHeapOffArgv, nil, androidDevicesOption(false))
			if err != nil {
				t.Fatalf("run dmaheapprobe on %s: %v\nstdout:\n%s\nstderr:\n%s", b.name, err, stdout, stderr)
			}
			if code != 0 {
				t.Fatalf("dmaheapprobe -case off on %s exited with %d\nstdout:\n%s\nstderr:\n%s", b.name, code, stdout, stderr)
			}
			requireDMAHeapLines(t, b.name, stdout, dmaHeapOffWant)
		})
	}
}
