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

// bpfArgv is the argument list of a run of the default case. The name /bin/app
// is the program that gvx starts for a BinaryPath guest.
var bpfArgv = []string{"/bin/app"}

// bpfOffArgv is the argument list of a run of the case off.
var bpfOffArgv = []string{"/bin/app", "-case", "off"}

// bpfWant lists the output lines of the default case, in order.
var bpfWant = []string{
	"mount bpffs ok",
	"map hash ok",
	"map array ok",
	"map percpu hash ok",
	"map percpu array ok",
	"map lru hash ok",
	"map lru percpu hash ok",
	"map lpm trie ok",
	"map devmap hash ok",
	"info map ok",
	"pin map ok",
	"pin get read-only ok",
	"pin lookup read-only ok",
	"pin update read-only ok",
	"lock map A ok",
	"lock map B ok",
	"lock map B again ok",
	"lock get B read-only ok",
	"lock read B refused ok",
	"lock close B writer ok",
	"lock read B ok",
	"lock get B read-only again ok",
	"lock write B refused ok",
	"load prog 1 ok",
	"load prog 2 ok",
	"load prog 3 ok",
	"load prog 4 ok",
	"load prog 5 ok",
	"load prog 8 ok",
	"load prog 9 ok",
	"load prog 18 ok",
	"load prog 25 ok",
	"attach prog 8 ok",
	"query prog 8 ok",
	"detach prog 8 ok",
	"query empty ok",
	"freeze map ok",
	"update frozen ok",
}

// bpfOffWant lists the output lines of the case off, in order.
var bpfOffWant = []string{"map create EINVAL ok"}

// requireBPFLines verifies that the output of bpfprobe equals want, line by line.
func requireBPFLines(t *testing.T, name, stdout string, want []string) {
	t.Helper()
	got := strings.Split(strings.TrimSuffix(stdout, "\n"), "\n")
	if diff, report := diffProbeLines(got, want); diff > 0 {
		t.Errorf("%d different lines on %s:\n%s", diff, name, report)
	}
}

// TestE2EBPFProbe runs bpfprobe on each backend with the Android devices. Each
// step must pass, in order.
func TestE2EBPFProbe(t *testing.T) {
	path := acceptprog.BuildBPFProbe(t, hostArch())
	for _, b := range gateBackends() {
		t.Run(b.name, func(t *testing.T) {
			requireBackend(t, b)
			code, stdout, stderr, err := runHostProgramConfig(t, b.plat, path, bpfArgv, nil, androidDevicesOption(true))
			if err != nil {
				t.Fatalf("run bpfprobe on %s: %v\nstdout:\n%s\nstderr:\n%s", b.name, err, stdout, stderr)
			}
			if code != 0 {
				t.Fatalf("bpfprobe on %s exited with %d\nstdout:\n%s\nstderr:\n%s", b.name, code, stdout, stderr)
			}
			requireBPFLines(t, b.name, stdout, bpfWant)
		})
	}
}

// TestE2EBPFOff runs the case off without the Android devices. MAP_CREATE
// gives EINVAL.
func TestE2EBPFOff(t *testing.T) {
	path := acceptprog.BuildBPFProbe(t, hostArch())
	for _, b := range gateBackends() {
		t.Run(b.name, func(t *testing.T) {
			requireBackend(t, b)
			code, stdout, stderr, err := runHostProgramConfig(t, b.plat, path, bpfOffArgv, nil, androidDevicesOption(false))
			if err != nil {
				t.Fatalf("run bpfprobe on %s: %v\nstdout:\n%s\nstderr:\n%s", b.name, err, stdout, stderr)
			}
			if code != 0 {
				t.Fatalf("bpfprobe -case off on %s exited with %d\nstdout:\n%s\nstderr:\n%s", b.name, code, stdout, stderr)
			}
			requireBPFLines(t, b.name, stdout, bpfOffWant)
		})
	}
}
