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
	"runtime"
	"strings"
	"testing"

	"z.gfire.dev/gvx/internal/acceptprog"
)

// vsyscallProbeArgv is the argument list of a run of vsyscallprobe. The name
// /bin/app is the program that gvx starts for a BinaryPath guest.
var vsyscallProbeArgv = []string{"/bin/app"}

// vsyscallProbeWant lists the output lines of vsyscallprobe, in order.
var vsyscallProbeWant = []string{
	"PASS plain call",
	"PASS traced call",
	"PASS traced call with a denied argument",
	"PASS denied call",
	"PASS skipped call",
	"PASS skipped call with a 32-bit number",
	"PASS skipped call without a new result",
	"DONE",
}

// TestE2EVsyscallProbe runs vsyscallprobe on each backend. A tracer must see the
// number of a vsyscall at its PTRACE_EVENT_SECCOMP stop, and the call must run
// after the stop. The filters must deny an argument that the tracer writes at
// the stop. A call that the filters deny or that the tracer skips must return to
// its caller.
func TestE2EVsyscallProbe(t *testing.T) {
	if runtime.GOARCH != "amd64" {
		t.Skip("only x86-64 has a vsyscall page")
	}
	path := acceptprog.BuildVsyscallProbe(t, runtime.GOARCH)
	for _, b := range gateBackends() {
		t.Run(b.name, func(t *testing.T) {
			requireBackend(t, b)
			code, stdout, stderr, err := runHostProgram(t, b.plat, path, vsyscallProbeArgv, nil)
			if err != nil {
				t.Fatalf("run vsyscallprobe on %s: %v\nstdout:\n%s\nstderr:\n%s", b.name, err, stdout, stderr)
			}
			got := strings.Split(strings.TrimSuffix(stdout, "\n"), "\n")
			if diff, report := diffProbeLines(got, vsyscallProbeWant); diff > 0 {
				t.Errorf("%d different lines on %s:\n%s\nstderr:\n%s", diff, b.name, report, stderr)
			}
			if code != 0 {
				t.Errorf("vsyscallprobe on %s exited with %d", b.name, code)
			}
		})
	}
}
