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

// exitProbeArgv is the argument list of a run of exitprobe. The name /bin/app
// is the program that gvx starts for a BinaryPath guest.
var exitProbeArgv = []string{"/bin/app"}

// exitProbeWant lists the output lines of exitprobe, in order.
var exitProbeWant = []string{
	"PASS A blocking wait4",
	"PASS B SIGCHLD and WNOHANG",
	"PASS C ignored SIGCHLD",
	"PASS D ignored SIGCHLD and a tracer that exits last",
	"DONE",
}

// TestE2EExitProbe runs exitprobe on each backend. A tracer of a child that
// calls exit_group while the child has other threads must get the exit. The
// tracer must get it when it blocks in wait4, and when it waits for SIGCHLD and
// then calls wait4 with WNOHANG. A parent that ignores SIGCHLD must get no zombie
// when the tracer thread is gone, also when that thread exits last.
//
// The first two modes are regression guards that depend on timing. The leader can
// reach its zombie state before or after the last sibling exits, and the probe cannot
// force the order. Before the fix, mode A failed on whpx in 8 of 8 runs, and mode B
// failed on whpx in 1 of 8 runs. On systrap, both modes failed in 4 of 4 runs.
// The unit tests in pkg/sentry/kernel are the exact proof.
func TestE2EExitProbe(t *testing.T) {
	path := acceptprog.BuildExitProbe(t, runtime.GOARCH)
	for _, b := range gateBackends() {
		t.Run(b.name, func(t *testing.T) {
			requireBackend(t, b)
			code, stdout, stderr, err := runHostProgram(t, b.plat, path, exitProbeArgv, nil)
			if err != nil {
				t.Fatalf("run exitprobe on %s: %v\nstdout:\n%s\nstderr:\n%s", b.name, err, stdout, stderr)
			}
			got := strings.Split(strings.TrimSuffix(stdout, "\n"), "\n")
			if diff, report := diffProbeLines(got, exitProbeWant); diff > 0 {
				t.Errorf("%d different lines on %s:\n%s", diff, b.name, report)
			}
			if code != 0 {
				t.Errorf("exitprobe on %s exited with %d\nstderr:\n%s", b.name, code, stderr)
			}
		})
	}
}
