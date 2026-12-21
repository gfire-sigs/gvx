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

// permProbeArgv is the argument list of a run of permprobe. The name /bin/app
// is the program that gvx starts for a BinaryPath guest.
var permProbeArgv = []string{"/bin/app"}

// permProbeWant lists the output lines of permprobe, in order.
var permProbeWant = []string{
	"unlink missing ok",
	"rmdir missing ok",
	"rename missing ok",
	"unlink existing refused ok",
	"rmdir existing refused ok",
	"rename existing refused ok",
	"tree kept ok",
}

// requirePermProbeLines verifies that the output of permprobe equals want, line by line.
func requirePermProbeLines(t *testing.T, name, stdout string, want []string) {
	t.Helper()
	got := strings.Split(strings.TrimSuffix(stdout, "\n"), "\n")
	if diff, report := diffProbeLines(got, want); diff > 0 {
		t.Errorf("%d different lines on %s:\n%s", diff, name, report)
	}
}

// TestE2EMissingNameProbe runs permprobe on each backend. A caller without
// write permission on a directory of the root overlay gets ENOENT for a missing
// name, and EACCES for an existing name, as Linux does.
func TestE2EMissingNameProbe(t *testing.T) {
	path := acceptprog.BuildPermProbe(t, hostArch())
	for _, b := range gateBackends() {
		t.Run(b.name, func(t *testing.T) {
			requireBackend(t, b)
			code, stdout, stderr, err := runHostProgram(t, b.plat, path, permProbeArgv, nil)
			if err != nil {
				t.Fatalf("run permprobe on %s: %v\nstdout:\n%s\nstderr:\n%s", b.name, err, stdout, stderr)
			}
			if code != 0 {
				t.Fatalf("permprobe on %s exited with %d\nstdout:\n%s\nstderr:\n%s", b.name, code, stdout, stderr)
			}
			requirePermProbeLines(t, b.name, stdout, permProbeWant)
		})
	}
}
