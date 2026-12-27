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

// segProbeArgv is the argument list of a run of segprobe. The name /bin/app
// is the program that gvx starts for a BinaryPath guest.
var segProbeArgv = []string{"/bin/app"}

// segProbeWant lists the output lines of segprobe, in order.
var segProbeWant = []string{
	"PASS round trip",
	"PASS gs of zero",
	"PASS gs of user data selector",
	"PASS signal segments in the tracer view",
	"DONE",
}

// TestE2ESegmentSelectorProbe runs segprobe on each backend. A tracer that
// writes the registers of a child with GS base 0 must not make the child fail.
// A tracer must read the same ds and es before a signal and inside its handler.
//
// The round trip case discriminates on whpx only. On whpx, it fails when the
// Sentry keeps the made-up GS selector 0x6b. On systrap, it passed without the
// fix, so that subtest is a regression guard only.
//
// The signal case reads ds and es in the tracer view. On whpx, a Sentry that
// sets ds and es to 0x2b at the signal shows 0x2b at the handler stop. On
// systrap, that Sentry also passed this case, so that subtest is a regression
// guard only.
func TestE2ESegmentSelectorProbe(t *testing.T) {
	if runtime.GOARCH != "amd64" {
		t.Skip("the probe checks the x86-64 segment selectors")
	}
	path := acceptprog.BuildSegProbe(t, runtime.GOARCH)
	for _, b := range gateBackends() {
		t.Run(b.name, func(t *testing.T) {
			requireBackend(t, b)
			code, stdout, stderr, err := runHostProgram(t, b.plat, path, segProbeArgv, nil)
			if err != nil {
				t.Fatalf("run segprobe on %s: %v\nstdout:\n%s\nstderr:\n%s", b.name, err, stdout, stderr)
			}
			if code != 0 {
				t.Fatalf("segprobe on %s exited with %d\nstdout:\n%s\nstderr:\n%s", b.name, code, stdout, stderr)
			}
			got := strings.Split(strings.TrimSuffix(stdout, "\n"), "\n")
			if diff, report := diffProbeLines(got, segProbeWant); diff > 0 {
				t.Errorf("%d different lines on %s:\n%s", diff, b.name, report)
			}
		})
	}
}
