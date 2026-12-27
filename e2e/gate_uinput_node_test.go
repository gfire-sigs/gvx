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

// uinputNodeWant lists the output lines of uinputnodeprobe, in order.
var uinputNodeWant = []string{"listen ok", "create ok", "chown ok", "mknod ok"}

// TestE2EUinputNodeExistsAfterCreate runs uinputnodeprobe on each backend with
// the Android devices. The listener of the probe makes the node of the event
// file 20 ms after it reads the uevent. The chown after the create call must
// find the node, so the create call returns after the listener came back.
func TestE2EUinputNodeExistsAfterCreate(t *testing.T) {
	path := acceptprog.BuildUinputNodeProbe(t, hostArch())
	for _, b := range gateBackends() {
		t.Run(b.name, func(t *testing.T) {
			requireBackend(t, b)
			code, stdout, stderr, err := runHostProgramConfig(t, b.plat, path, []string{"/bin/app"}, nil, androidDevicesOption(true))
			if err != nil {
				t.Fatalf("run uinputnodeprobe on %s: %v\nstdout:\n%s\nstderr:\n%s", b.name, err, stdout, stderr)
			}
			t.Logf("uinputnodeprobe on %s:\n%s%s", b.name, stdout, stderr)
			got := strings.Split(strings.TrimSuffix(stdout, "\n"), "\n")
			if diff, report := diffProbeLines(got, uinputNodeWant); diff > 0 {
				t.Errorf("%d different lines on %s:\n%s", diff, b.name, report)
			}
			if code != 0 {
				t.Errorf("uinputnodeprobe on %s exited with %d", b.name, code)
			}
		})
	}
}
