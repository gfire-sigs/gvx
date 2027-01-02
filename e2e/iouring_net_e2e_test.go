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
	"z.gfire.dev/gvx/pkg/gvx"
)

func TestE2EIOUringNet(t *testing.T) {
	bin := acceptprog.BuildIOUringProbe(t, runtime.GOARCH)
	want := []string{
		"send-recv",
		"sendmsg-recvmsg-scm-rights",
		"recv-multishot-pbuf",
		"recvmsg-multishot-header",
		"accept-multishot",
		"accept-direct-alloc",
		"connect-inprogress",
		"shutdown",
		"socket-direct",
		"bind-listen",
		"send-zc-notif",
		"sendmsg-zc",
		"poll-first",
		"sock-nonempty",
		"link-accept-recv",
		"short-waitall",
		"sqpoll-net",
		"exit-armed-recv",
	}
	for _, b := range fixedAddressBackends() {
		t.Run(b.name, func(t *testing.T) {
			requireFixedAddressBackend(t, b)
			code, out := runIOUringProbe(t, b, bin, gvx.IOUringConfig{Enabled: true}, "net")
			t.Logf("iouringprobe net output:\n%s", out)
			if code != 0 || !strings.Contains(out, "DONE") {
				t.Fatalf("iouringprobe net exited with %d\n%s", code, out)
			}
			for _, name := range want {
				if !strings.Contains(out, "PASS "+name+"\n") {
					t.Errorf("subtest %s did not pass\n%s", name, out)
				}
			}
			if strings.Contains(out, "FAIL ") {
				t.Errorf("failed subtests:\n%s", out)
			}
		})
	}
}

// TestE2EIOUringCheckpointNetArmedConcurrentSandboxes checkpoints and restores
// a sandbox with a parked RECV and a multishot ACCEPT. A second sandbox in the
// same host process runs the net subtests at the same time.
func TestE2EIOUringCheckpointNetArmedConcurrentSandboxes(t *testing.T) {
	bin := acceptprog.BuildIOUringProbe(t, runtime.GOARCH)
	for _, b := range fixedAddressBackends() {
		t.Run(b.name, func(t *testing.T) {
			requireFixedAddressBackend(t, b)
			defer runIOUringLoad(t, b, bin, "net")()
			runIOUringCheckpointRestoreScenario(t, b, bin, ioUringCheckpointScenario{
				mode:                  "checkpoint-net-armed",
				readyMarker:           "READY:net-armed",
				verifyMarker:          "VERIFIED:net-armed",
				alsoCheckLeaveRunning: true,
			})
		})
	}
}

// runIOUringLoad runs areas of iouringprobe in another sandbox of this process.
// The returned function waits for the end of the load.
func runIOUringLoad(t *testing.T, b gateBackend, bin string, areas ...string) func() {
	done := make(chan struct{})
	go func() {
		// A failed boot ends this goroutine through t.Fatal or t.Skip.
		defer close(done)
		// WHPX allows one partition per host process.
		if b.plat == gvx.PlatformWHPX {
			return
		}
		for _, area := range areas {
			code, out := runIOUringProbe(t, b, bin, gvx.IOUringConfig{Enabled: true}, area)
			if code != 0 || !strings.Contains(out, "DONE\n") {
				t.Errorf("concurrent iouringprobe %s exited with %d:\n%s", area, code, out)
			}
		}
	}()
	return func() { <-done }
}
