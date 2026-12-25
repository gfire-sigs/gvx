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

// runIOUringProbeArea runs an iouringprobe area on every backend and verifies
// that each subtest of want passes.
func runIOUringProbeArea(t *testing.T, area string, want []string) {
	t.Helper()
	bin := acceptprog.BuildIOUringProbe(t, runtime.GOARCH)
	for _, b := range fixedAddressBackends() {
		t.Run(b.name, func(t *testing.T) {
			requireFixedAddressBackend(t, b)
			code, out := runIOUringProbe(t, b, bin, gvx.IOUringConfig{Enabled: true}, area)
			t.Logf("iouringprobe %s output:\n%s", area, out)
			if code != 0 || !strings.Contains(out, "DONE") || strings.Contains(out, "FAIL ") {
				t.Errorf("iouringprobe %s exited with %d", area, code)
			}
			for _, name := range want {
				if !strings.Contains(out, "PASS "+name+"\n") {
					t.Errorf("subtest %s did not pass", name)
				}
			}
		})
	}
}

func TestE2EIOUringPoll(t *testing.T) {
	runIOUringProbeArea(t, "poll", []string{
		"poll-oneshot",
		"poll-multishot",
		"poll-level",
		"poll-update",
		"poll-remove",
		"poll-32bits",
		"poll-ring-fd-close",
		"epoll-ctl",
		"epoll-wait",
	})
}

func TestE2EIOUringMsg(t *testing.T) {
	runIOUringProbeArea(t, "msg", []string{
		"msg-ring-data",
		"msg-ring-self",
		"msg-ring-errors",
		"msg-ring-overflow",
		"msg-ring-defer-taskrun",
		"msg-ring-send-fd",
		"msg-ring-bidirectional",
		"send-msg-ring",
		"msg-ring-sqpoll",
		"futex-wait-wake",
		"futex-bitset",
		"futex-waitv",
		"futex-cancel",
		"futex-thread-exit",
		"futex-sqpoll",
		"waitid-exit",
		"waitid-stopped-continued",
		"waitid-pidfd",
		"waitid-cancel",
		"waitid-sqpoll",
	})
}

// TestE2EIOUringCheckpointWaitOps verifies that an EPOLL_WAIT, a WAITID, a
// FUTEX_WAIT, and a FUTEX_WAITV stay armed across a checkpoint with
// LeaveRunning and across a restore.
func TestE2EIOUringCheckpointWaitOps(t *testing.T) {
	bin := acceptprog.BuildIOUringProbe(t, runtime.GOARCH)
	for _, b := range fixedAddressBackends() {
		t.Run(b.name, func(t *testing.T) {
			requireFixedAddressBackend(t, b)
			runIOUringCheckpointRestoreScenario(t, b, bin, ioUringCheckpointScenario{
				mode:                  "checkpoint-wait-ops",
				readyMarker:           "READY:wait-ops",
				verifyMarker:          "VERIFIED:wait-ops",
				alsoCheckLeaveRunning: true,
			})
		})
	}
}
