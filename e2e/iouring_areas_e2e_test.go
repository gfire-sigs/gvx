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

// checkIOUringArea runs an area of the guest probe on every backend and
// requires the subtests want to pass.
func checkIOUringArea(t *testing.T, area string, want ...string) {
	t.Helper()
	bin := acceptprog.BuildIOUringProbe(t, runtime.GOARCH)
	for _, b := range fixedAddressBackends() {
		t.Run(b.name, func(t *testing.T) {
			requireFixedAddressBackend(t, b)
			code, out := runIOUringProbe(t, b, bin, gvx.IOUringConfig{Enabled: true}, area)
			if code != 0 || !strings.Contains(out, "DONE") || strings.Contains(out, "FAIL ") {
				t.Fatalf("iouringprobe %s exited with %d\n%s", area, code, out)
			}
			for _, name := range want {
				if !strings.Contains(out, "PASS "+name+"\n") {
					t.Errorf("subtest %s did not pass\n%s", name, out)
				}
			}
		})
	}
}

func TestE2EIOUringFile(t *testing.T) {
	checkIOUringArea(t, "file",
		"fallocate", "ftruncate", "fadvise", "madvise", "sync-file-range",
		"splice-errors", "splice-pipe", "tee", "pipe-op", "pipe-op-direct")
}

func TestE2EIOUringBuffers(t *testing.T) {
	checkIOUringArea(t, "buffers",
		"fixed-rw", "fixed-rw-errors", "readv-fixed", "clone-buffers", "clone-buffers-offsets",
		"fixed-after-munmap-efault", "memlock-enomem", "rsrc-tags-buffers",
		"fixed-fork-sharer", "fixed-sqpoll", "fixed-exit-inflight")
}

func TestE2EIOUringProvidedBuffers(t *testing.T) {
	checkIOUringArea(t, "pbuf",
		"provide-remove", "buf-ring-user", "buf-ring-mmap", "pbuf-status", "select-read",
		"read-multishot", "read-multishot-errors", "read-multishot-full-cq")
}

func TestE2EIOUringPoll(t *testing.T) {
	checkIOUringArea(t, "poll",
		"poll-oneshot", "poll-multishot", "poll-ready-order", "poll-ready-defer", "poll-ready-sqpoll",
		"poll-level", "poll-update", "poll-remove",
		"poll-32bits", "poll-ring-fd-close", "epoll-ctl", "epoll-wait")
}

func TestE2EIOUringSQPoll(t *testing.T) {
	checkIOUringArea(t, "sqpoll",
		"submit-without-enter", "need-wakeup", "sq-wait", "nonfixed-file", "socket-op",
		"task-bound-op", "attach-wq", "sq-aff", "limit-eperm", "close-stops-poller",
		"exit-stops-poller", "creator-thread-exit-transfer", "exec-eownerdead",
		"idle-transition-stress", "setup-flag-combinations")
}

func TestE2EIOUringIntegration(t *testing.T) {
	checkIOUringArea(t, "integration",
		"cancel-fd-fixed", "link-poll-read", "link-timeout-splice",
		"cancel-poll-and-splice", "drain-multishot-poll", "exit-poll-splice-fixed")
}
