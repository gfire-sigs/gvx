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

package linux

import (
	"fmt"
	"testing"
	"time"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
)

// TestIOUringPollAddUnmountedFUSE verifies POLL_ADD on a /dev/fuse file that
// no filesystem has mounted. The device refuses waiter registration. Linux
// fuse_dev_poll reports EPOLLERR without a waiter, and __io_arm_poll_handler
// completes an edge-triggered poll with that mask, so every dispatch mode
// returns POLLERR.
func TestIOUringPollAddUnmountedFUSE(t *testing.T) {
	h := bootIOUringTestTask(t, "iouring-poll-add-fuse", withIOUringTestNetwork(t))
	h.run(t, func(task *kernel.Task) error {
		if err := setupOffTaskFilesystems(t, task); err != nil {
			return err
		}
		ring, err := newTaskRingHelper(task, h.scratch, 8, 0)
		if err != nil {
			return err
		}
		for _, flags := range []uint8{0, linux.IOSQE_ASYNC} {
			fd, err := mxOpen(task, "/dev/fuse", linux.O_RDWR, 0)
			if err != nil {
				return err
			}
			sqe := liburingPrepPollAdd(fd, linux.POLLIN)
			sqe.flags = flags
			sqe.userData = 7
			if err := ring.submitOnly(sqe); err != nil {
				return err
			}
			cqe, err := waitOneBounded(ring, 2*time.Second)
			if err != nil {
				return fmt.Errorf("flags %#x: no CQE: %w", flags, err)
			}
			if cqe.Res != linux.POLLERR {
				return fmt.Errorf("flags %#x: POLL_ADD res = %d, want POLLERR (%d)", flags, cqe.Res, linux.POLLERR)
			}
		}
		return nil
	})
}
