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
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/sentry/arch"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
)

// asyncFirstAttemptBound is far above the time one task-work pass takes and far
// below the time a request waits for readiness that never arrives.
const asyncFirstAttemptBound = 2 * time.Second

// TestIOUringSQPollAsyncPollableMakesFirstAttempt verifies the first attempt
// for an IOSQE_ASYNC pollable request that the SQPOLL goroutine dispatches.
func TestIOUringSQPollAsyncPollableMakesFirstAttempt(t *testing.T) {
	h := bootIOUringTestTask(t, "iouring-sqpoll-async-first-attempt")
	h.run(t, func(task *kernel.Task) error {
		_, wfd, err := makeFileOpsPipeFDs(task, h.scratch+512)
		if err != nil {
			return err
		}
		ringFD, params, ringsAddr, sqesAddr, err := setupSQPollRingForTask(task, h.scratch, 8, linux.IOUringParams{
			Flags:        linux.IORING_SETUP_SQPOLL | linux.IORING_SETUP_NO_SQARRAY,
			SqThreadIdle: 50,
		})
		if err != nil {
			return err
		}
		sqe := liburingPrepRead(wfd, h.scratch+1024, 8, ^uint64(0))
		sqe.flags |= linux.IOSQE_ASYNC
		sqe.userData = 9
		raw := sqe.marshal()
		if _, err := task.CopyOutBytes(sqesAddr, raw[:]); err != nil {
			return err
		}
		if err := sqPollPushTail(task, ringsAddr, params, 1); err != nil {
			return err
		}
		if _, _, err := ioUringEnterXplat(task, ioUringEnterNo, arch.SyscallArguments{
			{Value: uintptr(ringFD)}, {Value: 0}, {Value: 0}, {Value: linux.IORING_ENTER_SQ_WAKEUP},
		}); err != nil {
			return fmt.Errorf("SQ_WAKEUP: %w", err)
		}
		if _, err := ioUringEnterWithin(task, ringFD, 0, 1, 0, asyncFirstAttemptBound); err != nil {
			return fmt.Errorf("READ on pipe write end with SQPOLL and IOSQE_ASYNC: no CQE within %v: %w", asyncFirstAttemptBound, err)
		}
		cqe, err := getUserCQE(task, ringsAddr, params, 0)
		if err != nil {
			return err
		}
		if want := -int32(linuxerr.EBADF.Errno()); cqe.UserData != 9 || cqe.Res != want {
			return fmt.Errorf("READ on pipe write end with SQPOLL and IOSQE_ASYNC = %+v, want user_data 9 and res %d", cqe, want)
		}
		return nil
	})
}
