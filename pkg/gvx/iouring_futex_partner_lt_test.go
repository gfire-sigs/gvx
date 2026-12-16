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

package gvx

import (
	"testing"
	"time"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
)

// TestIOUringAsyncCancelOfContendedFutexWithImmediateLinkTimeout links an
// ASYNC_CANCEL of a parked futex wait to a LINK_TIMEOUT of zero. The
// cancel already ran when its LINK_TIMEOUT arms, so the LINK_TIMEOUT
// posts -EALREADY and leaves the cancel alone; the cancel then posts the
// io_futex_cancel count after its target.
func TestIOUringAsyncCancelOfContendedFutexWithImmediateLinkTimeout(t *testing.T) {
	c := setupContendedFutexRing(t, "iouring-futex-cancel-lt0", 0, false)
	c.owner.run(t, func(task *kernel.Task) error {
		if err := c.putTimespec(task, 0, 0); err != nil {
			return err
		}
		if err := ckptPutSQE(task, c.sqesAddr, c.slot(0), linux.IOUringSqe{
			Opcode:          linux.IORING_OP_ASYNC_CANCEL,
			Flags:           linux.IOSQE_IO_LINK,
			AddrOrSpliceOff: 0x8801,
			UserData:        0x8803,
		}, 0, 0); err != nil {
			return err
		}
		if err := ckptPutSQE(task, c.sqesAddr, c.slot(1), linux.IOUringSqe{
			Opcode:          linux.IORING_OP_LINK_TIMEOUT,
			AddrOrSpliceOff: uint64(c.owner.scratch),
			Len:             1,
			UserData:        0x8807,
		}, 0, 0); err != nil {
			return err
		}
		return c.submit(task, 2)
	})
	checkCQEOrder(t, c.peekCQEs(t, 1, 3*time.Second), []cqeWant{
		{0x8807, -int32(linuxerr.EALREADY.Errno())},
	})
	c.pauseMustReturn(t)

	c.release()
	checkCQEOrder(t, c.peekCQEs(t, 2, 5*time.Second), []cqeWant{
		{0x8801, -int32(linuxerr.ECANCELED.Errno())},
		{0x8803, 1},
	})
}
