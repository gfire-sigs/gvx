//go:build linux

// Copyright 2019 The gVisor Authors.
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

package gofer

import (
	"fmt"
	"time"

	"z.gfire.dev/gvx/internal/xsys/unix"
	"z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/fdnotifier"
	"z.gfire.dev/gvx/pkg/waiter"
)

func blockUntilNonblockingPipeHasWriter(ctx context.Context, fd int32) error {
	for {
		ok, err := nonblockingPipeHasWriter(fd)
		if err != nil {
			return err
		}
		if ok {
			return nil
		}
		// Delay before trying again.
		if sleepErr := sleepBetweenNamedPipeOpenChecks(ctx); sleepErr != nil {
			// Another application thread may have opened this pipe for
			// writing, succeeded because we previously opened the pipe for
			// reading, and subsequently interrupted us for checkpointing (e.g.
			// this occurs in mknod tests under cooperative save/restore). In
			// this case, our open has to succeed for the checkpoint to include
			// a readable FD for the pipe, which is in turn necessary to
			// restore the other thread's writable FD for the same pipe
			// (otherwise it will get ENXIO). So we have to check
			// nonblockingPipeHasWriter() once last time.
			ok, err := nonblockingPipeHasWriter(fd)
			if err != nil {
				return err
			}
			if ok {
				return nil
			}
			return sleepErr
		}
	}
}

func nonblockingPipeHasWriter(fd int32) (bool, error) {
	// Read 1 byte from fd into an unmapped buffer.
	// This works because this keeps the byte in
	// the pipe when the copy to the buffer fails.
	n, _, errno := unix.Syscall(unix.SYS_READ, uintptr(fd), 0, 1)
	switch errno {
	case unix.EAGAIN:
		// The pipe represented by fd is empty, but has a writer.
		return true, nil
	case unix.EFAULT:
		// The pipe represented by fd is non-empty, so it either has, or has
		// previously had, a writer.
		return true, nil
	case 0:
	default:
		return false, errno
	}
	if n != 0 {
		panic(fmt.Sprintf("read into an unmapped buffer for gofer.blockUntilNonblockingPipeHasWriter returned %d", n))
	}
	// The pipe represented by fd is empty and has no writer now. The host
	// reports POLLHUP on fd if a writer had the pipe open after fd was
	// opened, including one that opened and closed between two checks.
	// NonBlockingPoll also reports POLLHUP if ppoll fails.
	return fdnotifier.NonBlockingPoll(fd, waiter.EventHUp)&waiter.EventHUp != 0, nil
}

func sleepBetweenNamedPipeOpenChecks(ctx context.Context) error {
	var q waiter.NeverReady
	left, ok := ctx.BlockWithTimeoutOn(&q, waiter.EventIn, 100*time.Millisecond)
	if !ok && left != 0 {
		return linuxerr.ERESTARTSYS
	}
	return nil
}
