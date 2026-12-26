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

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
)

// cqeErrno returns the CQE result for err.
func cqeErrno(err error) int32 {
	return -int32(kernel.ExtractErrno(err, -1))
}

// openOPathFD creates a tmpfs file and returns an O_PATH descriptor for it.
func openOPathFD(task *kernel.Task, name string) (int32, error) {
	if _, err := createTaskRegularFD(task, name, nil); err != nil {
		return -1, err
	}
	return openTmpfsFileFD(task, name, linux.O_PATH)
}

// TestIOUringRequestFileRefusesOPathDescriptor verifies that a request that
// needs a file refuses an O_PATH descriptor, as Linux v6.18 io_file_get_normal
// does. POLL_ADD shows the error of the engine, because it has no check of the
// file mode.
func TestIOUringRequestFileRefusesOPathDescriptor(t *testing.T) {
	h := bootIOUringTestTask(t, "iouring-opath-file")
	h.run(t, func(task *kernel.Task) error {
		fd, err := openOPathFD(task, "/opath")
		if err != nil {
			return err
		}
		r, err := newTaskRingHelper(task, h.scratch, 8, 0)
		if err != nil {
			return err
		}
		for _, flags := range []uint8{0, linux.IOSQE_ASYNC} {
			if err := r.submitOnly(rawIOUringSQE{opcode: linux.IORING_OP_POLL_ADD, flags: flags, fd: fd, opFlags: linux.POLLIN, userData: 1}); err != nil {
				return err
			}
			cqe, err := r.waitOne()
			if err != nil {
				return err
			}
			if want := (linux.IOUringCqe{UserData: 1, Res: cqeErrno(linuxerr.EBADF)}); cqe != want {
				return fmt.Errorf("POLL_ADD with sqe.flags %#x: CQE = %+v, want %+v", flags, cqe, want)
			}
		}
		return nil
	})
}

// TestIOUringCancelByFDRefusesOPathDescriptor verifies that ASYNC_CANCEL and
// IORING_REGISTER_SYNC_CANCEL refuse an O_PATH descriptor, because Linux v6.18
// looks it up with fget.
func TestIOUringCancelByFDRefusesOPathDescriptor(t *testing.T) {
	h := bootIOUringTestTask(t, "iouring-opath-cancel")
	h.run(t, func(task *kernel.Task) error {
		fd, err := openOPathFD(task, "/opath")
		if err != nil {
			return err
		}
		r, err := newTaskRingHelper(task, h.scratch, 8, 0)
		if err != nil {
			return err
		}
		ebadf := cqeErrno(linuxerr.EBADF)
		// A worker has no task that can drop the file.
		for _, flags := range []uint8{0, linux.IOSQE_ASYNC} {
			cqe, err := r.submitAndWait(rawIOUringSQE{
				opcode: linux.IORING_OP_ASYNC_CANCEL, flags: flags, fd: fd, opFlags: linux.IORING_ASYNC_CANCEL_FD, userData: 1,
			})
			if err != nil {
				return err
			}
			if want := (linux.IOUringCqe{UserData: 1, Res: ebadf}); cqe != want {
				return fmt.Errorf("ASYNC_CANCEL with sqe.flags %#x: CQE = %+v, want %+v", flags, cqe, want)
			}
		}
		return checkSyncCancelRefusesFD(task, r.ringFD, h.scratch+0x500, fd)
	})
}

// checkSyncCancelRefusesFD verifies that IORING_REGISTER_SYNC_CANCEL by fd
// fails with EBADF. It writes the argument at regAddr.
func checkSyncCancelRefusesFD(task *kernel.Task, ringFD int32, regAddr hostarch.Addr, fd int32) error {
	reg := linux.IOUringSyncCancelReg{Fd: fd, Flags: linux.IORING_ASYNC_CANCEL_FD, Timeout: linux.Timespec{Sec: -1, Nsec: -1}}
	buf := make([]byte, 64)
	reg.MarshalBytes(buf)
	if _, err := task.CopyOutBytes(regAddr, buf); err != nil {
		return err
	}
	if err := registerIOUringOp(task, ringFD, linux.IORING_REGISTER_SYNC_CANCEL, regAddr, 1); !linuxerr.Equals(linuxerr.EBADF, err) {
		return fmt.Errorf("IORING_REGISTER_SYNC_CANCEL = %w, want EBADF", err)
	}
	return nil
}
