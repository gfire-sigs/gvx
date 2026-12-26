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
)

func pipeSQE(addr uint64, flags uint32, fileIndex int32) rawIOUringSQE {
	return rawIOUringSQE{opcode: linux.IORING_OP_PIPE, addr: addr, opFlags: flags, spliceFD: fileIndex}
}

// TestIOUringPipeInstallsDescriptors verifies the descriptors and the flags of
// PIPE, and the flags that Linux v6.18 refuses in Issue.
func TestIOUringPipeInstallsDescriptors(t *testing.T) {
	runRingTest(t, "iouring-pipe", 0, func(r *ringRig) error {
		addr := r.arena.reserve(8)
		ignored := pipeSQE(addr, 0, 0)
		ignored.length, ignored.bufIndex = 1, 1
		if err := r.expect("PIPE ignores len and buf_index", ignored, 0); err != nil {
			return err
		}
		if err := r.expect("PIPE on a worker", withAsync(pipeSQE(addr, linux.O_CLOEXEC|linux.O_NONBLOCK, 0)), 0); err != nil {
			return err
		}
		fds, err := getInt32Slice(r.task, hostarch.Addr(addr), 2)
		if err != nil {
			return err
		}
		for _, fd := range fds {
			if err := expectCloseOnExec(r.task, fd, true); err != nil {
				return err
			}
			if err := expectNonblock(r, fd); err != nil {
				return err
			}
		}
		if err := writeTaskFD(r.task, fds[1], "ok"); err != nil {
			return err
		}
		if err := expectFDData(r.task, "PIPE data", fds[0], "ok"); err != nil {
			return err
		}
		return r.expectStages(false, []ringStep{
			{"O_DIRECT", pipeSQE(addr, linux.O_DIRECT, 0), errRes(linuxerr.EINVAL)},
			{"O_NOTIFICATION_PIPE", pipeSQE(addr, linux.O_EXCL, 0), errRes(linuxerr.EINVAL)},
			{"unmapped address", pipeSQE(1, 0, 0), errRes(linuxerr.EFAULT)},
		})
	})
}

func expectNonblock(r *ringRig, fd int32) error {
	f := r.task.GetFile(fd)
	if f == nil {
		return linuxerr.EBADF
	}
	defer f.DecRef(r.task)
	if f.StatusFlags()&linux.O_NONBLOCK == 0 {
		return fmt.Errorf("descriptor %d has no O_NONBLOCK", fd)
	}
	return nil
}

// TestIOUringPipeDirectSlots verifies the fixed file slots of PIPE. As in Linux
// v6.18 io_install_fixed_file, an explicit slot replaces the file in it, and a
// failure leaves the table as it was.
func TestIOUringPipeDirectSlots(t *testing.T) {
	runRingTest(t, "iouring-pipe-direct", 0, func(r *ringRig) error {
		addr := r.arena.reserve(8)
		if err := r.expect("slot without a table", pipeSQE(addr, 0, 1), errRes(linuxerr.ENXIO)); err != nil {
			return err
		}
		file, err := createTaskRegularFD(r.task, "/slot.dat", []byte("slot"))
		if err != nil {
			return err
		}
		fds := hostarch.Addr(r.arena.reserve(16))
		if err := putInt32Slice(r.task, fds, []int32{file, file, -1, -1}); err != nil {
			return err
		}
		if err := registerIOUringOp(r.task, r.ringFD, linux.IORING_REGISTER_FILES, fds, 4); err != nil {
			return fmt.Errorf("REGISTER_FILES: %w", err)
		}
		if err := r.expectStages(false, []ringStep{
			{"O_CLOEXEC with a slot", pipeSQE(addr, linux.O_CLOEXEC, 1), errRes(linuxerr.EINVAL)},
			{"second slot out of range", pipeSQE(addr, 0, 4), errRes(linuxerr.EINVAL)},
			{"range before the address", pipeSQE(1, 0, 5), errRes(linuxerr.EINVAL)},
			{"unmapped address", pipeSQE(1, 0, 3), errRes(linuxerr.EFAULT)},
			{"occupied slots", pipeSQE(addr, 0, 1), 0},
		}); err != nil {
			return err
		}
		if err := expectSlots(r, "explicit slots", addr, 0); err != nil {
			return err
		}
		if err := r.expect("allocated slots", pipeSQE(addr, 0, -1), 0); err != nil {
			return err
		}
		if err := expectSlots(r, "allocated slots", addr, 2); err != nil {
			return err
		}
		return r.expect("allocation in a full table", pipeSQE(addr, 0, -1), errRes(linuxerr.ENFILE))
	})
}

// expectSlots checks that the pair at addr names the slots first and first+1,
// and moves data through the pipe in them.
func expectSlots(r *ringRig, step string, addr uint64, first int32) error {
	slots, err := getInt32Slice(r.task, hostarch.Addr(addr), 2)
	if err != nil {
		return err
	}
	if slots[0] != first || slots[1] != first+1 {
		return fmt.Errorf("%s: slots = %v, want %d and %d", step, slots, first, first+1)
	}
	src, dst := r.arena.put([]byte("direct")), r.arena.reserve(6)
	if err := r.expectSteps([]ringStep{
		{step + " WRITE", rawIOUringSQE{opcode: linux.IORING_OP_WRITE, flags: linux.IOSQE_FIXED_FILE, fd: slots[1], addr: src, length: 6}, 6},
		{step + " READ", rawIOUringSQE{opcode: linux.IORING_OP_READ, flags: linux.IOSQE_FIXED_FILE, fd: slots[0], addr: dst, length: 6}, 6},
	}); err != nil {
		return err
	}
	return expectUserBytes(r.task, step, dst, "direct")
}
