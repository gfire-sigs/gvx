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
	"maps"
	"strings"
	"testing"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/sentry/kernel/auth"
)

func TestIOUringXattrUnusedFieldAndFlagValidation(t *testing.T) {
	h := bootIOUringTestTask(t, "iouring-xattr-val")
	h.run(t, func(task *kernel.Task) error {
		ring, err := newTaskRingHelper(task, h.scratch, 64, linux.IORING_SETUP_SUBMIT_ALL)
		if err != nil {
			return err
		}
		fd, err := createTaskRegularFD(task, "/xval.txt", []byte("x"))
		if err != nil {
			return err
		}
		arena := newUserArena(task, h.scratch)
		steps := xattrValidationSteps(arena, fd)
		if arena.err != nil {
			return arena.err
		}
		return ring.expectSteps(steps)
	})
}

// xattrValidationSteps returns requests with one invalid field each.
func xattrValidationSteps(arena *userArena, fd int32) []ringStep {
	var (
		path   = arena.str("/xval.txt")
		name   = arena.str("user.k")
		empty  = arena.str("")
		long   = arena.str("user." + strings.Repeat("a", linux.XATTR_NAME_MAX))
		val    = arena.put([]byte("val"))
		einval = errRes(linuxerr.EINVAL)
		ebadf  = errRes(linuxerr.EBADF)
		erange = errRes(linuxerr.ERANGE)
		efault = errRes(linuxerr.EFAULT)
	)
	const (
		fset  = linux.IORING_OP_FSETXATTR
		set   = linux.IORING_OP_SETXATTR
		fget  = linux.IORING_OP_FGETXATTR
		get   = linux.IORING_OP_GETXATTR
		fixed = linux.IOSQE_FIXED_FILE
	)
	return []ringStep{
		{"fsetxattr bad flags", rawIOUringSQE{opcode: fset, fd: fd, addr: name, off: val, length: 3, opFlags: 0x10}, einval},
		{"fsetxattr empty name", rawIOUringSQE{opcode: fset, fd: fd, addr: empty, off: val, length: 3}, erange},
		{"fsetxattr overlong name", rawIOUringSQE{opcode: fset, fd: fd, addr: long, off: val, length: 3}, erange},
		{"fsetxattr value > XATTR_SIZE_MAX", rawIOUringSQE{opcode: fset, fd: fd, addr: name, off: val, length: linux.XATTR_SIZE_MAX + 1}, errRes(linuxerr.E2BIG)},
		{"fsetxattr null name", rawIOUringSQE{opcode: fset, fd: fd, off: val, length: 3}, efault},

		{"setxattr fixed flag", rawIOUringSQE{opcode: set, flags: fixed, addr: name, off: val, addr3: path, length: 3}, ebadf},
		{"setxattr bad flags", rawIOUringSQE{opcode: set, addr: name, off: val, addr3: path, length: 3, opFlags: 0x4}, einval},
		{"setxattr null name and empty path", rawIOUringSQE{opcode: set, off: val, addr3: empty, length: 3}, efault},
		{"setxattr null path", rawIOUringSQE{opcode: set, addr: name, off: val, length: 3}, efault},

		{"fgetxattr nonzero opFlags", rawIOUringSQE{opcode: fget, fd: fd, addr: name, off: val, length: 16, opFlags: 1}, einval},
		{"fgetxattr empty name", rawIOUringSQE{opcode: fget, fd: fd, addr: empty, off: val, length: 16}, erange},

		{"getxattr fixed flag", rawIOUringSQE{opcode: get, flags: fixed, addr: name, off: val, addr3: path, length: 16}, ebadf},
		{"getxattr null name and empty path", rawIOUringSQE{opcode: get, off: val, addr3: empty, length: 16}, efault},
		{"getxattr nonzero opFlags", rawIOUringSQE{opcode: get, addr: name, off: val, addr3: path, length: 16, opFlags: 1}, einval},
	}
}

// xattrArgs names one extended attribute and its value buffer in guest memory.
type xattrArgs struct {
	name, val uint64
	n         uint32
	flags     uint32
}

func setxattrSQE(path uint64, a xattrArgs) rawIOUringSQE {
	return rawIOUringSQE{opcode: linux.IORING_OP_SETXATTR, addr: a.name, off: a.val, addr3: path, length: a.n, opFlags: a.flags}
}

func getxattrSQE(path uint64, a xattrArgs) rawIOUringSQE {
	return rawIOUringSQE{opcode: linux.IORING_OP_GETXATTR, addr: a.name, off: a.val, addr3: path, length: a.n}
}

func fsetxattrSQE(fd int32, sqeFlags uint8, a xattrArgs) rawIOUringSQE {
	return rawIOUringSQE{opcode: linux.IORING_OP_FSETXATTR, flags: sqeFlags, fd: fd, addr: a.name, off: a.val, length: a.n, opFlags: a.flags}
}

func fgetxattrSQE(fd int32, sqeFlags uint8, a xattrArgs) rawIOUringSQE {
	return rawIOUringSQE{opcode: linux.IORING_OP_FGETXATTR, flags: sqeFlags, fd: fd, addr: a.name, off: a.val, length: a.n}
}

// TestIOUringXattrIgnoredFields verifies that the xattr opcodes ignore
// buf_index and splice_fd_in, as Linux v6.18 io_uring/xattr.c does.
func TestIOUringXattrIgnoredFields(t *testing.T) {
	h := bootIOUringTestTask(t, "iouring-xattr-ignored")
	h.run(t, func(task *kernel.Task) error {
		ring, err := newTaskRingHelper(task, h.scratch, 8, 0)
		if err != nil {
			return err
		}
		fd, err := createTaskRegularFD(task, "/xign.txt", []byte("x"))
		if err != nil {
			return err
		}
		arena := newUserArena(task, h.scratch)
		path := arena.str("/xign.txt")
		attr := xattrArgs{name: arena.str("user.k"), val: arena.put([]byte("val")), n: 3}
		if arena.err != nil {
			return arena.err
		}
		steps := []ringStep{
			{"SETXATTR", setxattrSQE(path, attr), 0},
			{"GETXATTR", getxattrSQE(path, attr), 3},
			{"FSETXATTR", fsetxattrSQE(fd, 0, attr), 0},
			{"FGETXATTR", fgetxattrSQE(fd, 0, attr), 3},
		}
		for i := range steps {
			steps[i].sqe.bufIndex, steps[i].sqe.spliceFD = 1, 1
		}
		return ring.expectSteps(steps)
	})
}

func TestIOUringXattrSetGetAndFixedFile(t *testing.T) {
	h := bootIOUringTestTask(t, "iouring-xattr-ops")
	h.run(t, func(task *kernel.Task) error {
		ring, err := newTaskRingHelper(task, h.scratch, 32, 0)
		if err != nil {
			return err
		}
		fd, err := createTaskRegularFD(task, "/xfile.txt", []byte("body"))
		if err != nil {
			return err
		}
		if err := xattrByPathSteps(ring, newUserArena(task, h.scratch)); err != nil {
			return err
		}
		return xattrByFDSteps(ring, newUserArena(task, h.scratch), fd)
	})
}

// xattrByPathSteps creates user.alpha on /xfile.txt and reads it back.
func xattrByPathSteps(ring *taskRingHelper, arena *userArena) error {
	const value = "hello-xattr"
	const n = uint32(len(value))
	path, name := arena.str("/xfile.txt"), arena.str("user.alpha")
	val, out := arena.put([]byte(value)), arena.reserve(32)
	if arena.err != nil {
		return arena.err
	}

	create := setxattrSQE(path, xattrArgs{name: name, val: val, n: n, flags: linux.XATTR_CREATE})
	create.userData = 1
	replace := setxattrSQE(path, xattrArgs{name: name, val: val, n: n, flags: linux.XATTR_REPLACE})
	if err := ring.expect("SETXATTR XATTR_REPLACE of a missing attribute", replace, errRes(linuxerr.ENODATA)); err != nil {
		return err
	}

	// The request must use the value as it was at submission.
	if err := ring.submitOnly(create); err != nil {
		return err
	}
	arena.overwrite(val, []byte("CLOBBERED!!"))
	if arena.err != nil {
		return arena.err
	}
	cqe, err := ring.waitOne()
	if err != nil {
		return err
	}
	if cqe.Res != 0 {
		return fmt.Errorf("SETXATTR XATTR_CREATE: CQE = %+v, want res 0", cqe)
	}

	if err := ring.expectSteps([]ringStep{
		{"SETXATTR duplicate XATTR_CREATE", create, errRes(linuxerr.EEXIST)},
		{"GETXATTR size query", getxattrSQE(path, xattrArgs{name: name}), int32(n)},
		{"GETXATTR small buffer", getxattrSQE(path, xattrArgs{name: name, val: out, n: 4}), errRes(linuxerr.ERANGE)},
		{"GETXATTR", getxattrSQE(path, xattrArgs{name: name, val: out, n: 32}), int32(n)},
	}); err != nil {
		return err
	}
	return expectUserBytes(ring.task, "GETXATTR", out, value)
}

// xattrByFDSteps updates user.alpha through a fixed file and through fd.
func xattrByFDSteps(ring *taskRingHelper, arena *userArena, fd int32) error {
	const value = "updated-fixed"
	const n = uint32(len(value))
	fds := arena.reserve(4)
	name, empty := arena.str("user.alpha"), arena.str("user.empty")
	val, out := arena.put([]byte(value)), arena.reserve(32)
	if arena.err != nil {
		return arena.err
	}
	opathFD, err := openTmpfsFileFD(ring.task, "/xfile.txt", linux.O_PATH)
	if err != nil {
		return err
	}
	if err := putInt32Slice(ring.task, hostarch.Addr(fds), []int32{fd}); err != nil {
		return err
	}
	if err := registerIOUringOp(ring.task, ring.ringFD, linux.IORING_REGISTER_FILES, hostarch.Addr(fds), 1); err != nil {
		return fmt.Errorf("REGISTER_FILES: %w", err)
	}

	const (
		fixed = linux.IOSQE_FIXED_FILE
		async = linux.IOSQE_ASYNC
	)
	ebadf := errRes(linuxerr.EBADF)
	const fixedValue = "fixed"
	fixedSet := xattrArgs{name: name, val: arena.put([]byte(fixedValue)), n: uint32(len(fixedValue)), flags: linux.XATTR_REPLACE}
	if arena.err != nil {
		return arena.err
	}
	set := xattrArgs{name: name, val: val, n: n, flags: linux.XATTR_REPLACE}
	get := xattrArgs{name: name, val: out, n: 32}
	if err := ring.expectSteps([]ringStep{
		{"FSETXATTR fixed file", fsetxattrSQE(0, fixed, fixedSet), 0},
		{"FGETXATTR fixed file", fgetxattrSQE(0, fixed, get), int32(len(fixedValue))},
	}); err != nil {
		return err
	}
	if err := expectUserBytes(ring.task, "FGETXATTR fixed file", out, fixedValue); err != nil {
		return err
	}
	if err := ring.expectSteps([]ringStep{
		{"FSETXATTR XATTR_REPLACE", fsetxattrSQE(fd, async, set), 0},
		{"FGETXATTR", fgetxattrSQE(fd, async, get), int32(n)},
	}); err != nil {
		return err
	}
	if err := expectUserBytes(ring.task, "FGETXATTR", out, value); err != nil {
		return err
	}
	return ring.expectSteps([]ringStep{
		{"FSETXATTR empty value", fsetxattrSQE(fd, 0, xattrArgs{name: empty}), 0},
		{"FGETXATTR empty value", fgetxattrSQE(fd, 0, xattrArgs{name: empty, val: out, n: 16}), 0},
		{"FGETXATTR O_PATH", fgetxattrSQE(opathFD, 0, xattrArgs{name: empty, val: out, n: 16}), ebadf},
		{"FSETXATTR O_PATH", fsetxattrSQE(opathFD, 0, xattrArgs{name: empty, val: val, n: 4}), ebadf},
	})
}

func TestIOUringXattrPersonalityAndSQPoll(t *testing.T) {
	const value = "sqp-ok"
	const n = uint32(len(value))
	hRoot := bootIOUringTestTask(t, "iouring-xattr-pers-sqp")
	unprivCreds := auth.NewUserCredentials(65534, 65534, nil, &auth.TaskCapabilities{}, hRoot.k.RootUserNamespace())
	hUnpriv := spawnPeerTaskWithCreds(t, hRoot, unprivCreds)

	var ring *taskRingHelper
	hRoot.run(t, func(task *kernel.Task) error {
		if err := makeTaskDir(task, "/xsec", 0o700); err != nil {
			return err
		}
		if _, err := createTaskRegularFD(task, "/xsec/f", []byte("x")); err != nil {
			return err
		}
		var err error
		ring, err = newTaskSQPollRing(task, hRoot.scratch, 8, 50)
		return err
	})
	ringFile := shareRing(t, hRoot, ring)
	defer ringFile.DecRef(hRoot.k.SupervisorContext())
	personality := registerPersonality(t, hUnpriv, ringFile)

	hRoot.run(t, func(task *kernel.Task) error {
		arena := newUserArena(task, hRoot.scratch)
		path, name := arena.str("/xsec/f"), arena.str("user.sqp")
		val, out := arena.put([]byte(value)), arena.reserve(16)
		if arena.err != nil {
			return arena.err
		}

		// The unprivileged personality cannot search /xsec. The root
		// credentials set the attribute, and the linked request reads it.
		denied := setxattrSQE(path, xattrArgs{name: name, val: val, n: n})
		denied.personality, denied.userData = personality, 1
		set := setxattrSQE(path, xattrArgs{name: name, val: val, n: n})
		set.flags, set.userData = linux.IOSQE_IO_LINK, 2
		get := getxattrSQE(path, xattrArgs{name: name, val: out, n: 16})
		get.userData = 3
		got, err := ring.sqpollBatch([]rawIOUringSQE{denied, set, get})
		if err != nil {
			return err
		}
		if want := (map[uint64]int32{1: errRes(linuxerr.EACCES), 2: 0, 3: int32(n)}); !maps.Equal(got, want) {
			return fmt.Errorf("SQPOLL results = %v, want %v", got, want)
		}
		return expectUserBytes(task, "SQPOLL GETXATTR", out, value)
	})
}
