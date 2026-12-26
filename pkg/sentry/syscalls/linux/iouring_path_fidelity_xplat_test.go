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
	"errors"
	"fmt"
	"testing"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/sentry/kernel/auth"
	"z.gfire.dev/gvx/pkg/sentry/limits"
)

// TestIOUringPathLinuxFidelity checks path opcode results against Linux v6.18
// io_uring/openclose.c, statx.c, and fs.c.
func TestIOUringPathLinuxFidelity(t *testing.T) {
	cases := []struct {
		name string
		run  func(*taskRingHelper, *userArena) error
	}{
		{"openat-directory-and-creat", testOpenatDirectoryAndCreat},
		{"issue-errors-keep-the-batch", testIssueErrorsKeepBatch},
		{"prep-errors-stop-the-batch", testPrepErrorsStopBatch},
		{"unused-fields-before-fixed-file", testUnusedFieldsBeforeFixedFile},
		{"mkdirat-applies-umask", testMkdiratAppliesUmask},
		{"openat-rlimit-nofile", testOpenatRLimitNoFile},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := bootIOUringTestTask(t, "iouring-path-"+tc.name)
			h.run(t, func(task *kernel.Task) error {
				ring, err := newTaskRingHelper(task, h.scratch, 16, 0)
				if err != nil {
					return err
				}
				return tc.run(ring, newUserArena(task, h.scratch))
			})
		})
	}
}

// testOpenatDirectoryAndCreat verifies that build_open_flags refuses O_CREAT
// with O_DIRECTORY, and that O_PATH makes openat ignore O_CREAT.
func testOpenatDirectoryAndCreat(ring *taskRingHelper, arena *userArena) error {
	if err := makeTaskDir(ring.task, "/dir", 0o755); err != nil {
		return err
	}
	dir, missing := arena.str("/dir"), arena.str("/missing")
	if arena.err != nil {
		return arena.err
	}
	const flags = linux.O_DIRECTORY | linux.O_CREAT
	if err := ring.expectSteps([]ringStep{
		{"OPENAT O_DIRECTORY|O_CREAT of a directory", openatSQE(dir, flags), errRes(linuxerr.EINVAL)},
		{"OPENAT O_DIRECTORY|O_CREAT of a missing file", openatSQE(missing, flags), errRes(linuxerr.EINVAL)},
		{"OPENAT of the refused file", openatSQE(missing, linux.O_RDONLY), errRes(linuxerr.ENOENT)},
	}); err != nil {
		return err
	}
	_, err := ring.expectFD("OPENAT O_PATH|O_DIRECTORY|O_CREAT", openatSQE(dir, flags|linux.O_PATH))
	return err
}

// submitWithNOP submits sqe and a NOP on a ring without SUBMIT_ALL. It verifies
// that sqe completes with want and that the call consumed wantSubmitted SQEs.
func submitWithNOP(ring *taskRingHelper, s ringStep, wantSubmitted int) error {
	const (
		opUD  = 1
		nopUD = 2
	)
	s.sqe.userData = opUD
	for i, sqe := range []rawIOUringSQE{s.sqe, {opcode: linux.IORING_OP_NOP, userData: nopUD}} {
		slot := (ring.sqTail + uint32(i)) & (ring.params.SqEntries - 1)
		if err := putUserSQERaw(ring.task, ring.sqesAddr, slot, sqe); err != nil {
			return err
		}
	}
	tail := ring.ringsAddr + hostarch.Addr(ring.params.SqOff.Tail)
	if err := putUserU32(ring.task, tail, ring.sqTail+2); err != nil {
		return err
	}
	n, err := ioUringEnterBounded(ring.task, ring.ringFD, 2, 0, 0)
	if err != nil {
		return fmt.Errorf("%s: io_uring_enter: %w", s.name, err)
	}
	if int(n) != wantSubmitted {
		return fmt.Errorf("%s: io_uring_enter submitted %d, want %d", s.name, n, wantSubmitted)
	}
	ring.sqTail += uint32(n)
	if err := putUserU32(ring.task, tail, ring.sqTail); err != nil {
		return err
	}
	cqes, err := ring.waitN(int(n))
	if err != nil {
		return fmt.Errorf("%s: %w", s.name, err)
	}
	for _, cqe := range cqes {
		if cqe.UserData == opUD && cqe.Res != s.want {
			return fmt.Errorf("%s: CQE = %+v, want res %d", s.name, cqe, s.want)
		}
	}
	return nil
}

func linkatSQE(oldDirFD int32, oldPath, newPath uint64, flags uint32) rawIOUringSQE {
	newDirFD := int32(linux.AT_FDCWD)
	return rawIOUringSQE{opcode: linux.IORING_OP_LINKAT, fd: oldDirFD, addr: oldPath, off: newPath, length: uint32(newDirFD), opFlags: flags}
}

// testIssueErrorsKeepBatch verifies that a request which Linux refuses at issue
// does not stop the submission of the next request.
func testIssueErrorsKeepBatch(ring *taskRingHelper, arena *userArena) error {
	const cwd = linux.AT_FDCWD
	var (
		path      = arena.str("/f")
		other     = arena.str("/g")
		st        = arena.reserve(linux.SizeOfStatx)
		badMode   = arena.openHow(linux.OpenHow{Flags: linux.O_CREAT | linux.O_RDWR, Mode: 1<<32 | 0o600})
		badFlags  = arena.openHow(linux.OpenHow{Flags: 1 << 40})
		cached    = arena.openHow(linux.OpenHow{Flags: linux.O_CREAT | linux.O_RDWR, Mode: 0o600, Resolve: linux.RESOLVE_CACHED})
		badSync   = uint32(linux.AT_STATX_FORCE_SYNC | linux.AT_STATX_DONT_SYNC)
		badMask   = statxSQE(cwd, path, st, 0)
		einval    = errRes(linuxerr.EINVAL)
		submitted = 2
	)
	badMask.length = linux.STATX__RESERVED
	if arena.err != nil {
		return arena.err
	}
	for _, s := range []ringStep{
		{"STATX unknown flag", statxSQE(cwd, path, st, 1), einval},
		{"STATX conflicting sync flags", statxSQE(cwd, path, st, badSync), einval},
		{"STATX reserved mask", badMask, einval},
		{"LINKAT unknown flag", linkatSQE(cwd, path, other, 1), einval},
		{"OPENAT2 unknown flag", openat2SQE(cwd, path, badFlags), einval},
		{"OPENAT2 mode bit 32", openat2SQE(cwd, path, badMode), einval},
		{"OPENAT2 RESOLVE_CACHED with O_CREAT", openat2SQE(cwd, path, cached), errRes(linuxerr.EAGAIN)},
	} {
		if err := submitWithNOP(ring, s, submitted); err != nil {
			return err
		}
	}
	return nil
}

// testPrepErrorsStopBatch verifies that a request which Linux refuses during
// prep ends the submission.
func testPrepErrorsStopBatch(ring *taskRingHelper, arena *userArena) error {
	const cwd = linux.AT_FDCWD
	var (
		empty  = arena.str("")
		path   = arena.str("/f")
		st     = arena.reserve(linux.SizeOfStatx)
		how    = arena.openHow(linux.OpenHow{Flags: linux.O_RDONLY})
		enoent = errRes(linuxerr.ENOENT)
	)
	if arena.err != nil {
		return arena.err
	}
	for _, s := range []ringStep{
		{"OPENAT empty path", openatSQE(empty, linux.O_RDONLY), enoent},
		{"OPENAT2 empty path", openat2SQE(cwd, empty, how), enoent},
		{"STATX empty path", statxSQE(cwd, empty, st, 0), enoent},
		{"MKDIRAT empty path", mkdiratSQE(empty), enoent},
		{"LINKAT empty old path", linkatSQE(cwd, empty, path, 0), enoent},
		{"LINKAT empty new path", linkatSQE(cwd, path, empty, linux.AT_EMPTY_PATH), enoent},
		{"UNLINKAT unknown flag", rawIOUringSQE{opcode: linux.IORING_OP_UNLINKAT, fd: cwd, addr: path, opFlags: 1}, errRes(linuxerr.EINVAL)},
	} {
		if err := submitWithNOP(ring, s, 1); err != nil {
			return err
		}
	}
	return nil
}

// testUnusedFieldsBeforeFixedFile verifies the order of the prep checks: a
// nonzero unused field returns EINVAL even with IOSQE_FIXED_FILE.
func testUnusedFieldsBeforeFixedFile(ring *taskRingHelper, arena *userArena) error {
	path := arena.str("/f")
	how := arena.openHow(linux.OpenHow{Flags: linux.O_RDONLY})
	if arena.err != nil {
		return arena.err
	}
	einval := errRes(linuxerr.EINVAL)
	steps := []ringStep{
		{"OPENAT", openatSQE(path, linux.O_RDONLY), einval},
		{"OPENAT2", openat2SQE(linux.AT_FDCWD, path, how), einval},
		{"STATX", statxSQE(linux.AT_FDCWD, path, how, 0), einval},
		{"MKDIRAT", mkdiratSQE(path), einval},
		{"LINKAT", linkatSQE(linux.AT_FDCWD, path, path, 0), einval},
		{"CLOSE", rawIOUringSQE{opcode: linux.IORING_OP_CLOSE}, einval},
	}
	for _, flags := range []uint8{0, linux.IOSQE_FIXED_FILE} {
		for i := range steps {
			steps[i].sqe.flags, steps[i].sqe.bufIndex = flags, 1
		}
		if err := ring.expectSteps(steps); err != nil {
			return fmt.Errorf("SQE flags %#x: %w", flags, err)
		}
	}
	return nil
}

func testMkdiratAppliesUmask(ring *taskRingHelper, arena *userArena) error {
	oldMask := ring.task.FSContext().SwapUmask(0o027)
	defer ring.task.FSContext().SwapUmask(oldMask)
	path := arena.str("/masked")
	if arena.err != nil {
		return arena.err
	}
	mkdir := mkdiratSQE(path)
	mkdir.length = 0o777
	if err := ring.expect("MKDIRAT", mkdir, 0); err != nil {
		return err
	}
	fd, err := ring.expectFD("OPENAT of the directory", openatSQE(path, linux.O_RDONLY|linux.O_DIRECTORY))
	if err != nil {
		return err
	}
	return expectFileMode(ring.task, fd, 0o750)
}

// testOpenatRLimitNoFile verifies that OPENAT obeys RLIMIT_NOFILE of the
// submitter, with and without IOSQE_ASYNC.
func testOpenatRLimitNoFile(ring *taskRingHelper, arena *userArena) (err error) {
	if _, err := createTaskRegularFD(ring.task, "/f", nil); err != nil {
		return err
	}
	path := arena.str("/f")
	if arena.err != nil {
		return arena.err
	}
	old, err := ring.task.Limits().Set(limits.NumberOfFiles, limits.Limit{Cur: 2, Max: 1024}, true)
	if err != nil {
		return err
	}
	defer func() {
		_, rerr := ring.task.Limits().Set(limits.NumberOfFiles, old, true)
		err = errors.Join(err, rerr)
	}()
	inline := openatSQE(path, linux.O_RDONLY)
	async := inline
	async.flags = linux.IOSQE_ASYNC
	return ring.expectSteps([]ringStep{
		{"OPENAT at RLIMIT_NOFILE", inline, errRes(linuxerr.EMFILE)},
		{"async OPENAT at RLIMIT_NOFILE", async, errRes(linuxerr.EMFILE)},
	})
}

// TestIOUringLinkatEmptyPath verifies LINKAT with AT_EMPTY_PATH. The opener of
// the file and a holder of CAP_DAC_READ_SEARCH may link it; other credentials
// get ENOENT.
func TestIOUringLinkatEmptyPath(t *testing.T) {
	hRoot := bootIOUringTestTask(t, "iouring-linkat-empty")
	unprivCreds := auth.NewUserCredentials(65534, 65534, nil, &auth.TaskCapabilities{}, hRoot.k.RootUserNamespace())
	hUnpriv := spawnPeerTaskWithCreds(t, hRoot, unprivCreds)

	var ring *taskRingHelper
	hRoot.run(t, func(task *kernel.Task) error {
		var err error
		ring, err = newTaskRingHelper(task, hRoot.scratch, 8, 0)
		return err
	})
	ringFile := shareRing(t, hRoot, ring)
	defer ringFile.DecRef(hRoot.k.SupervisorContext())
	personality := registerPersonality(t, hUnpriv, ringFile)

	hRoot.run(t, func(task *kernel.Task) error {
		if err := makeTaskDir(task, "/open", 0o777); err != nil {
			return err
		}
		fd, err := createTaskRegularFD(task, "/open/f", []byte("linked"))
		if err != nil {
			return err
		}
		arena := newUserArena(task, hRoot.scratch)
		empty, link := arena.str(""), arena.str("/open/link")
		if arena.err != nil {
			return arena.err
		}
		allowed := linkatSQE(fd, empty, link, linux.AT_EMPTY_PATH)
		denied := allowed
		denied.personality = personality
		if err := ring.expectSteps([]ringStep{
			{"LINKAT AT_EMPTY_PATH with other credentials", denied, errRes(linuxerr.ENOENT)},
			{"OPENAT of the refused link", openatSQE(link, linux.O_RDONLY), errRes(linuxerr.ENOENT)},
			{"LINKAT AT_EMPTY_PATH", allowed, 0},
			{"LINKAT AT_EMPTY_PATH to an existing name", allowed, errRes(linuxerr.EEXIST)},
		}); err != nil {
			return err
		}
		_, err = ring.expectFD("OPENAT of the link", openatSQE(link, linux.O_RDONLY))
		return err
	})
}
