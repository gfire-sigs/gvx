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
	"testing"
	"time"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/sentry/arch"
	"z.gfire.dev/gvx/pkg/sentry/iouring"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/sentry/kernel/auth"
)

func TestIOUringPathForkedSharerDifferentCwdAndRoot(t *testing.T) {
	hA := bootIOUringTestTask(t, "iouring-path-sharer")
	hB := spawnPeerTaskWithCreds(t, hA, auth.NewRootCredentials(hA.k.RootUserNamespace()))

	var ringA *taskRingHelper
	hA.run(t, func(task *kernel.Task) error {
		for _, dir := range []string{"/dirA", "/dirB", "/jail"} {
			if err := makeTaskDir(task, dir, 0o755); err != nil {
				return err
			}
		}
		for path, content := range map[string]string{
			"/dirA/target.txt":       "from-A",
			"/dirB/target.txt":       "from-B-longer",
			"/jail/only-in-jail.txt": "jailed",
		} {
			if _, err := createTaskRegularFD(task, path, []byte(content)); err != nil {
				return err
			}
		}
		if err := taskChdir(task, "/dirA", false); err != nil {
			return err
		}
		var err error
		ringA, err = newTaskRingHelper(task, hA.scratch, 16, 0)
		return err
	})
	ringFile := shareRing(t, hA, ringA)
	defer ringFile.DecRef(hA.k.SupervisorContext())

	// Task B shares the ring but has its own working directory and root.
	hB.run(t, func(task *kernel.Task) error {
		ring, err := attachTaskRing(task, ringFile, ringA.params)
		if err != nil {
			return err
		}
		arena := newUserArena(task, hB.scratch)
		relative, buf := arena.str("target.txt"), arena.reserve(linux.SizeOfStatx)
		jailed, outside := arena.str("/only-in-jail.txt"), arena.str("/dirA/target.txt")
		if arena.err != nil {
			return arena.err
		}

		if err := taskChdir(task, "/dirB", false); err != nil {
			return err
		}
		st, err := ring.expectStatx("peer STATX of a relative path", statxSQE(linux.AT_FDCWD, relative, buf, 0))
		if err != nil {
			return err
		}
		if want := uint64(len("from-B-longer")); st.Size != want {
			return fmt.Errorf("peer STATX size = %d, want %d (the working directory of task B)", st.Size, want)
		}

		if err := taskChdir(task, "/jail", true); err != nil {
			return err
		}
		if _, err := ring.expectFD("OPENAT inside the root of task B", openatSQE(jailed, linux.O_RDONLY)); err != nil {
			return err
		}
		return ring.expect("STATX outside the root of task B", statxSQE(linux.AT_FDCWD, outside, buf, 0), errRes(linuxerr.ENOENT))
	})
}

func TestIOUringPathPersonalityCredentials(t *testing.T) {
	hRoot := bootIOUringTestTask(t, "iouring-path-pers")
	unprivCreds := auth.NewUserCredentials(65534, 65534, nil, &auth.TaskCapabilities{}, hRoot.k.RootUserNamespace())
	hUnpriv := spawnPeerTaskWithCreds(t, hRoot, unprivCreds)

	var ring *taskRingHelper
	hRoot.run(t, func(task *kernel.Task) error {
		if err := makeTaskDir(task, "/secret", 0o700); err != nil {
			return err
		}
		if _, err := createTaskRegularFD(task, "/secret/file.txt", []byte("top-secret")); err != nil {
			return err
		}
		var err error
		ring, err = newTaskRingHelper(task, hRoot.scratch, 16, 0)
		return err
	})
	ringFile := shareRing(t, hRoot, ring)
	defer ringFile.DecRef(hRoot.k.SupervisorContext())
	personality := registerPersonality(t, hUnpriv, ringFile)

	hRoot.run(t, func(task *kernel.Task) error {
		arena := newUserArena(task, hRoot.scratch)
		file, newDir, buf := arena.str("/secret/file.txt"), arena.str("/secret/sub"), arena.reserve(linux.SizeOfStatx)
		if arena.err != nil {
			return arena.err
		}
		steps := []ringStep{
			{"unprivileged OPENAT", openatSQE(file, linux.O_RDONLY), errRes(linuxerr.EACCES)},
			{"unprivileged STATX", statxSQE(linux.AT_FDCWD, file, buf, 0), errRes(linuxerr.EACCES)},
			{"unprivileged MKDIRAT", mkdiratSQE(newDir), errRes(linuxerr.EACCES)},
		}
		for i := range steps {
			steps[i].sqe.personality = personality
		}
		if err := ring.expectSteps(steps); err != nil {
			return err
		}
		// The default credentials of the ring owner succeed on the same path.
		_, err := ring.expectFD("root OPENAT", openatSQE(file, linux.O_RDONLY))
		return err
	})
}

func TestIOUringPathBlockedWorkerCancelRingCloseAndTaskExit(t *testing.T) {
	t.Run("cancel_blocked_fifo_open", testCancelFIFOOpen)
	t.Run("cancel_in_fifo_wait_posts_eintr", testCancelInFIFOWait)
	t.Run("ring_close_interrupts_blocked_fifo_open", testRingCloseInterruptsFIFOOpen)
	t.Run("task_exit_interrupts_blocked_fifo_open", testTaskExitInterruptsFIFOOpen)
}

// submitFIFOOpen creates a FIFO without a peer at path and submits a blocking
// OPENAT of it.
func submitFIFOOpen(ring *taskRingHelper, scratch hostarch.Addr, path string, flags uint32, userData uint64) error {
	arena := newUserArena(ring.task, scratch)
	addr := arena.str(path)
	if arena.err != nil {
		return arena.err
	}
	if err := makeTmpfsFIFO(ring.task, path); err != nil {
		return err
	}
	sqe := openatSQE(addr, flags)
	sqe.userData = userData
	return ring.submitOnly(sqe)
}

// cancelAndCollect cancels target and returns the CQEs of target and of the
// cancellation, which has the user data target+1.
func cancelAndCollect(ring *taskRingHelper, target uint64) (map[uint64]int32, error) {
	if err := ring.submitOnly(rawIOUringSQE{opcode: linux.IORING_OP_ASYNC_CANCEL, addr: target, userData: target + 1}); err != nil {
		return nil, err
	}
	cqes, err := ring.waitN(2)
	if err != nil {
		return nil, err
	}
	got := map[uint64]int32{cqes[0].UserData: cqes[0].Res, cqes[1].UserData: cqes[1].Res}
	for _, ud := range []uint64{target, target + 1} {
		if _, ok := got[ud]; !ok {
			return nil, fmt.Errorf("CQEs = %+v, want user_data %d and %d", cqes, target, target+1)
		}
	}
	return got, nil
}

func testCancelFIFOOpen(t *testing.T) {
	h := bootIOUringTestTask(t, "iouring-path-cancel")
	h.run(t, func(task *kernel.Task) error {
		ring, err := newTaskRingHelper(task, h.scratch, 16, 0)
		if err != nil {
			return err
		}
		if err := submitFIFOOpen(ring, h.scratch, "/block.fifo", linux.O_RDONLY, 77); err != nil {
			return err
		}
		got, err := cancelAndCollect(ring, 77)
		if err != nil {
			return err
		}
		// The worker may be queued (0) or running (-EALREADY).
		if res := got[77]; res != errRes(linuxerr.EINTR) && res != errRes(linuxerr.ECANCELED) {
			return fmt.Errorf("cancelled FIFO OPENAT res = %d, want -EINTR or -ECANCELED", res)
		}
		if res := got[78]; res != 0 && res != errRes(linuxerr.EALREADY) {
			return fmt.Errorf("ASYNC_CANCEL res = %d, want 0 or -EALREADY", res)
		}
		return nil
	})
}

// testCancelInFIFOWait cancels an OPENAT inside the FIFO wait. An OPENAT with
// O_CREAT on an existing FIFO counts in InterruptibleWorkers only there. The
// cancellation ends the wait with the EINTR of VFSPipe.Open, as a signal does
// on the task path.
func testCancelInFIFOWait(t *testing.T) {
	h := bootIOUringTestTask(t, "iouring-path-cancel-wait")
	h.run(t, func(task *kernel.Task) error {
		ring, err := newTaskRingHelper(task, h.scratch, 16, 0)
		if err != nil {
			return err
		}
		if err := submitFIFOOpen(ring, h.scratch, "/wait.fifo", linux.O_RDONLY|linux.O_CREAT, 87); err != nil {
			return err
		}
		if err := waitIOUringFIFOOpenWait(task.Kernel()); err != nil {
			return err
		}
		got, err := cancelAndCollect(ring, 87)
		if err != nil {
			return err
		}
		if got[87] != errRes(linuxerr.EINTR) || got[88] != errRes(linuxerr.EALREADY) {
			return fmt.Errorf("results = %v, want OPENAT -EINTR and ASYNC_CANCEL -EALREADY", got)
		}
		return nil
	})
}

// testRingCloseInterruptsFIFOOpen closes the ring descriptor while a worker
// waits in a FIFO open. The kernel shutdown then unmaps the ring and must
// finish without a hang.
func testRingCloseInterruptsFIFOOpen(t *testing.T) {
	h := bootIOUringTestTask(t, "iouring-path-close")
	h.run(t, func(task *kernel.Task) error {
		ring, err := newTaskRingHelper(task, h.scratch, 16, 0)
		if err != nil {
			return err
		}
		if err := submitFIFOOpen(ring, h.scratch, "/close.fifo", linux.O_RDONLY|linux.O_CREAT, 88); err != nil {
			return err
		}
		if err := waitIOUringFIFOOpenWait(task.Kernel()); err != nil {
			return err
		}
		if _, _, err := Close(task, 3, arch.SyscallArguments{{Value: uintptr(ring.ringFD)}}); err != nil {
			return fmt.Errorf("close(ringFD): %w", err)
		}
		return nil
	})
}

func testTaskExitInterruptsFIFOOpen(t *testing.T) {
	hParent := bootIOUringTestTask(t, "iouring-path-exit")
	hChild := spawnPeerTaskWithCreds(t, hParent, auth.NewRootCredentials(hParent.k.RootUserNamespace()))

	var ring *taskRingHelper
	hParent.run(t, func(task *kernel.Task) error {
		var err error
		ring, err = newTaskRingHelper(task, hParent.scratch, 16, 0)
		return err
	})
	ringFile := shareRing(t, hParent, ring)
	defer ringFile.DecRef(hParent.k.SupervisorContext())

	hChild.run(t, func(task *kernel.Task) error {
		childRing, err := attachTaskRing(task, ringFile, ring.params)
		if err != nil {
			return err
		}
		return submitFIFOOpen(childRing, hChild.scratch, "/exit.fifo", linux.O_RDONLY|linux.O_CREAT, 99)
	})
	// Wait until the open blocks in the FIFO wait, so the exit interrupts that
	// wait rather than a queued request.
	if err := waitIOUringFIFOOpenWait(hChild.k); err != nil {
		t.Fatal(err)
	}

	if err := hChild.k.SendExternalSignalThreadGroup(hChild.task.ThreadGroup(), &linux.SignalInfo{Signo: int32(linux.SIGKILL)}); err != nil {
		t.Fatalf("kill child: %v", err)
	}
	hChild.pctx.Interrupt()
	hChild.task.ThreadGroup().WaitExited()

	// The parent observes the interrupted request on the shared ring.
	hParent.run(t, func(*kernel.Task) error {
		cqe, err := ring.waitOne()
		if err != nil {
			return err
		}
		if cqe.UserData != 99 || cqe.Res != errRes(linuxerr.EINTR) {
			return fmt.Errorf("FIFO OPENAT of the exited child: CQE = %+v, want user_data 99 and -EINTR", cqe)
		}
		return nil
	})
}

func TestIOUringPathSQPoll(t *testing.T) {
	const payload = "sqpoll-path-chain"
	h := bootIOUringTestTask(t, "iouring-path-sqpoll")
	h.run(t, func(task *kernel.Task) error {
		ring, err := newTaskSQPollRing(task, h.scratch, 16, 50)
		if err != nil {
			return err
		}
		if _, err := createTaskRegularFD(task, "/sqp.txt", []byte(payload)); err != nil {
			return err
		}
		arena := newUserArena(task, h.scratch)
		reg, file, dir := arena.reserve(32), arena.str("/sqp.txt"), arena.str("/sqp-dir")
		buf, st := arena.reserve(len(payload)), arena.reserve(linux.SizeOfStatx)
		if arena.err != nil {
			return arena.err
		}
		if err := registerSparseFiles(task, ring.ringFD, hostarch.Addr(reg), 4); err != nil {
			return err
		}

		mkdir, statx := mkdiratSQE(dir), statxSQE(linux.AT_FDCWD, file, st, 0)
		mkdir.userData, statx.userData = 10, 11
		sqes := append(openReadCloseChain(file, buf, uint32(len(payload)), 0, 0, 0), mkdir, statx)
		got, err := ring.sqpollBatch(sqes)
		if err != nil {
			return err
		}
		if want := (map[uint64]int32{1: 0, 2: int32(len(payload)), 3: 0, 10: 0, 11: 0}); !maps.Equal(got, want) {
			return fmt.Errorf("SQPOLL results = %v, want %v", got, want)
		}
		if err := expectUserBytes(task, "SQPOLL linked read", buf, payload); err != nil {
			return err
		}
		stat, err := getUserStatx(task, hostarch.Addr(st))
		if err != nil {
			return err
		}
		if stat.Size != uint64(len(payload)) {
			return fmt.Errorf("SQPOLL STATX size = %d, want %d", stat.Size, len(payload))
		}
		return nil
	})
}

// waitIOUringFIFOOpenWait waits until one io_uring OPENAT with O_CREAT blocks
// in its FIFO open wait. Such an open counts in InterruptibleWorkers only
// there (Section 9.2.2).
func waitIOUringFIFOOpenWait(k *kernel.Kernel) error {
	deadline := time.Now().Add(5 * time.Second)
	for iouring.SandboxStats(k).InterruptibleWorkers < 1 {
		if time.Now().After(deadline) {
			return fmt.Errorf("io_uring OPENAT did not reach its FIFO open wait")
		}
		time.Sleep(time.Millisecond)
	}
	return nil
}
