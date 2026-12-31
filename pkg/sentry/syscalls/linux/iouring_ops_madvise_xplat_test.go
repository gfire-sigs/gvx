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
	"testing"
	"time"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/sentry/iouring"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
)

func madviseSQE(addr hostarch.Addr, length, advice uint32) rawIOUringSQE {
	return rawIOUringSQE{opcode: linux.IORING_OP_MADVISE, fd: -1, addr: uint64(addr), length: length, opFlags: advice}
}

// TestIOUringMadvise verifies the effect of MADV_DONTNEED, the length fields,
// and the errors of MADVISE. A nonzero sqe.off is a 64-bit length that wins
// over sqe.len.
func TestIOUringMadvise(t *testing.T) {
	runRingTest(t, "iouring-madvise", 0, func(r *ringRig) error {
		page, err := r.pages(1)
		if err != nil {
			return err
		}
		size := uint32(hostarch.PageSize)
		long := madviseSQE(page, 0, linux.MADV_DONTNEED)
		long.off = uint64(size)
		both := madviseSQE(page, 1, linux.MADV_DONTNEED)
		both.off = uint64(size)
		for _, s := range []struct {
			name string
			sqe  rawIOUringSQE
		}{
			{"32-bit length", madviseSQE(page, size, linux.MADV_DONTNEED)},
			{"64-bit length on a worker", withAsync(long)},
			{"both lengths", both},
		} {
			if _, err := r.task.CopyOutBytes(page, []byte("dirty")); err != nil {
				return err
			}
			if err := r.expect(s.name, s.sqe, 0); err != nil {
				return err
			}
			if err := expectUserBytes(r.task, s.name, uint64(page), "\x00\x00\x00\x00\x00"); err != nil {
				return err
			}
		}
		return r.expectStages(false, []ringStep{
			{"MADV_REMOVE on private anonymous memory", madviseSQE(page, size, linux.MADV_REMOVE), errRes(linuxerr.EINVAL)},
			{"MADV_HWPOISON", madviseSQE(page, size, linux.MADV_HWPOISON), errRes(linuxerr.EPERM)},
			{"unknown advice", madviseSQE(page, size, 0x7fff), errRes(linuxerr.EINVAL)},
		})
	})
}

// TestIOUringMadviseAfterSubmitterExitReturnsECANCELED verifies that a queued
// MADVISE fails with ECANCELED after its submitter released the memory manager,
// and that it does not touch another one.
func TestIOUringMadviseAfterSubmitterExitReturnsECANCELED(t *testing.T) {
	t.Run("explicit async", func(t *testing.T) {
		testMadviseAfterExit(t, withAsync(madviseSQE(0, uint32(hostarch.PageSize), linux.MADV_DONTNEED)))
	})
	t.Run("remove requires a worker", func(t *testing.T) {
		testMadviseAfterExit(t, madviseSQE(0, uint32(hostarch.PageSize), linux.MADV_REMOVE))
	})
}

func testMadviseAfterExit(t *testing.T, sqe rawIOUringSQE) {
	h := bootIOUringTestTask(t, "iouring-madvise-after-exit")
	if err := iouring.SetLimits(h.k, iouring.Limits{MaxWorkers: 1}); err != nil {
		t.Fatalf("SetLimits: %v", err)
	}
	var (
		r    *ringRig
		gate *gatedFD
	)
	h.run(t, func(task *kernel.Task) error {
		var err error
		if r, err = newRingRig(h, task, 0); err != nil {
			return err
		}
		var fd int32
		if gate, fd, err = newGatedFD(task); err != nil {
			return err
		}
		return submitGatedRead(r, fd)
	})
	// The SPLICE occupies the only worker, so the MADVISE stays queued.
	select {
	case <-gate.started:
	case <-time.After(5 * time.Second):
		t.Fatal("the gated SPLICE did not start")
	}
	ringFile := shareRing(t, h, r.taskRingHelper)
	defer ringFile.DecRef(h.k.SupervisorContext())
	peer := spawnPeerTaskWithCreds(t, h, h.task.Credentials())
	submitPeerMadvise(t, peer, ringFile, r, sqe)
	killPeer(t, peer)

	close(gate.release)
	h.run(t, func(*kernel.Task) error {
		return r.expectAll("MADVISE after exit", map[uint64]int32{1: 4, 2: errRes(linuxerr.ECANCELED)})
	})
}

// submitPeerMadvise submits a MADVISE of the memory of peer for a worker.
func submitPeerMadvise(t *testing.T, peer *ioUringTaskHarness, ringFile *vfs.FileDescription, r *ringRig, sqe rawIOUringSQE) {
	t.Helper()
	peer.run(t, func(task *kernel.Task) error {
		ring, err := attachTaskRing(task, ringFile, r.params)
		if err != nil {
			return err
		}
		ring.sqTail = r.sqTail
		page, err := mmapTaskAnonPages(task, 1)
		if err != nil {
			return err
		}
		sqe.addr = uint64(page)
		return ring.submitOnly(withUserData(sqe, 2))
	})
}

// signalKill sends SIGKILL to the thread group of h.
func signalKill(t *testing.T, h *ioUringTaskHarness) {
	t.Helper()
	sigkill := &linux.SignalInfo{Signo: int32(linux.SIGKILL)}
	if err := h.k.SendExternalSignalThreadGroup(h.task.ThreadGroup(), sigkill); err != nil {
		t.Errorf("SIGKILL: %v", err)
	}
	h.pctx.Interrupt()
}

// killPeer kills the thread group of peer and waits until it exited.
func killPeer(t *testing.T, peer *ioUringTaskHarness) {
	t.Helper()
	signalKill(t, peer)
	peer.task.ThreadGroup().WaitExited()
}
