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
	"fmt"
	"maps"
	"testing"
	"time"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/sentry/arch"
	"z.gfire.dev/gvx/pkg/sentry/iouring"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	stateio "z.gfire.dev/gvx/pkg/sentry/state/stateio"
	slinux "z.gfire.dev/gvx/pkg/sentry/syscalls/linux"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
	"z.gfire.dev/gvx/pkg/usermem"
)

// armedWaitOps is a ring with one armed request of each opcode that waits for
// an epoll file, a futex, or a child.
type armedWaitOps struct {
	ring *waitOpRing
	// words holds the futex word of FUTEX_WAIT, then the two words of
	// FUTEX_WAITV.
	words hostarch.Addr
	pipeW *vfs.FileDescription
	child kernel.ThreadID
}

// readyResults maps the user_data of each request to its CQE result after
// makeReady.
var readyResults = map[uint64]int32{
	1: 1, // EPOLL_WAIT reports one event.
	2: 0, // WAITID.
	3: 0, // FUTEX_WAIT.
	4: 1, // FUTEX_WAITV reports the index of the changed word.
}

func armWaitOps(task *kernel.Task, h *ckptTaskHarness) (*armedWaitOps, error) {
	ring, err := newWaitOpRing(task, h, 0)
	if err != nil {
		return nil, err
	}
	a := &armedWaitOps{ring: ring, words: h.scratch + 512}
	epFD, err := a.openEpoll(task, h.scratch+768)
	if err != nil {
		return nil, err
	}
	pid, _, err := slinux.Fork(task, 0, arch.SyscallArguments{})
	if err != nil {
		return nil, fmt.Errorf("fork: %w", err)
	}
	a.child = kernel.ThreadID(pid)

	epollWait := ckptSQE{Opcode: linux.IORING_OP_EPOLL_WAIT, Fd: epFD, AddrOrSpliceOff: uint64(h.scratch + 1024), Len: 1, UserData: 1}
	waitid := ckptSQE{
		Opcode: linux.IORING_OP_WAITID, Fd: int32(pid), Len: linux.P_PID, UserData: 2,
		fileIndex: linux.WEXITED,
	}
	waitv, err := putCkptWaitv(task, h.scratch+1280, []linux.FutexWaitv{
		{Uaddr: uint64(a.words + 4), Flags: futexPrivateU32},
		{Uaddr: uint64(a.words + 8), Flags: futexPrivateU32},
	}, 4)
	if err != nil {
		return nil, err
	}
	wait := ckptFutexSQE(linux.IORING_OP_FUTEX_WAIT, futexPrivateU32, a.words, 0, 3)
	return a, ring.submit(task, epollWait, waitid, wait, waitv)
}

// openEpoll creates an epoll file that watches the read end of a new pipe.
func (a *armedWaitOps) openEpoll(task *kernel.Task, addr hostarch.Addr) (int32, error) {
	rFD, _, rFile, wFile, err := ckptMakePipeFDs(task, addr)
	if err != nil {
		return -1, err
	}
	defer rFile.DecRef(task)
	a.pipeW = wFile
	epFD, _, err := slinux.EpollCreate1(task, 0, arch.SyscallArguments{})
	if err != nil {
		return -1, fmt.Errorf("epoll_create1: %w", err)
	}
	ev := linux.EpollEvent{Events: linux.EPOLLIN}
	if _, err := ev.CopyOut(task, addr); err != nil {
		return -1, err
	}
	if _, _, err := slinux.EpollCtl(task, 0, arch.SyscallArguments{
		{Value: epFD}, {Value: linux.EPOLL_CTL_ADD}, {Value: uintptr(rFD)}, {Value: uintptr(addr)},
	}); err != nil {
		return -1, fmt.Errorf("epoll_ctl: %w", err)
	}
	return int32(epFD), nil
}

// makeReady fulfills every armed request without a futex wake.
func (a *armedWaitOps) makeReady(t *testing.T, h *ckptTaskHarness) {
	t.Helper()
	if _, err := a.pipeW.Write(h.k.SupervisorContext(), usermem.BytesIOSequence([]byte("x")), vfs.WriteOptions{}); err != nil {
		t.Fatalf("write to the pipe: %v", err)
	}
	h.run(t, func(task *kernel.Task) error {
		for _, addr := range []hostarch.Addr{a.words, a.words + 8} {
			if err := ckptPutU32(task, addr, 1); err != nil {
				return err
			}
		}
		return nil
	})
	child := h.k.TaskSet().Root.TaskWithID(a.child)
	if child == nil {
		t.Fatalf("no child with PID %d", a.child)
	}
	tg := child.ThreadGroup()
	if err := h.k.SendExternalSignalThreadGroup(tg, &linux.SignalInfo{Signo: int32(linux.SIGKILL)}); err != nil {
		t.Fatalf("SIGKILL child: %v", err)
	}
	tg.WaitExited()
}

// expectReady verifies on h that every request of ring completed once.
func expectReady(t *testing.T, h *ckptTaskHarness, ring waitOpRing, what string) {
	t.Helper()
	ring.owner = h
	got := make(map[uint64]int32)
	for _, cqe := range ring.peekCQEs(t, len(readyResults)) {
		got[cqe.UserData] = cqe.Res
	}
	if !maps.Equal(got, readyResults) {
		t.Fatalf("%s: CQE results = %v, want %v", what, got, readyResults)
	}
	waitIOUringInflight(t, h, what, 0)
}

// TestIOUringArmedWaitOpsReadyBetweenQuiesceAndSave fulfills an armed
// EPOLL_WAIT, WAITID, FUTEX_WAIT, and FUTEX_WAITV after the checkpoint
// quiesce. The resumed and the restored kernel must complete each of them
// without another event.
func TestIOUringArmedWaitOpsReadyBetweenQuiesceAndSave(t *testing.T) {
	const name = "iouring-wait-ops-ready"
	h := bootCkptIOUringKernel(t, name)
	var armed *armedWaitOps
	h.run(t, func(task *kernel.Task) error {
		var err error
		armed, err = armWaitOps(task, h)
		return err
	})
	t.Cleanup(func() { armed.pipeW.DecRef(h.k.SupervisorContext()) })
	waitIOUringInflight(t, h, "the requests are armed", uint64(len(readyResults)))

	sctx := h.k.SupervisorContext()
	if err := iouring.QuiesceForSave(sctx, h.k, time.Second); err != nil {
		t.Fatalf("QuiesceForSave: %v", err)
	}
	armed.makeReady(t, h)
	restored := saveQuiescedAndRestore(t, h, name)
	expectReady(t, h, *armed.ring, "resumed kernel")
	expectReady(t, restored, *armed.ring, "restored kernel")
}

// saveQuiescedAndRestore saves h after QuiesceForSave, resumes h, and returns a
// kernel that it restored from the saved state.
func saveQuiescedAndRestore(t *testing.T, h *ckptTaskHarness, name string) *ckptTaskHarness {
	t.Helper()
	sctx := h.k.SupervisorContext()
	h.k.Pause()
	var state, pagesMeta, pages bufWriteCloser
	err := h.k.ReceiveTaskStatesChecked()
	if err == nil {
		w := stateio.NewIOWriter(&pages, 256<<10, 64, 4)
		err = h.k.SaveTo(sctx, &state, &pagesMeta, w, true, true, nil, vfs.PrepareSaveOptions{}, nil)
	}
	h.k.BeforeResume(sctx)
	iouring.ResumeAfterSave(h.k)
	h.k.Unpause()
	h.k.OnCheckpointAttempt(err)
	if err != nil {
		t.Fatalf("save: %v", err)
	}
	return restoreCkptTestKernel(t, name, state.Bytes(), pagesMeta.Bytes(), pages.Bytes())
}
