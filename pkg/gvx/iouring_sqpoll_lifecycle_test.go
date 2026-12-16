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
	"testing"
	"time"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/sentry/arch"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
)

// sqpollTestRunAsync runs fn as task work on h.task and returns its error
// channel without waiting.
func (h *ckptTaskHarness) sqpollTestRunAsync(fn func(*kernel.Task) error) <-chan error {
	done := make(chan error, 1)
	h.task.RegisterWork(ckptTestTaskWork(func(task *kernel.Task) {
		defer func() {
			if r := recover(); r != nil {
				done <- fmt.Errorf("task panicked: %v", r)
			}
		}()
		done <- fn(task)
	}))
	h.pctx.Interrupt()
	return done
}

// sqPollCreatorWithPeer creates an SQPOLL ring in a new creator thread group
// and installs its descriptor in h.task. h.task is init, so it outlives the
// creator; the creator is the task the tests kill.
func sqPollCreatorWithPeer(t *testing.T, h *ckptTaskHarness) (creator *ckptTaskHarness, creatorFD, peerFD int32) {
	t.Helper()
	creator = spawnCkptPeerTask(t, h)
	var ringFile *vfs.FileDescription
	creator.run(t, func(task *kernel.Task) error {
		fd, _, _, _, err := ckptSetupRing(task, creator.scratch, 8, linux.IORING_SETUP_NO_SQARRAY|linux.IORING_SETUP_SQPOLL)
		if err != nil {
			return err
		}
		creatorFD = fd
		ringFile = task.GetFile(fd)
		if ringFile == nil {
			return linuxerr.EBADF
		}
		return nil
	})
	h.run(t, func(task *kernel.Task) error {
		defer ringFile.DecRef(task)
		fd, err := task.NewFDFrom(0, ringFile, kernel.FDFlags{})
		peerFD = fd
		return err
	})
	return creator, creatorFD, peerFD
}

// killAndWait SIGKILLs the thread group of h.task and waits for it to exit.
func killAndWait(t *testing.T, h *ckptTaskHarness) {
	t.Helper()
	if err := h.k.SendExternalSignalThreadGroup(h.task.ThreadGroup(), &linux.SignalInfo{Signo: int32(linux.SIGKILL)}); err != nil {
		t.Fatalf("SIGKILL: %v", err)
	}
	exited := make(chan struct{})
	go func() {
		h.task.ThreadGroup().WaitExited()
		close(exited)
	}()
	select {
	case <-exited:
	case <-time.After(10 * time.Second):
		t.Fatal("thread group did not exit after SIGKILL")
	}
}

// TestIOUringSQPollPeerEnterRacesPollerStop runs a peer thread group that
// enters a shared SQPOLL ring in a loop while the creator exits and the
// poller stops. Stopping clears the creator MM and FDTable pointers under
// sqPoll.mu, so every reader must take sqPoll.mu too; run it with -race.
func TestIOUringSQPollPeerEnterRacesPollerStop(t *testing.T) {
	h := bootCkptIOUringKernel(t, "iouring-sqpoll-peer-stop-race")
	creator, _, peerFD := sqPollCreatorWithPeer(t, h)

	const enters = 2000
	enterDone := h.sqpollTestRunAsync(func(task *kernel.Task) error {
		for range enters {
			// EOWNERDEAD after the creator exits is expected; only the
			// concurrent reads of the creator identity matter here.
			_, _ = ckptInvokeSyscall(task, 426, arch.SyscallArguments{
				{Value: uintptr(peerFD)}, {Value: 0}, {Value: 0}, {Value: linux.IORING_ENTER_SQ_WAKEUP},
			})
		}
		return nil
	})
	killAndWait(t, creator)
	select {
	case err := <-enterDone:
		if err != nil {
			t.Fatalf("peer enter loop: %v", err)
		}
	case <-time.After(30 * time.Second):
		t.Fatal("peer enter loop did not finish")
	}

	// The poller stopped for good once the creator exited.
	h.run(t, func(task *kernel.Task) error {
		_, err := ckptInvokeSyscall(task, 426, arch.SyscallArguments{
			{Value: uintptr(peerFD)}, {Value: 0}, {Value: 0}, {Value: linux.IORING_ENTER_SQ_WAKEUP},
		})
		if !linuxerr.Equals(linuxerr.EOWNERDEAD, err) {
			return fmt.Errorf("io_uring_enter after creator exit = %v, want EOWNERDEAD", err)
		}
		return nil
	})
}
