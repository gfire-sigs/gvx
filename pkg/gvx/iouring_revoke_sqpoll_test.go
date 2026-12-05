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
	"sync"
	"testing"
	"time"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/sentry/arch"
	"z.gfire.dev/gvx/pkg/sentry/iouring"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
	"z.gfire.dev/gvx/pkg/usermem"
)

// creatorEvents lists the creator thread group events that close SQPOLL
// admission.
var creatorEvents = []struct {
	name  string
	event string
	run   func(*testing.T, *ckptTaskHarness)
}{
	{name: "Exit", event: "exited", run: killAndWait},
	{name: "Exec", event: "called execve", run: execInit},
}

// sqPollStalledLinkRing is an SQPOLL ring of creator whose poller blocks in
// Stat while it classifies an FSYNC hard-linked to a one-byte WRITE into a
// pipe. h (init) holds the ring open, and the test holds the pipe read end.
type sqPollStalledLinkRing struct {
	h           *ckptTaskHarness
	creator     *ckptTaskHarness
	f           *stalledStatSyncFD
	rFile       *vfs.FileDescription
	releaseStat func()
}

func setupSQPollStalledLinkRing(t *testing.T, h *ckptTaskHarness) *sqPollStalledLinkRing {
	t.Helper()
	f := &stalledStatSyncFD{
		statStarted: make(chan struct{}),
		releaseStat: make(chan struct{}),
		syncStarted: make(chan struct{}),
		releaseSync: make(chan struct{}),
	}
	var statOnce, syncOnce sync.Once
	releaseStat := func() { statOnce.Do(func() { close(f.releaseStat) }) }
	releaseSync := func() { syncOnce.Do(func() { close(f.releaseSync) }) }
	t.Cleanup(releaseSync)
	t.Cleanup(releaseStat)

	s := &sqPollStalledLinkRing{h: h, f: f, releaseStat: releaseStat}
	s.creator = spawnCkptPeerTask(t, h)
	bufAddr := s.creator.scratch + 2*hostarch.Addr(hostarch.PageSize)
	var ringFile *vfs.FileDescription
	s.creator.run(t, func(task *kernel.Task) error {
		ringFD, params, ringsAddr, sqesAddr, err := ckptSetupRing(task, s.creator.scratch, 8, linux.IORING_SETUP_NO_SQARRAY|linux.IORING_SETUP_SQPOLL)
		if err != nil {
			return err
		}
		ringFile = task.GetFile(ringFD)
		_, wfd, rFile, wFile, err := ckptMakePipeFDs(task, s.creator.scratch+640)
		if err != nil {
			return err
		}
		wFile.DecRef(task)
		s.rFile = rFile
		if _, err := task.CopyOutBytes(bufAddr, []byte{'x'}); err != nil {
			return err
		}
		vd := task.Kernel().VFS().NewAnonVirtualDentry("[test-stalled-stat-sync]")
		defer vd.DecRef(task)
		if err := f.vfsfd.Init(f, linux.O_RDWR, task.Credentials(), vd.Mount(), vd.Dentry(), &vfs.FileDescriptionOptions{}); err != nil {
			return err
		}
		defer f.vfsfd.DecRef(task)
		fileFD, err := task.NewFDFrom(0, &f.vfsfd, kernel.FDFlags{})
		if err != nil {
			return err
		}
		if err := ckptPutSQE(task, sqesAddr, 0, linux.IOUringSqe{
			Opcode:   linux.IORING_OP_FSYNC,
			Flags:    linux.IOSQE_IO_HARDLINK,
			Fd:       fileFD,
			UserData: 0x7a01,
		}, 0, 0); err != nil {
			return err
		}
		if err := ckptPutSQE(task, sqesAddr, 1, linux.IOUringSqe{
			Opcode:           linux.IORING_OP_WRITE,
			Fd:               wfd,
			AddrOrSpliceOff:  uint64(bufAddr),
			Len:              1,
			OffOrAddrOrCmdOp: ^uint64(0),
			UserData:         0x7a02,
		}, 0, 0); err != nil {
			return err
		}
		if err := ckptPutU32(task, ringsAddr+hostarch.Addr(params.SqOff.Tail), 2); err != nil {
			return err
		}
		_, err = ckptInvokeSyscall(task, 426, arch.SyscallArguments{
			{Value: uintptr(ringFD)}, {Value: 2}, {Value: 0}, {Value: linux.IORING_ENTER_SQ_WAKEUP},
		})
		return err
	})
	h.run(t, func(task *kernel.Task) error {
		defer ringFile.DecRef(task)
		_, err := task.NewFDFrom(0, ringFile, kernel.FDFlags{})
		return err
	})
	t.Cleanup(func() { s.rFile.DecRef(h.k.SupervisorContext()) })
	select {
	case <-f.statStarted:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for the SQPOLL poller to block in Stat")
	}
	return s
}

// pipeBytes reads what the linked WRITE put into the pipe without blocking.
func (s *sqPollStalledLinkRing) pipeBytes() int {
	var buf [8]byte
	n, _ := s.rFile.Read(s.h.k.SupervisorContext(), usermem.BytesIOSequence(buf[:]), vfs.ReadOptions{})
	return int(n)
}

// TestIOUringSQPollLinkSuccessorRefusedAfterCreatorRevocation covers an
// SQPOLL chain whose head blocks in classification while the creator thread
// group exits or calls execve. Admission refuses the head when Stat returns.
// A hard link continues past a refused head, but the successor captured the
// creator identity at submit, so it must complete with ECANCELED and never
// write through the revoked address space and descriptor table.
func TestIOUringSQPollLinkSuccessorRefusedAfterCreatorRevocation(t *testing.T) {
	for _, ev := range creatorEvents {
		t.Run(ev.name, func(t *testing.T) {
			h := bootCkptIOUringKernel(t, "iouring-sqpoll-link-revoke")
			s := setupSQPollStalledLinkRing(t, h)
			ev.run(t, s.creator)
			s.releaseStat()
			deadline := time.Now().Add(5 * time.Second)
			for {
				if n := s.pipeBytes(); n != 0 {
					t.Fatalf("hard-linked successor wrote %d byte(s) after the creator %s", n, ev.event)
				}
				st := iouring.SandboxStats(h.k)
				if st.Inflight == 0 && st.Workers == 0 {
					break
				}
				if time.Now().After(deadline) {
					t.Fatalf("stats after the creator %s = %+v, want no inflight request", ev.event, st)
				}
				time.Sleep(5 * time.Millisecond)
			}
			time.Sleep(100 * time.Millisecond)
			if n := s.pipeBytes(); n != 0 {
				t.Fatalf("hard-linked successor wrote %d byte(s) after the creator %s", n, ev.event)
			}
		})
	}
}
