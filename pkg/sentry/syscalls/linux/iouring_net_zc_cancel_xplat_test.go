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
	"sync"
	"testing"
	"time"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/sentry/iouring"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/sentry/kernel/auth"
	"z.gfire.dev/gvx/pkg/sentry/memmap"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
)

// netBlockingFault is a mapping whose first page fault blocks until release
// closes, and then fails with EFAULT.
type netBlockingFault struct {
	startOnce, releaseOnce sync.Once
	started, release       chan struct{}
}

func (m *netBlockingFault) unblock() { m.releaseOnce.Do(func() { close(m.release) }) }

func (*netBlockingFault) AddMapping(context.Context, memmap.MappingSpace, hostarch.AddrRange, uint64, bool) error {
	return nil
}

func (*netBlockingFault) RemoveMapping(context.Context, memmap.MappingSpace, hostarch.AddrRange, uint64, bool) {
}

func (*netBlockingFault) CopyMapping(context.Context, memmap.MappingSpace, hostarch.AddrRange, hostarch.AddrRange, uint64, bool) error {
	return nil
}

func (m *netBlockingFault) Translate(context.Context, memmap.MappableRange, memmap.MappableRange, hostarch.AccessType) ([]memmap.Translation, error) {
	m.startOnce.Do(func() { close(m.started) })
	<-m.release
	return nil, linuxerr.EFAULT
}

func (*netBlockingFault) MayUseHugepages() bool { return false }

func (*netBlockingFault) InvalidateUnsavable(context.Context) error { return nil }

// User data of the requests in the test below.
const (
	zcCancelSendUD    = 0x7c01
	zcCancelTimeoutUD = 0x7c02
	zcCancelReadUD    = 0x7c03
)

// TestIOUringSendZCCancelOnNonSQPollOffloadsCountTimeoutFollowUp shares a ring
// between process P1, which parks a SEND_ZC on a full TCP socket, and process
// P2, which arms TIMEOUT with a count of 1 linked to a READ into a page whose
// fault blocks. The exit of P1 cancels the SEND_ZC on its task goroutine, and
// that CQE pair fires the timeout. The exit must not run the linked READ
// itself, because Kernel.Pause would wait for it. The CQE pair must also stay
// together.
func TestIOUringSendZCCancelOnNonSQPollOffloadsCountTimeoutFollowUp(t *testing.T) {
	h := bootIOUringTestTask(t, "iouring-sendzc-cancel-follow-up", withIOUringTestNetwork(t))
	fault := &netBlockingFault{started: make(chan struct{}), release: make(chan struct{})}
	t.Cleanup(fault.unblock)
	p1 := spawnPeerTaskWithCreds(t, h, auth.NewRootCredentials(h.k.RootUserNamespace()))

	var (
		params         linux.IOUringParams
		ring, client   *vfs.FileDescription
		p2             *netTest
		supervisorCtx  = h.k.SupervisorContext()
		wantUnfinished = func(ch <-chan struct{}, d time.Duration) bool {
			select {
			case <-ch:
				return false
			case <-time.After(d):
				return true
			}
		}
	)
	runNetTest(t, h, 0, func(n *netTest) {
		fd, _ := n.tcp()
		n.fill(fd)
		p2, params, ring, client = n, n.params, n.file(n.ringFD), n.file(fd)
	})
	t.Cleanup(func() { client.DecRef(supervisorCtx) })
	p1.run(t, func(task *kernel.Task) error { return parkSharedSendZC(task, ring, client, params) })
	ring.DecRef(supervisorCtx)
	h.run(t, func(task *kernel.Task) error { return submitBlockedFollowUp(p2, task, fault) })

	if err := h.k.SendExternalSignalThreadGroup(p1.task.ThreadGroup(), &linux.SignalInfo{Signo: int32(linux.SIGKILL)}); err != nil {
		t.Fatalf("SIGKILL P1: %v", err)
	}
	if wantUnfinished(fault.started, 5*time.Second) {
		t.Fatal("the linked READ never faulted on the blocking page")
	}
	exited := make(chan struct{})
	go func() {
		p1.task.ThreadGroup().WaitExited()
		close(exited)
	}()
	if wantUnfinished(exited, 3*time.Second) {
		fault.unblock()
		<-exited
		t.Fatal("the exit of P1 ran the linked READ of the timeout itself")
	}
	paused := make(chan struct{})
	go func() {
		h.k.Pause()
		close(paused)
	}()
	blocked := wantUnfinished(paused, 5*time.Second)
	fault.unblock()
	<-paused
	h.k.Unpause()
	if blocked {
		t.Fatal("Kernel.Pause blocked behind the linked READ")
	}
	h.run(t, func(*kernel.Task) (err error) {
		defer recoverNetFailure(&err)
		p2.want("SEND_ZC, TIMEOUT, and READ",
			netCQE{zcCancelSendUD, netErrno(linuxerr.ECANCELED), linux.IORING_CQE_F_MORE},
			netCQE{zcCancelSendUD, 0, netNotifFlag()},
			netCQE{zcCancelTimeoutUD, 0, 0},
			netCQE{zcCancelReadUD, netErrno(linuxerr.EFAULT), 0})
		return nil
	})
	if st := iouring.SandboxStats(h.k); st.Inflight != 0 {
		t.Fatalf("stats = %+v, want nothing in flight", st)
	}
}

// parkSharedSendZC installs ring and the full socket client in task and submits
// a SEND_ZC that waits for room.
func parkSharedSendZC(task *kernel.Task, ring, client *vfs.FileDescription, params linux.IOUringParams) (err error) {
	defer recoverNetFailure(&err)
	ringFD, err := task.NewFDFrom(0, ring, kernel.FDFlags{})
	if err != nil {
		return err
	}
	clientFD, err := task.NewFDFrom(0, client, kernel.FDFlags{})
	if err != nil {
		return err
	}
	rings, sqes, err := mapExistingRingForTask(task, ringFD, &params)
	if err != nil {
		return err
	}
	mem, err := mmapTaskAnonPages(task, 1)
	if err != nil {
		return err
	}
	n := &netTest{
		taskRingHelper: &taskRingHelper{task: task, ringFD: ringFD, params: params, ringsAddr: rings, sqesAddr: sqes},
		next:           mem,
		end:            mem + hostarch.Addr(hostarch.PageSize),
	}
	zc := netSQE(linux.IORING_OP_SEND_ZC, clientFD, n.reserve(64), 64)
	zc.userData = zcCancelSendUD
	n.submit(zc)
	n.wantNone("SEND_ZC on a full socket")
	return nil
}

// submitBlockedFollowUp submits TIMEOUT with a count of 1 linked to a READ into
// a page of fault. The ring already took one SQE from another process.
func submitBlockedFollowUp(n *netTest, task *kernel.Task, fault *netBlockingFault) (err error) {
	defer recoverNetFailure(&err)
	n.sqTail++
	fd, err := openTmpfsFileFD(task, "/sendzc-follow-up", linux.O_RDWR|linux.O_CREAT)
	if err != nil {
		return err
	}
	n.write(fd, "follow-up")
	page, err := task.MemoryManager().MMap(task, memmap.MMapOpts{
		Length:   uint64(hostarch.PageSize),
		Perms:    hostarch.ReadWrite,
		MaxPerms: hostarch.AnyAccess,
		Mappable: fault,
	})
	if err != nil {
		return err
	}
	timeout := netLinked(netSQE(linux.IORING_OP_TIMEOUT, -1, n.put(append([]byte{60}, make([]byte, 15)...)), 1))
	timeout.off = 1
	timeout.userData = zcCancelTimeoutUD
	read := liburingPrepRead(fd, page, 8, 0)
	read.userData = zcCancelReadUD
	n.submit(timeout, read)
	return nil
}
