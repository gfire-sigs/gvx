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
	"z.gfire.dev/gvx/pkg/sentry/kernel/auth"
	_ "z.gfire.dev/gvx/pkg/sentry/socket/netlink"
	_ "z.gfire.dev/gvx/pkg/sentry/socket/netlink/route"
)

// These tests drop the last reference of a netlink socket on a goroutine
// without a task in its context. The release must then find the kernel
// through the context instead of through the task.

// parkNetlinkPoll parks a POLL_ADD that holds the last reference of a netlink
// socket.
func (n *netTest) parkNetlinkPoll(userData uint64) {
	fd := n.syscall("socket", Socket, linux.AF_NETLINK, uintptr(linux.SOCK_RAW), linux.NETLINK_ROUTE)
	n.submit(rawIOUringSQE{opcode: linux.IORING_OP_POLL_ADD, fd: fd, opFlags: linux.POLLIN, userData: userData})
	if n.params.Flags&linux.IORING_SETUP_SQPOLL != 0 {
		n.waitSQConsumed()
	}
	n.closeFD(fd)
}

// waitSQConsumed waits until the SQPOLL goroutine took every SQE.
func (n *netTest) waitSQConsumed() {
	for deadline := time.Now().Add(2 * time.Second); n.peekU32(n.ringsAddr+hostarch.Addr(n.params.SqOff.Head)) != n.sqTail; {
		if time.Now().After(deadline) {
			n.failf("the SQPOLL goroutine did not take SQE %d", n.sqTail)
		}
		time.Sleep(time.Millisecond)
	}
}

// waitRingsReleased waits until the sandbox of h has no ring and no worker.
func waitRingsReleased(t *testing.T, h *ioUringTaskHarness) {
	t.Helper()
	for deadline := time.Now().Add(2 * time.Second); ; time.Sleep(time.Millisecond) {
		st := iouring.SandboxStats(h.k)
		if st.Rings == 0 && st.Workers == 0 {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("stats = %+v, want no ring and no worker", st)
		}
	}
}

// TestIOUringNetlinkLastRefDropsOffTask drops the socket on the worker of an
// ASYNC_CANCEL with IOSQE_ASYNC.
func TestIOUringNetlinkLastRefDropsOffTask(t *testing.T) {
	h := bootIOUringTestTask(t, "iouring-netlink-worker-drop")
	runNetTest(t, h, 0, func(n *netTest) {
		n.parkNetlinkPoll(1)
		n.cancelAsync(1)
	})
}

// cancelAsync cancels the request userData on a worker.
func (n *netTest) cancelAsync(userData uint64) {
	n.submit(rawIOUringSQE{
		opcode: linux.IORING_OP_ASYNC_CANCEL, flags: linux.IOSQE_ASYNC, fd: -1, addr: userData, userData: 2,
	})
	n.wantSet("ASYNC_CANCEL", netCQE{userData, netErrno(linuxerr.ECANCELED), 0}, netCQE{2, 0, 0})
}

// TestIOUringNetlinkLastRefDropsOnFixedFileDetach drops the socket with the
// fixed file node that a parked request pins after UNREGISTER_FILES.
func TestIOUringNetlinkLastRefDropsOnFixedFileDetach(t *testing.T) {
	h := bootIOUringTestTask(t, "iouring-netlink-fixed-drop")
	runNetTest(t, h, 0, func(n *netTest) {
		fd := n.syscall("socket", Socket, linux.AF_NETLINK, uintptr(linux.SOCK_RAW), linux.NETLINK_ROUTE)
		n.register("REGISTER_FILES", linux.IORING_REGISTER_FILES, n.u32(uint32(fd)), 1)
		n.closeFD(fd)
		n.submit(rawIOUringSQE{
			opcode: linux.IORING_OP_POLL_ADD, flags: linux.IOSQE_FIXED_FILE, opFlags: linux.POLLIN, userData: 1,
		})
		n.register("UNREGISTER_FILES", linux.IORING_UNREGISTER_FILES, 0, 0)
		n.cancelAsync(1)
	})
}

// TestIOUringNetlinkLastRefDropsOnTaskExit drops the socket while the exit of
// the task cancels its parked request.
func TestIOUringNetlinkLastRefDropsOnTaskExit(t *testing.T) {
	h := bootIOUringTestTask(t, "iouring-netlink-exit")
	child := spawnPeerTaskWithCreds(t, h, auth.NewRootCredentials(h.k.RootUserNamespace()))
	runNetTest(t, child, 0, func(n *netTest) { n.parkNetlinkPoll(1) })
	if err := h.k.SendExternalSignalThreadGroup(child.task.ThreadGroup(), &linux.SignalInfo{Signo: int32(linux.SIGKILL)}); err != nil {
		t.Fatalf("SIGKILL: %v", err)
	}
	child.pctx.Interrupt()
	child.task.ThreadGroup().WaitExited()
	waitRingsReleased(t, h)
}

// TestIOUringNetlinkLastRefDropsOnSQPollRingClose drops the socket while the
// last close of an SQPOLL ring cancels the parked request.
func TestIOUringNetlinkLastRefDropsOnSQPollRingClose(t *testing.T) {
	h := bootIOUringTestTask(t, "iouring-netlink-sqpoll-close")
	runNetTest(t, h, linux.IORING_SETUP_SQPOLL, func(n *netTest) {
		n.parkNetlinkPoll(1)
		// A mapping of the ring also holds a reference.
		n.syscall("munmap rings", Munmap, uintptr(n.ringsAddr), hostarch.PageSize)
		n.syscall("munmap SQEs", Munmap, uintptr(n.sqesAddr), hostarch.PageSize)
		n.closeFD(n.ringFD)
	})
	waitRingsReleased(t, h)
}
