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
	"time"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/sentry/kernel/auth"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
)

// The tests in this file combine opcodes of several groups on one ring: files,
// descriptors, fixed resources, sockets, epoll, futex, and messages.

// pipe returns the read end and the write end of a new pipe.
func (n *netTest) pipe() (rfd, wfd int32) {
	fds := n.reserve(8)
	n.syscall("pipe2", Pipe2, uintptr(fds), 0)
	return int32(n.peekU32(fds)), int32(n.peekU32(fds + 4))
}

// fixedFiles registers fds as the fixed files of the ring. The value -1 leaves
// a slot empty.
func (n *netTest) fixedFiles(fds ...int32) {
	var b []byte
	for _, fd := range fds {
		b = hostarch.ByteOrder.AppendUint32(b, uint32(fd))
	}
	n.register("REGISTER_FILES", linux.IORING_REGISTER_FILES, n.put(b), uint32(len(fds)))
}

// timespec places a struct __kernel_timespec.
func (n *netTest) timespec(d time.Duration) hostarch.Addr {
	b := hostarch.ByteOrder.AppendUint64(nil, uint64(d/time.Second))
	return n.put(hostarch.ByteOrder.AppendUint64(b, uint64(d%time.Second)))
}

// results waits for count CQEs and returns their results by user data.
func (n *netTest) results(step string, count int) map[uint64]int32 {
	cqes, err := n.waitN(count)
	n.check(step, err)
	got := make(map[uint64]int32, count)
	for _, cqe := range cqes {
		got[cqe.UserData] = cqe.Res
	}
	return got
}

// onFixedFile returns sqe with the fixed file in slot.
func onFixedFile(sqe rawIOUringSQE, slot int32) rawIOUringSQE {
	sqe.flags |= linux.IOSQE_FIXED_FILE
	sqe.fd = slot
	return sqe
}

// TestIOUringSyncCancelSkipsDrainedRequests verifies that SYNC_CANCEL does not
// find requests behind IOSQE_IO_DRAIN. Linux io_try_cancel never searches
// ctx->defer_list. The drained requests have no resolved file yet, so a close
// of the ring must also remove them.
func TestIOUringSyncCancelSkipsDrainedRequests(t *testing.T) {
	h := bootIOUringTestTask(t, "iouring-cancel-drained")
	for _, drained := range []bool{false, true} {
		t.Run(fmt.Sprintf("close_while_drained_%t", drained), func(t *testing.T) {
			runNetTest(t, h, 0, func(n *netTest) {
				buf := n.reserve(8)
				head, headWrite := n.pipe()
				regular, _ := n.pipe()
				fixed, _ := n.pipe()
				n.fixedFiles(fixed)
				read := func(fd int32, userData uint64) rawIOUringSQE {
					return withUserData(liburingPrepRead(fd, buf, 8, noOffset), userData)
				}
				second, third := read(regular, 2), onFixedFile(read(0, 3), 0)
				second.flags |= linux.IOSQE_IO_DRAIN
				third.flags |= linux.IOSQE_IO_DRAIN
				n.submit(read(head, 1), second, third)

				const byFD = linux.IORING_ASYNC_CANCEL_FD
				for _, reg := range []linux.IOUringSyncCancelReg{
					{Fd: regular, Flags: byFD},
					{Fd: 0, Flags: byFD | linux.IORING_ASYNC_CANCEL_FD_FIXED},
					{Addr: 2, Flags: linux.IORING_ASYNC_CANCEL_USERDATA},
					{Addr: 3, Flags: linux.IORING_ASYNC_CANCEL_USERDATA},
				} {
					reg.Timeout = syncCancelNoTimeout
					raw := make([]byte, 64)
					reg.MarshalBytes(raw)
					err := registerIOUringOp(n.task, n.ringFD, linux.IORING_REGISTER_SYNC_CANCEL, n.put(raw), 1)
					if !errors.Is(err, linuxerr.ENOENT) {
						n.failf("SYNC_CANCEL %+v = %v, want ENOENT", reg, err)
					}
				}
				if !drained {
					// The drained READs now wait on their empty pipes.
					n.write(headWrite, "alive")
					n.want("head READ", netCQE{1, 5, 0})
				}
				n.check("close the ring", closeRing(n.taskRingHelper))
			})
			if err := waitNoRings(h.k); err != nil {
				t.Fatal(err)
			}
		})
	}
}

// TestIOUringLinkedDescriptorChanges verifies that a linked request resolves
// its file at issue, after its predecessor changed the descriptor table or the
// fixed file table.
func TestIOUringLinkedDescriptorChanges(t *testing.T) {
	h := bootIOUringTestTask(t, "iouring-linked-fd-changes")
	runNetTest(t, h, 0, func(n *netTest) {
		buf := n.reserve(64)
		iov := n.iov([2]uint64{uint64(buf), 64})
		n.register("REGISTER_BUFFERS", linux.IORING_REGISTER_BUFFERS, hostarch.Addr(iov), 1)
		closed, closedWrite := n.pipe()
		n.write(closedWrite, "closed")
		closeFD := withUserData(liburingPrepClose(closed), 1)
		closeFD.flags = linux.IOSQE_IO_HARDLINK
		n.submit(closeFD, withUserData(liburingPrepRead(closed, buf, 6, noOffset), 2))
		n.want("CLOSE then READ", netCQE{1, 0, 0}, netCQE{2, netErrno(linuxerr.EBADF), 0})

		before, _ := n.pipe()
		after, afterWrite := n.pipe()
		n.fixedFiles(before)
		n.write(afterWrite, "from-after")
		update := withUserData(liburingPrepFilesUpdate(n.u32(uint32(after)), 1, 0), 1)
		read := onFixedFile(withUserData(liburingPrepReadFixed(0, buf, 10, noOffset, 0), 2), 0)
		n.submit(netLinked(update), read)
		n.want("FILES_UPDATE then READ_FIXED", netCQE{1, 1, 0}, netCQE{2, 10, 0})
		n.wantBytes("READ_FIXED", buf, "from-after")
	})
}

// TestIOUringEpollFixedPollLinkedRead runs EPOLL_CTL, FIXED_FD_INSTALL, and
// CLOSE in one chain. It then waits on one pipe with EPOLL_WAIT and with a
// chain of POLL_ADD and READ on its fixed file.
func TestIOUringEpollFixedPollLinkedRead(t *testing.T) {
	h := bootIOUringTestTask(t, "iouring-epoll-fixed-poll")
	runNetTest(t, h, 0, func(n *netTest) {
		rfd, wfd := n.pipe()
		epfd := n.syscall("epoll_create1", EpollCreate1, 0)
		victim := n.eventfd()
		n.fixedFiles(rfd)
		event := n.put(hostarch.ByteOrder.AppendUint32(nil, linux.EPOLLIN))
		n.reserve(16)
		n.submit(
			netLinked(withUserData(liburingPrepEpollCtl(epfd, rfd, linux.EPOLL_CTL_ADD, event), 1)),
			netLinked(withUserData(liburingPrepFixedFDInstall(0, 0), 2)),
			withUserData(liburingPrepClose(victim), 3),
		)
		got := n.results("EPOLL_CTL chain", 3)
		if got[1] != 0 || got[2] < 0 || got[3] != 0 {
			n.failf("EPOLL_CTL chain = %v, want 0, a descriptor, and 0", got)
		}
		if f := n.task.GetFile(victim); f != nil {
			f.DecRef(n.task)
			n.failf("CLOSE kept descriptor %d", victim)
		}

		buf := n.reserve(8)
		n.submit(
			withUserData(liburingPrepEpollWait(epfd, n.reserve(64), 4, 0), 1),
			netLinked(onFixedFile(withUserData(liburingPrepPollAdd(0, linux.POLLIN), 2), 0)),
			netLinked(onFixedFile(withUserData(liburingPrepRead(0, buf, 4, noOffset), 3), 0)),
			withUserData(liburingPrepNOP(), 4),
		)
		// The READ leaves data in the pipe, so it cannot hide the event from
		// the EPOLL_WAIT.
		n.write(wfd, "ping-pong")
		got = n.results("EPOLL_WAIT and linked READ", 4)
		if got[1] != 1 || got[2]&linux.POLLIN == 0 || got[3] != 4 || got[4] != 0 {
			n.failf("EPOLL_WAIT and linked READ = %v", got)
		}
		n.wantBytes("linked READ", buf, "ping")
	})
}

// TestIOUringDescriptorOpsAfterUnshare verifies that requests which run after
// unshare(CLONE_FILES) install descriptors into the new table, as Linux
// fd_install(current->files) does. An armed SPLICE keeps its files, although
// the new table no longer has them.
func TestIOUringDescriptorOpsAfterUnshare(t *testing.T) {
	h := bootIOUringTestTask(t, "iouring-ops-after-unshare")
	runNetTest(t, h, 0, func(n *netTest) {
		const name, armedAccept, armedSplice, created = "unshare-accept", 10, 11, 1
		trigger, triggerWrite := n.pipe()
		in, inWrite := n.pipe()
		out, outWrite := n.pipe()
		file, err := createTaskRegularFD(n.task, "/unshare-target", []byte("ok"))
		n.check("create a file", err)
		n.fixedFiles(file)
		pipeFDs := n.reserve(8)
		n.submit(
			withUserData(liburingPrepAccept(n.listener(name), 0, 0), armedAccept),
			withUserData(spliceSQE(in, outWrite, 10), armedSplice),
			netLinked(withUserData(liburingPrepPollAdd(trigger, linux.POLLIN), 2)),
			netLinked(withUserData(liburingPrepOpenat(linux.AT_FDCWD, n.put([]byte("/unshare-target\x00")), linux.O_RDONLY, 0), 3)),
			netLinked(withUserData(liburingPrepPipe(pipeFDs, 0), 4)),
			netLinked(withUserData(liburingPrepFixedFDInstall(0, 0), 5)),
			withUserData(liburingPrepSocket(linux.AF_UNIX, int32(linux.SOCK_STREAM), 0, 0), 6),
		)
		n.check("before unshare", n.expectNoCQE())

		old := n.task.FDTable()
		old.IncRef()
		defer old.DecRef(n.task)
		n.syscall("unshare", Unshare, linux.CLONE_FILES)
		n.closeFD(in)
		n.closeFD(outWrite)
		n.dial(name)
		n.write(inWrite, "unshare-ok")
		n.write(triggerWrite, "w")

		got := n.results("after unshare", 7)
		if got[armedSplice] != 10 || got[2]&linux.POLLIN == 0 || got[4] != 0 {
			n.failf("after unshare: results = %v", got)
		}
		if data := n.read(out, 10); data != "unshare-ok" {
			n.failf("SPLICE moved %q", data)
		}
		for step, fd := range map[string]int32{
			"ACCEPT": got[armedAccept], "OPENAT": got[3], "FIXED_FD_INSTALL": got[5], "SOCKET": got[6],
			"PIPE read end": int32(n.peekU32(pipeFDs)), "PIPE write end": int32(n.peekU32(pipeFDs + 4)),
		} {
			n.wantInstalled(step, fd, old)
		}
	})
}

// expectNoCQE reports a CQE that is already in the ring.
func (n *netTest) expectNoCQE() error { return expectNoWaitOpCQE(n.taskRingHelper) }

// wantInstalled requires the descriptor fd in the table of the task, and
// requires that it does not name the same file in old.
func (n *netTest) wantInstalled(step string, fd int32, old *kernel.FDTable) {
	f := n.file(fd)
	defer f.DecRef(n.task)
	before, _ := old.Get(fd)
	if before == nil {
		return
	}
	defer before.DecRef(n.task)
	if before == f {
		n.failf("%s: descriptor %d is also in the old table", step, fd)
	}
}

// TestIOUringSpliceTeeBetweenDirectPipes moves data between pipes that exist
// only in the fixed file table. A CLOSE of a slot must hold back the tag of its
// file until the armed SPLICE on it ends.
func TestIOUringSpliceTeeBetweenDirectPipes(t *testing.T) {
	h := bootIOUringTestTask(t, "iouring-direct-pipes")
	runNetTest(t, h, 0, func(n *netTest) {
		n.fixedFiles(-1, -1, -1, -1, -1, -1)
		for i := range int32(3) {
			slots := n.reserve(8)
			n.expect("direct PIPE", pipeSQE(uint64(slots), 0, netFileIndexAlloc()), 0, 0)
			if r, w := int32(n.peekU32(slots)), int32(n.peekU32(slots+4)); r != 2*i || w != 2*i+1 {
				n.failf("direct PIPE %d has slots %d and %d", i, r, w)
			}
		}
		buf := n.reserve(8)
		n.expect("WRITE", onFixedFile(liburingPrepWrite(0, n.str("hello"), 5, noOffset), 1), 5, 0)
		n.expect("TEE", onFixedFile(withOpFlags(teeSQE(0, 0, 5), linux.SPLICE_F_FD_IN_FIXED), 3), 5, 0)
		n.expect("SPLICE", onFixedFile(withOpFlags(spliceSQE(0, 0, 5), linux.SPLICE_F_FD_IN_FIXED), 5), 5, 0)
		for _, slot := range []int32{2, 4} {
			n.poke(buf, make([]byte, 5))
			n.expect("READ", onFixedFile(liburingPrepRead(0, buf, 5, noOffset), slot), 5, 0)
			n.wantBytes("READ", buf, "hello")
		}

		const tag, armed, closing = 0x55aa, 30, 31
		n.register("UNREGISTER_FILES", linux.IORING_UNREGISTER_FILES, 0, 0)
		in, inWrite := n.pipe()
		_, outWrite := n.pipe()
		n.check("REGISTER_FILES2", registerTaggedFile(n.task, n.ringFD, n.reserve(192), in, tag))
		splice := withUserData(withOpFlags(spliceSQE(0, outWrite, 4), linux.SPLICE_F_FD_IN_FIXED), armed)
		n.submit(splice)
		closeSlot := rawIOUringSQE{opcode: linux.IORING_OP_CLOSE, spliceFD: 1, userData: closing}
		n.expect("CLOSE of the slot", closeSlot, 0, 0)
		n.check("tag of the armed SPLICE", n.expectNoCQE())
		n.write(inWrite, "done")
		n.wantSet("end of the SPLICE", netCQE{armed, 4, 0}, netCQE{tag, 0, 0})
	})
}

// TestIOUringCancelAcrossGroups cancels SPLICE, TEE, EPOLL_WAIT, and a POLL_ADD
// on another ring, by opcode, user data, and descriptor.
func TestIOUringCancelAcrossGroups(t *testing.T) {
	h := bootIOUringTestTask(t, "iouring-cancel-groups")
	canceled := netErrno(linuxerr.ECANCELED)
	runNetTest(t, h, 0, func(n *netTest) {
		empty, _ := n.pipe()
		_, out := n.pipe()
		epfd := n.syscall("epoll_create1", EpollCreate1, 0)
		other, err := newTaskRingHelper(n.task, n.reserve(512), 4, 0)
		n.check("second ring", err)

		const byFD, byOp = linux.IORING_ASYNC_CANCEL_FD, linux.IORING_ASYNC_CANCEL_OP
		for _, tc := range []struct {
			name           string
			target, cancel rawIOUringSQE
		}{
			{"SPLICE by opcode", spliceSQE(empty, out, 8), rawIOUringSQE{opFlags: byOp, length: linux.IORING_OP_SPLICE}},
			{"TEE by user data", teeSQE(empty, out, 8), rawIOUringSQE{addr: 1}},
			{"EPOLL_WAIT by descriptor", liburingPrepEpollWait(epfd, n.reserve(64), 4, 0), rawIOUringSQE{opFlags: byFD, fd: epfd}},
			{"POLL_ADD by ring descriptor", liburingPrepPollAdd(other.ringFD, linux.POLLIN), rawIOUringSQE{opFlags: byFD, fd: other.ringFD}},
		} {
			tc.target.userData = 1
			tc.cancel.opcode, tc.cancel.userData = linux.IORING_OP_ASYNC_CANCEL, 2
			n.submit(tc.target)
			n.submit(tc.cancel)
			// SPLICE and TEE start on a worker. Linux io_wq_cancel_cb also
			// reports EALREADY for a request that a worker runs. EPOLL_WAIT
			// and POLL_ADD wait without a worker or task work, so the cancel
			// always takes them.
			got := n.results(tc.name, 2)
			onWorker := tc.target.opcode == linux.IORING_OP_SPLICE || tc.target.opcode == linux.IORING_OP_TEE
			if got[1] != canceled || (got[2] != 0 && (!onWorker || got[2] != netErrno(linuxerr.EALREADY))) {
				n.failf("%s: results = %v, want ECANCELED for the target and 0 for the cancel", tc.name, got)
			}
		}
	})
}

// TestIOUringLinkTimeoutAcrossGroups verifies LINK_TIMEOUT on an armed SPLICE
// and on a multishot POLL_ADD, and its CQE when SEND_ZC ends first.
func TestIOUringLinkTimeoutAcrossGroups(t *testing.T) {
	h := bootIOUringTestTask(t, "iouring-ltimeout-groups", withIOUringTestNetwork(t))
	canceled, expired := netErrno(linuxerr.ECANCELED), netErrno(linuxerr.ETIME)
	runNetTest(t, h, 0, func(n *netTest) {
		empty, _ := n.pipe()
		_, out := n.pipe()
		short := withUserData(liburingPrepLinkTimeout(n.timespec(10*time.Millisecond)), 2)
		poll := liburingPrepPollAdd(empty, linux.POLLIN)
		poll.length = linux.IORING_POLL_ADD_MULTI
		for _, sqe := range []rawIOUringSQE{spliceSQE(empty, out, 8), poll} {
			n.submit(netLinked(withUserData(sqe, 1)), short)
			n.wantSet(fmt.Sprintf("LINK_TIMEOUT on opcode %d", sqe.opcode), netCQE{1, canceled, 0}, netCQE{2, expired, 0})
		}

		client, server := n.tcp()
		long := withUserData(liburingPrepLinkTimeout(n.timespec(time.Hour)), 2)
		n.submit(netLinked(withUserData(liburingPrepSendZC(client, n.str("zero"), 4, 0, 0), 1)), long)
		n.wantSet("SEND_ZC before the timeout",
			netCQE{1, 4, linux.IORING_CQE_F_MORE}, netCQE{1, 0, netNotifFlag()}, netCQE{2, canceled, 0})
		if data := n.read(server, 4); data != "zero" {
			n.failf("SEND_ZC sent %q", data)
		}
	})
}

// TestIOUringShortSpliceBreaksLink verifies that a short SPLICE or TEE cancels
// the request after it, as Linux io_splice does.
func TestIOUringShortSpliceBreaksLink(t *testing.T) {
	h := bootIOUringTestTask(t, "iouring-short-splice-link")
	runNetTest(t, h, 0, func(n *netTest) {
		in, inWrite := n.pipe()
		_, out := n.pipe()
		n.write(inWrite, "abcd")
		for _, sqe := range []rawIOUringSQE{teeSQE(in, out, 16), spliceSQE(in, out, 16)} {
			n.submit(netLinked(withUserData(sqe, 1)), netNOP())
			n.want(fmt.Sprintf("short opcode %d", sqe.opcode), netCQE{1, 4, 0}, netCQE{2, netErrno(linuxerr.ECANCELED), 0})
		}
	})
}

// TestIOUringMultishotRecvLegacyBuffers runs multishot RECV and RECVMSG with
// the buffers of PROVIDE_BUFFERS until the group is empty.
func TestIOUringMultishotRecvLegacyBuffers(t *testing.T) {
	h := bootIOUringTestTask(t, "iouring-mshot-legacy")
	runNetTest(t, h, 0, func(n *netTest) {
		a, b := n.pair(linux.SOCK_DGRAM)
		header := int32((*linux.IOUringRecvmsgOut)(nil).SizeBytes())
		for i, tc := range []struct {
			sqe    rawIOUringSQE
			header int32
		}{
			{netSQE(linux.IORING_OP_RECV, b, 0, 0), 0},
			{netMsgSQE(linux.IORING_OP_RECVMSG, b, n.msg(MessageHeader64{})), header},
		} {
			group, firstID := uint16(10+i), uint16(20*i)
			provide := liburingPrepProvideBuffers(n.reserve(256), 128, 2, group, firstID)
			n.expect("PROVIDE_BUFFERS", provide, 0, 0)
			for _, data := range []string{"one", "four", "fifth"} {
				n.write(a, data)
			}
			n.submit(netMultishot(tc.sqe, group))
			n.want(fmt.Sprintf("multishot opcode %d", tc.sqe.opcode),
				netCQE{1, tc.header + 3, linux.IORING_CQE_F_MORE | netBufferFlags(uint32(firstID))},
				netCQE{1, tc.header + 4, linux.IORING_CQE_F_MORE | netBufferFlags(uint32(firstID)+1)},
				netCQE{1, netErrno(linuxerr.ENOBUFS), 0})
			if data := n.read(b, 5); data != "fifth" {
				n.failf("datagram after ENOBUFS = %q", data)
			}
		}
	})
}

// TestIOUringWaitAllKeepsProgressOnCancel verifies that a cancelled request
// with MSG_WAITALL reports the bytes that it already moved, and breaks its
// link.
func TestIOUringWaitAllKeepsProgressOnCancel(t *testing.T) {
	h := bootIOUringTestTask(t, "iouring-waitall-cancel", withIOUringTestNetwork(t))
	canceled := netErrno(linuxerr.ECANCELED)
	runNetTest(t, h, 0, func(n *netTest) {
		a, b := n.pair(linux.SOCK_STREAM)
		buf := n.reserve(32)
		recv := withOpFlags(netSQE(linux.IORING_OP_RECV, b, buf, 32), linux.MSG_WAITALL)
		recvMsg := withOpFlags(netMsgSQE(linux.IORING_OP_RECVMSG, b, n.bufMsg(buf, 32)), linux.MSG_WAITALL)
		for _, sqe := range []rawIOUringSQE{recv, recvMsg} {
			n.write(a, "hello")
			n.submit(netLinked(sqe), netNOP())
			n.cancel(fmt.Sprintf("cancel of opcode %d", sqe.opcode), 1, netCQE{1, 5, 0}, netCQE{2, canceled, 0})
		}

		const group, id = 3, 7
		n.expect("PROVIDE_BUFFERS", liburingPrepProvideBuffers(n.reserve(32), 32, 1, group, id), 0, 0)
		recv.flags |= linux.IOSQE_BUFFER_SELECT
		recv.addr, recv.bufIndex = 0, group
		n.write(a, "world!")
		n.submit(netLinked(recv), withUserData(liburingPrepLinkTimeout(n.timespec(10*time.Millisecond)), 2))
		n.wantSet("LINK_TIMEOUT on RECV", netCQE{1, 6, netBufferFlags(id)}, netCQE{2, netErrno(linuxerr.ETIME), 0})
	})
}

// TestIOUringSendZCWaitAllKeepsProgressOnCancel cancels a SEND_ZC with
// MSG_WAITALL that waits for room. It must post the sent bytes and its
// notification. The peer never reads, and the payload exceeds both socket
// buffers.
func TestIOUringSendZCWaitAllKeepsProgressOnCancel(t *testing.T) {
	const size = 8 << 20
	h := bootIOUringTestTask(t, "iouring-sendzc-waitall-cancel", withIOUringTestNetwork(t))
	runNetTest(t, h, 0, func(n *netTest) {
		client, _ := n.tcp()
		data, err := mmapTaskAnonPages(n.task, uint64(size/hostarch.PageSize))
		n.check("mmap", err)
		n.submit(withUserData(liburingPrepSendZC(client, data, size, linux.MSG_WAITALL, 0), 1))
		n.submit(withUserData(liburingPrepCancel64(1, 0), 2))
		cqes, err := n.waitN(3)
		n.check("cancel", err)
		var sent, notified, found bool
		for _, cqe := range cqes {
			switch {
			case cqe.UserData == 2:
				found = cqe.Res == 0
			case cqe.Flags&linux.IORING_CQE_F_NOTIF != 0:
				notified = cqe.Res == 0
			default:
				sent = cqe.Res > 0 && cqe.Res < size && cqe.Flags == linux.IORING_CQE_F_MORE
			}
		}
		if !sent || !notified || !found {
			n.failf("CQEs = %+v, want partial progress, a notification, and a found target", cqes)
		}
	})
}

// TestIOUringConnectTCP verifies a CONNECT that waits for the TCP handshake and
// a CONNECT to a port without a listener.
func TestIOUringConnectTCP(t *testing.T) {
	h := bootIOUringTestTask(t, "iouring-connect-tcp", withIOUringTestNetwork(t))
	runNetTest(t, h, 0, func(n *netTest) {
		listener, addr := n.tcpListener()
		client := n.syscall("socket", Socket, linux.AF_INET, uintptr(linux.SOCK_STREAM), 0)
		n.expect("CONNECT", liburingPrepConnect(client, addr, 16), 0, 0)
		server := n.expectFD("ACCEPT", liburingPrepAccept(listener, 0, 0))
		n.write(client, "hi")
		buf := n.reserve(2)
		n.expect("RECV", liburingPrepRecv(server, buf, 2), 2, 0)
		n.wantBytes("RECV", buf, "hi")

		_, unused := n.boundIP(linux.SOCK_STREAM)
		refused := n.syscall("socket", Socket, linux.AF_INET, uintptr(linux.SOCK_STREAM), 0)
		n.expect("CONNECT without a listener", liburingPrepConnect(refused, unused, 16), netErrno(linuxerr.ECONNREFUSED), 0)
	})
}

// TestIOUringBindUsesTaskCredentials verifies that BIND checks the path of an
// AF_UNIX socket with the credentials of the task. A registered personality
// does not change them (docs/components/io-uring.md, Section 11.7).
func TestIOUringBindUsesTaskCredentials(t *testing.T) {
	root := bootIOUringTestTask(t, "iouring-bind-personality")
	user := spawnPeerTaskWithCreds(t, root, auth.NewUserCredentials(1000, 1000, nil, &auth.TaskCapabilities{}, root.k.RootUserNamespace()))
	var ring *taskRingHelper
	root.run(t, func(task *kernel.Task) error {
		if err := makeTaskDir(task, "/rootonly", 0o700); err != nil {
			return err
		}
		var err error
		ring, err = newTaskRingHelper(task, root.scratch, 8, 0)
		return err
	})
	ringFile := shareRing(t, root, ring)
	defer ringFile.DecRef(root.k.SupervisorContext())
	personality := registerPersonality(t, root, ringFile)

	user.run(t, func(task *kernel.Task) (err error) {
		defer recoverNetFailure(&err)
		r, err := attachTaskRing(task, ringFile, ring.params)
		if err != nil {
			return err
		}
		n := &netTest{taskRingHelper: r, next: user.scratch + 512, end: user.scratch + hostarch.Addr(hostarch.PageSize)}
		sa := append(hostarch.ByteOrder.AppendUint16(nil, linux.AF_UNIX), "/rootonly/sock\x00"...)
		fd := n.syscall("socket", Socket, linux.AF_UNIX, uintptr(linux.SOCK_STREAM), 0)
		bind := liburingPrepBind(fd, n.put(sa), uint64(len(sa)))
		n.expect("BIND", bind, netErrno(linuxerr.EACCES), 0)
		bind.personality = personality
		n.expect("BIND with the root personality", bind, netErrno(linuxerr.EACCES), 0)

		open := liburingPrepOpenat(linux.AT_FDCWD, n.put([]byte("/rootonly/file\x00")), linux.O_CREAT|linux.O_RDWR, 0o600)
		n.expect("OPENAT", open, netErrno(linuxerr.EACCES), 0)
		open.personality = personality
		n.expectFD("OPENAT with the root personality", open)
		return nil
	})
}

// TestIOUringTaskExitCancelsParkedNetOps verifies that the exit of the
// submitter cancels a RECV, a multishot ACCEPT, and a FUTEX_WAIT of one ring,
// and that data for the socket after the exit posts nothing.
func TestIOUringTaskExitCancelsParkedNetOps(t *testing.T) {
	h := bootIOUringTestTask(t, "iouring-exit-net")
	peer := spawnPeerTaskWithCreds(t, h, h.task.Credentials())
	var ringFile, sender, receiver *vfs.FileDescription
	var params linux.IOUringParams
	runNetTest(t, peer, 0, func(n *netTest) {
		a, b := n.pair(linux.SOCK_STREAM)
		accept := withUserData(liburingPrepAccept(n.listener("exit-net"), 0, 0), 2)
		accept.ioPrio = linux.IORING_ACCEPT_MULTISHOT
		n.submit(withUserData(liburingPrepRecv(b, n.reserve(16), 16), 1), accept, futexWaitOp(n.u32(7), 7, 3))
		n.check("armed requests", n.expectNoCQE())
		// The reference on the receiver keeps the connection open after the
		// exit, so the later write reaches it.
		ringFile, sender, receiver, params = n.file(n.ringFD), n.file(a), n.file(b), n.params
	})
	defer sender.DecRef(h.k.SupervisorContext())
	defer receiver.DecRef(h.k.SupervisorContext())
	var r *taskRingHelper
	h.run(t, func(task *kernel.Task) (err error) {
		r, err = adoptRingFile(task, ringFile, params)
		return err
	})
	killPeer(t, peer)
	h.run(t, func(task *kernel.Task) (err error) {
		defer recoverNetFailure(&err)
		canceled := netErrno(linuxerr.ECANCELED)
		if err := expectPostedCQEs(r, map[uint64]int32{1: canceled, 2: canceled, 3: canceled}); err != nil {
			return err
		}
		n := &netTest{taskRingHelper: r}
		fd, err := task.NewFDFrom(0, sender, kernel.FDFlags{})
		if err != nil {
			return err
		}
		if ret := n.syscallResult(Write, uintptr(fd), uintptr(h.scratch), 4); ret != 4 {
			n.failf("write to the socket after the exit = %d, want 4", ret)
		}
		return n.expectNoCQE()
	})
}
