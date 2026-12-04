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

//go:build linux || windows || darwin

package linux

import (
	"encoding/binary"
	"fmt"
	"testing"
	"time"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/sentry/arch"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
	"z.gfire.dev/gvx/pkg/usermem"
)

// The helpers below mirror liburing's src/include/liburing.h inline prep
// functions field by field so SQE validation stays compatible with real
// liburing callers.

// liburingPrepRW mirrors liburing.h:io_uring_prep_rw.
func liburingPrepRW(op uint8, fd int32, addr uint64, length uint32, offset uint64) rawIOUringSQE {
	return rawIOUringSQE{
		opcode: op,
		fd:     fd,
		off:    offset,
		addr:   addr,
		length: length,
	}
}

// liburingPrepNOP mirrors liburing.h:io_uring_prep_nop.
func liburingPrepNOP() rawIOUringSQE {
	return liburingPrepRW(linux.IORING_OP_NOP, -1, 0, 0, 0)
}

// liburingPrepReadv mirrors liburing.h:io_uring_prep_readv.
func liburingPrepReadv(fd int32, iovecs hostarch.Addr, nrVecs uint32, offset uint64) rawIOUringSQE {
	return liburingPrepRW(linux.IORING_OP_READV, fd, uint64(iovecs), nrVecs, offset)
}

// liburingPrepWritev mirrors liburing.h:io_uring_prep_writev.
func liburingPrepWritev(fd int32, iovecs hostarch.Addr, nrVecs uint32, offset uint64) rawIOUringSQE {
	return liburingPrepRW(linux.IORING_OP_WRITEV, fd, uint64(iovecs), nrVecs, offset)
}

// liburingPrepFsync mirrors liburing.h:io_uring_prep_fsync.
func liburingPrepFsync(fd int32, fsyncFlags uint32) rawIOUringSQE {
	sqe := liburingPrepRW(linux.IORING_OP_FSYNC, fd, 0, 0, 0)
	sqe.opFlags = fsyncFlags
	return sqe
}

// liburingPrepReadFixed mirrors liburing.h:io_uring_prep_read_fixed.
func liburingPrepReadFixed(fd int32, buf hostarch.Addr, nbytes uint32, offset uint64, bufIndex uint16) rawIOUringSQE {
	sqe := liburingPrepRW(linux.IORING_OP_READ_FIXED, fd, uint64(buf), nbytes, offset)
	sqe.bufIndex = bufIndex
	return sqe
}

// liburingPrepWriteFixed mirrors liburing.h:io_uring_prep_write_fixed.
func liburingPrepWriteFixed(fd int32, buf hostarch.Addr, nbytes uint32, offset uint64, bufIndex uint16) rawIOUringSQE {
	sqe := liburingPrepRW(linux.IORING_OP_WRITE_FIXED, fd, uint64(buf), nbytes, offset)
	sqe.bufIndex = bufIndex
	return sqe
}

// liburingPrepReadvFixed mirrors liburing.h:io_uring_prep_readv_fixed.
func liburingPrepReadvFixed(fd int32, iovecs hostarch.Addr, nrVecs uint32, offset uint64, bufIndex uint16) rawIOUringSQE {
	sqe := liburingPrepRW(linux.IORING_OP_READV_FIXED, fd, uint64(iovecs), nrVecs, offset)
	sqe.bufIndex = bufIndex
	return sqe
}

// liburingPrepWritevFixed mirrors liburing.h:io_uring_prep_writev_fixed.
func liburingPrepWritevFixed(fd int32, iovecs hostarch.Addr, nrVecs uint32, offset uint64, bufIndex uint16) rawIOUringSQE {
	sqe := liburingPrepRW(linux.IORING_OP_WRITEV_FIXED, fd, uint64(iovecs), nrVecs, offset)
	sqe.bufIndex = bufIndex
	return sqe
}

// liburingPrepPollAdd mirrors liburing.h:io_uring_prep_poll_add.
func liburingPrepPollAdd(fd int32, pollMask uint32) rawIOUringSQE {
	sqe := liburingPrepRW(linux.IORING_OP_POLL_ADD, fd, 0, 0, 0)
	sqe.opFlags = pollMask
	return sqe
}

// liburingPrepPollRemove mirrors liburing.h:io_uring_prep_poll_remove.
func liburingPrepPollRemove(userData uint64) rawIOUringSQE {
	return liburingPrepRW(linux.IORING_OP_POLL_REMOVE, -1, userData, 0, 0)
}

// liburingPrepSyncFileRange mirrors liburing.h:io_uring_prep_sync_file_range.
func liburingPrepSyncFileRange(fd int32, length uint32, offset uint64, flags uint32) rawIOUringSQE {
	sqe := liburingPrepRW(linux.IORING_OP_SYNC_FILE_RANGE, fd, 0, length, offset)
	sqe.opFlags = flags
	return sqe
}

// liburingPrepSendMsg mirrors liburing.h:io_uring_prep_sendmsg (note len=1).
func liburingPrepSendMsg(fd int32, msg hostarch.Addr, flags uint32) rawIOUringSQE {
	sqe := liburingPrepRW(linux.IORING_OP_SENDMSG, fd, uint64(msg), 1, 0)
	sqe.opFlags = flags
	return sqe
}

// liburingPrepSendMsgZC mirrors liburing.h:io_uring_prep_sendmsg_zc (note len=1).
func liburingPrepSendMsgZC(fd int32, msg hostarch.Addr, flags uint32) rawIOUringSQE {
	sqe := liburingPrepSendMsg(fd, msg, flags)
	sqe.opcode = linux.IORING_OP_SENDMSG_ZC
	return sqe
}

// liburingPrepRecvMsg mirrors liburing.h:io_uring_prep_recvmsg (note len=1).
func liburingPrepRecvMsg(fd int32, msg hostarch.Addr, flags uint32) rawIOUringSQE {
	sqe := liburingPrepRW(linux.IORING_OP_RECVMSG, fd, uint64(msg), 1, 0)
	sqe.opFlags = flags
	return sqe
}

// liburingPrepTimeout mirrors liburing.h:io_uring_prep_timeout.
func liburingPrepTimeout(ts hostarch.Addr, count uint64, flags uint32) rawIOUringSQE {
	sqe := liburingPrepRW(linux.IORING_OP_TIMEOUT, -1, uint64(ts), 1, count)
	sqe.opFlags = flags
	return sqe
}

// liburingPrepTimeoutRemove mirrors liburing.h:io_uring_prep_timeout_remove.
func liburingPrepTimeoutRemove(userData uint64, flags uint32) rawIOUringSQE {
	sqe := liburingPrepRW(linux.IORING_OP_TIMEOUT_REMOVE, -1, userData, 0, 0)
	sqe.opFlags = flags
	return sqe
}

// liburingPrepAccept mirrors liburing.h:io_uring_prep_accept.
func liburingPrepAccept(fd int32, addr, addrLen hostarch.Addr, flags uint32) rawIOUringSQE {
	sqe := liburingPrepRW(linux.IORING_OP_ACCEPT, fd, uint64(addr), 0, uint64(addrLen))
	sqe.opFlags = flags
	return sqe
}

// liburingPrepCancel64 mirrors liburing.h:io_uring_prep_cancel64.
func liburingPrepCancel64(userData uint64, flags uint32) rawIOUringSQE {
	sqe := liburingPrepRW(linux.IORING_OP_ASYNC_CANCEL, -1, userData, 0, 0)
	sqe.opFlags = flags
	return sqe
}

// liburingPrepLinkTimeout mirrors liburing.h:io_uring_prep_link_timeout.
func liburingPrepLinkTimeout(ts hostarch.Addr, flags uint32) rawIOUringSQE {
	sqe := liburingPrepRW(linux.IORING_OP_LINK_TIMEOUT, -1, uint64(ts), 1, 0)
	sqe.opFlags = flags
	return sqe
}

// liburingPrepConnect mirrors liburing.h:io_uring_prep_connect.
func liburingPrepConnect(fd int32, addr hostarch.Addr, addrLen uint64) rawIOUringSQE {
	return liburingPrepRW(linux.IORING_OP_CONNECT, fd, uint64(addr), 0, addrLen)
}

// liburingPrepFallocate mirrors liburing.h:io_uring_prep_fallocate.
func liburingPrepFallocate(fd int32, mode uint32, offset, length uint64) rawIOUringSQE {
	return liburingPrepRW(linux.IORING_OP_FALLOCATE, fd, length, mode, offset)
}

// liburingPrepOpenat mirrors liburing.h:io_uring_prep_openat.
func liburingPrepOpenat(dfd int32, path hostarch.Addr, flags, mode uint32) rawIOUringSQE {
	sqe := liburingPrepRW(linux.IORING_OP_OPENAT, dfd, uint64(path), mode, 0)
	sqe.opFlags = flags
	return sqe
}

// liburingPrepClose mirrors liburing.h:io_uring_prep_close.
func liburingPrepClose(fd int32) rawIOUringSQE {
	return liburingPrepRW(linux.IORING_OP_CLOSE, fd, 0, 0, 0)
}

// liburingPrepFilesUpdate mirrors liburing.h:io_uring_prep_files_update.
func liburingPrepFilesUpdate(fds hostarch.Addr, nrFDs uint32, offset int32) rawIOUringSQE {
	return liburingPrepRW(linux.IORING_OP_FILES_UPDATE, -1, uint64(fds), nrFDs, uint64(uint32(offset)))
}

// liburingPrepStatx mirrors liburing.h:io_uring_prep_statx.
func liburingPrepStatx(dfd int32, path hostarch.Addr, flags, mask uint32, statxbuf hostarch.Addr) rawIOUringSQE {
	sqe := liburingPrepRW(linux.IORING_OP_STATX, dfd, uint64(path), mask, uint64(statxbuf))
	sqe.opFlags = flags
	return sqe
}

// liburingPrepRead mirrors liburing.h:io_uring_prep_read.
func liburingPrepRead(fd int32, buf hostarch.Addr, nbytes uint32, offset uint64) rawIOUringSQE {
	return liburingPrepRW(linux.IORING_OP_READ, fd, uint64(buf), nbytes, offset)
}

// liburingPrepWrite mirrors liburing.h:io_uring_prep_write.
func liburingPrepWrite(fd int32, buf hostarch.Addr, nbytes uint32, offset uint64) rawIOUringSQE {
	return liburingPrepRW(linux.IORING_OP_WRITE, fd, uint64(buf), nbytes, offset)
}

// liburingPrepFadvise mirrors liburing.h:io_uring_prep_fadvise.
func liburingPrepFadvise(fd int32, offset uint64, length uint32, advice uint32) rawIOUringSQE {
	sqe := liburingPrepRW(linux.IORING_OP_FADVISE, fd, 0, length, offset)
	sqe.opFlags = advice
	return sqe
}

// liburingPrepMadvise mirrors liburing.h:io_uring_prep_madvise.
func liburingPrepMadvise(addr hostarch.Addr, length uint32, advice uint32) rawIOUringSQE {
	sqe := liburingPrepRW(linux.IORING_OP_MADVISE, -1, uint64(addr), length, 0)
	sqe.opFlags = advice
	return sqe
}

// liburingPrepSend mirrors liburing.h:io_uring_prep_send.
func liburingPrepSend(sockfd int32, buf hostarch.Addr, length uint32, flags uint32) rawIOUringSQE {
	sqe := liburingPrepRW(linux.IORING_OP_SEND, sockfd, uint64(buf), length, 0)
	sqe.opFlags = flags
	return sqe
}

// liburingPrepRecv mirrors liburing.h:io_uring_prep_recv.
func liburingPrepRecv(sockfd int32, buf hostarch.Addr, length uint32, flags uint32) rawIOUringSQE {
	sqe := liburingPrepRW(linux.IORING_OP_RECV, sockfd, uint64(buf), length, 0)
	sqe.opFlags = flags
	return sqe
}

// liburingPrepOpenat2 mirrors liburing.h:io_uring_prep_openat2.
func liburingPrepOpenat2(dfd int32, path hostarch.Addr, how hostarch.Addr) rawIOUringSQE {
	return liburingPrepRW(linux.IORING_OP_OPENAT2, dfd, uint64(path), 24, uint64(how))
}

// liburingPrepEpollCtl mirrors liburing.h:io_uring_prep_epoll_ctl.
func liburingPrepEpollCtl(epfd, fd int32, op uint32, ev hostarch.Addr) rawIOUringSQE {
	return liburingPrepRW(linux.IORING_OP_EPOLL_CTL, epfd, uint64(ev), op, uint64(uint32(fd)))
}

// liburingPrepEpollWait mirrors liburing.h:io_uring_prep_epoll_wait.
func liburingPrepEpollWait(fd int32, events hostarch.Addr, maxEvents, flags uint32) rawIOUringSQE {
	sqe := liburingPrepRW(linux.IORING_OP_EPOLL_WAIT, fd, uint64(events), maxEvents, 0)
	sqe.opFlags = flags
	return sqe
}

// liburingPrepSplice mirrors liburing.h:io_uring_prep_splice.
func liburingPrepSplice(fdIn int32, offIn int64, fdOut int32, offOut int64, nbytes, spliceFlags uint32) rawIOUringSQE {
	sqe := liburingPrepRW(linux.IORING_OP_SPLICE, fdOut, uint64(offIn), nbytes, uint64(offOut))
	sqe.spliceFD = fdIn
	sqe.opFlags = spliceFlags
	return sqe
}

// liburingPrepProvideBuffers mirrors liburing.h:io_uring_prep_provide_buffers.
func liburingPrepProvideBuffers(addr hostarch.Addr, length uint32, nr int32, bgid, bid uint16) rawIOUringSQE {
	sqe := liburingPrepRW(linux.IORING_OP_PROVIDE_BUFFERS, nr, uint64(addr), length, uint64(bid))
	sqe.bufIndex = bgid
	return sqe
}

// liburingPrepRemoveBuffers mirrors liburing.h:io_uring_prep_remove_buffers.
func liburingPrepRemoveBuffers(nr int32, bgid uint16) rawIOUringSQE {
	sqe := liburingPrepRW(linux.IORING_OP_REMOVE_BUFFERS, nr, 0, 0, 0)
	sqe.bufIndex = bgid
	return sqe
}

// liburingPrepTee mirrors liburing.h:io_uring_prep_tee.
func liburingPrepTee(fdIn, fdOut int32, nbytes, spliceFlags uint32) rawIOUringSQE {
	sqe := liburingPrepRW(linux.IORING_OP_TEE, fdOut, 0, nbytes, 0)
	sqe.spliceFD = fdIn
	sqe.opFlags = spliceFlags
	return sqe
}

// liburingPrepShutdown mirrors liburing.h:io_uring_prep_shutdown.
func liburingPrepShutdown(fd int32, how uint32) rawIOUringSQE {
	return liburingPrepRW(linux.IORING_OP_SHUTDOWN, fd, 0, how, 0)
}

// liburingPrepRenameat mirrors liburing.h:io_uring_prep_renameat.
func liburingPrepRenameat(oldDFD int32, oldPath hostarch.Addr, newDFD int32, newPath hostarch.Addr, flags uint32) rawIOUringSQE {
	sqe := liburingPrepRW(linux.IORING_OP_RENAMEAT, oldDFD, uint64(oldPath), uint32(newDFD), uint64(newPath))
	sqe.opFlags = flags
	return sqe
}

// liburingPrepUnlinkat mirrors liburing.h:io_uring_prep_unlinkat.
func liburingPrepUnlinkat(dfd int32, path hostarch.Addr, flags uint32) rawIOUringSQE {
	sqe := liburingPrepRW(linux.IORING_OP_UNLINKAT, dfd, uint64(path), 0, 0)
	sqe.opFlags = flags
	return sqe
}

// liburingPrepMkdirat mirrors liburing.h:io_uring_prep_mkdirat.
func liburingPrepMkdirat(dfd int32, path hostarch.Addr, mode uint32) rawIOUringSQE {
	return liburingPrepRW(linux.IORING_OP_MKDIRAT, dfd, uint64(path), mode, 0)
}

// liburingPrepSymlinkat mirrors liburing.h:io_uring_prep_symlinkat.
func liburingPrepSymlinkat(target hostarch.Addr, newDirFD int32, linkPath hostarch.Addr) rawIOUringSQE {
	return liburingPrepRW(linux.IORING_OP_SYMLINKAT, newDirFD, uint64(target), 0, uint64(linkPath))
}

// liburingPrepLinkat mirrors liburing.h:io_uring_prep_linkat.
func liburingPrepLinkat(oldDFD int32, oldPath hostarch.Addr, newDFD int32, newPath hostarch.Addr, flags uint32) rawIOUringSQE {
	sqe := liburingPrepRW(linux.IORING_OP_LINKAT, oldDFD, uint64(oldPath), uint32(newDFD), uint64(newPath))
	sqe.opFlags = flags
	return sqe
}

// liburingPrepMsgRing mirrors liburing.h:io_uring_prep_msg_ring.
func liburingPrepMsgRing(fd int32, length uint32, data uint64, flags uint32) rawIOUringSQE {
	sqe := liburingPrepRW(linux.IORING_OP_MSG_RING, fd, linux.IORING_MSG_DATA, length, data)
	sqe.opFlags = flags
	return sqe
}

// liburingPrepFsetxattr mirrors liburing.h:io_uring_prep_fsetxattr.
func liburingPrepFsetxattr(fd int32, name, value hostarch.Addr, flags, length uint32) rawIOUringSQE {
	sqe := liburingPrepRW(linux.IORING_OP_FSETXATTR, fd, uint64(name), length, uint64(value))
	sqe.opFlags = flags
	return sqe
}

// liburingPrepSetxattr mirrors liburing.h:io_uring_prep_setxattr.
func liburingPrepSetxattr(name, value, path hostarch.Addr, flags, length uint32) rawIOUringSQE {
	sqe := liburingPrepRW(linux.IORING_OP_SETXATTR, 0, uint64(name), length, uint64(value))
	sqe.addr3 = uint64(path)
	sqe.opFlags = flags
	return sqe
}

// liburingPrepFgetxattr mirrors liburing.h:io_uring_prep_fgetxattr.
func liburingPrepFgetxattr(fd int32, name, value hostarch.Addr, length uint32) rawIOUringSQE {
	return liburingPrepRW(linux.IORING_OP_FGETXATTR, fd, uint64(name), length, uint64(value))
}

// liburingPrepGetxattr mirrors liburing.h:io_uring_prep_getxattr.
func liburingPrepGetxattr(name, value, path hostarch.Addr, length uint32) rawIOUringSQE {
	sqe := liburingPrepRW(linux.IORING_OP_GETXATTR, 0, uint64(name), length, uint64(value))
	sqe.addr3 = uint64(path)
	return sqe
}

// liburingPrepSocket mirrors liburing.h:io_uring_prep_socket.
func liburingPrepSocket(domain, stype, protocol int32, flags uint32) rawIOUringSQE {
	sqe := liburingPrepRW(linux.IORING_OP_SOCKET, domain, 0, uint32(protocol), uint64(uint32(stype)))
	sqe.opFlags = flags
	return sqe
}

// liburingPrepSendZC mirrors liburing.h:io_uring_prep_send_zc.
func liburingPrepSendZC(sockfd int32, buf hostarch.Addr, length, flags uint32, zcFlags uint16) rawIOUringSQE {
	sqe := liburingPrepRW(linux.IORING_OP_SEND_ZC, sockfd, uint64(buf), length, 0)
	sqe.opFlags = flags
	sqe.ioPrio = zcFlags
	return sqe
}

// liburingPrepReadMultishot mirrors liburing.h:io_uring_prep_read_multishot.
func liburingPrepReadMultishot(fd int32, nbytes uint32, offset uint64, bufGroup uint16) rawIOUringSQE {
	sqe := liburingPrepRW(linux.IORING_OP_READ_MULTISHOT, fd, 0, nbytes, offset)
	sqe.bufIndex = bufGroup
	sqe.flags = linux.IOSQE_BUFFER_SELECT
	return sqe
}

// liburingPrepWaitid mirrors liburing.h:io_uring_prep_waitid.
func liburingPrepWaitid(idtype, id int32, infop hostarch.Addr, options, flags uint32) rawIOUringSQE {
	sqe := liburingPrepRW(linux.IORING_OP_WAITID, id, 0, uint32(idtype), uint64(infop))
	sqe.spliceFD = int32(options)
	sqe.opFlags = flags
	return sqe
}

// liburingPrepFutexWait mirrors liburing.h:io_uring_prep_futex_wait.
func liburingPrepFutexWait(futex hostarch.Addr, val, mask uint64, futexFlags, flags uint32) rawIOUringSQE {
	sqe := liburingPrepRW(linux.IORING_OP_FUTEX_WAIT, int32(futexFlags), uint64(futex), 0, val)
	sqe.addr3 = mask
	sqe.opFlags = flags
	return sqe
}

// liburingPrepFutexWake mirrors liburing.h:io_uring_prep_futex_wake.
func liburingPrepFutexWake(futex hostarch.Addr, val, mask uint64, futexFlags, flags uint32) rawIOUringSQE {
	sqe := liburingPrepRW(linux.IORING_OP_FUTEX_WAKE, int32(futexFlags), uint64(futex), 0, val)
	sqe.addr3 = mask
	sqe.opFlags = flags
	return sqe
}

// liburingPrepFutexWaitv mirrors liburing.h:io_uring_prep_futex_waitv.
func liburingPrepFutexWaitv(futex hostarch.Addr, nrFutex, flags uint32) rawIOUringSQE {
	sqe := liburingPrepRW(linux.IORING_OP_FUTEX_WAITV, 0, uint64(futex), nrFutex, 0)
	sqe.opFlags = flags
	return sqe
}

// liburingPrepFixedFDInstall mirrors liburing.h:io_uring_prep_fixed_fd_install.
func liburingPrepFixedFDInstall(fd int32, flags uint32) rawIOUringSQE {
	sqe := liburingPrepRW(linux.IORING_OP_FIXED_FD_INSTALL, fd, 0, 0, 0)
	sqe.flags = linux.IOSQE_FIXED_FILE
	sqe.opFlags = flags
	return sqe
}

// liburingPrepFtruncate mirrors liburing.h:io_uring_prep_ftruncate.
func liburingPrepFtruncate(fd int32, length uint64) rawIOUringSQE {
	return liburingPrepRW(linux.IORING_OP_FTRUNCATE, fd, 0, 0, length)
}

// liburingPrepBind mirrors liburing.h:io_uring_prep_bind.
func liburingPrepBind(fd int32, addr hostarch.Addr, addrLen uint64) rawIOUringSQE {
	return liburingPrepRW(linux.IORING_OP_BIND, fd, uint64(addr), 0, addrLen)
}

// liburingPrepListen mirrors liburing.h:io_uring_prep_listen.
func liburingPrepListen(fd int32, backlog uint32) rawIOUringSQE {
	return liburingPrepRW(linux.IORING_OP_LISTEN, fd, 0, backlog, 0)
}

// liburingPrepPipe mirrors liburing.h:io_uring_prep_pipe.
func liburingPrepPipe(fds hostarch.Addr, pipeFlags uint32) rawIOUringSQE {
	sqe := liburingPrepRW(linux.IORING_OP_PIPE, 0, uint64(fds), 0, 0)
	sqe.opFlags = pipeFlags
	return sqe
}

// TestIOUringLiburingEncodingProbe exercises every registered io_uring opcode
// using SQE builders mirroring liburing.h field by field (BL-2).
func TestIOUringLiburingEncodingProbe(t *testing.T) {
	h := bootIOUringTestTask(t, "iouring-liburing-probe", withIOUringTestNetwork(t))

	var (
		ring   *taskRingHelper
		peerFD int32
		regFD  int32
		page   hostarch.Addr
	)
	h.run(t, func(task *kernel.Task) error {
		var err error
		ring, err = newTaskRingHelper(task, h.scratch, 64, 0)
		if err != nil {
			return err
		}
		peerFD, _, _, _, err = setupRingForTask(task, h.scratch+256, 8, linux.IORING_SETUP_NO_SQARRAY, 0)
		if err != nil {
			return err
		}
		page, err = mmapTaskAnonPages(task, 2)
		if err != nil {
			return err
		}
		regFD, err = openTmpfsFileFD(task, "/probe.txt", linux.O_CREAT|linux.O_RDWR|linux.O_TRUNC)
		if err != nil {
			return err
		}
		// Register 1 fixed buffer at page (length 4096) and 2 sparse fixed files.
		var iov [16]byte
		binary.LittleEndian.PutUint64(iov[0:8], uint64(page))
		binary.LittleEndian.PutUint64(iov[8:16], 4096)
		if _, err := task.CopyOutBytes(h.scratch+512, iov[:]); err != nil {
			return err
		}
		if _, _, err := ioUringRegisterXplat(task, ioUringRegisterNo, arch.SyscallArguments{
			{Value: uintptr(ring.ringFD)},
			{Value: linux.IORING_REGISTER_BUFFERS},
			{Value: uintptr(h.scratch + 512)},
			{Value: 1},
		}); err != nil {
			return fmt.Errorf("REGISTER_BUFFERS: %w", err)
		}
		if err := registerSparseFiles(task, ring.ringFD, h.scratch+640, 2); err != nil {
			return fmt.Errorf("registerSparseFiles: %w", err)
		}
		return nil
	})

	runSub := func(name string, fn func(*kernel.Task) error) {
		t.Helper()
		t.Run(name, func(t *testing.T) {
			h.run(t, fn)
		})
	}

	atFDCWD := int32(linux.AT_FDCWD)

	runSub("NOP", func(task *kernel.Task) error {
		cqe, err := ring.submitAndWait(liburingPrepNOP())
		if err != nil || cqe.Res != 0 {
			return fmt.Errorf("NOP = (%+v, %v)", cqe, err)
		}
		return nil
	})

	runSub("WRITE_and_READ", func(task *kernel.Task) error {
		if _, err := task.CopyOutBytes(page, []byte("hello")); err != nil {
			return err
		}
		// Include nonzero unused bufIndex to verify Linux ignores it when BUFFER_SELECT is unset.
		w := liburingPrepWrite(regFD, page, 5, 0)
		w.bufIndex = 7
		cqe, err := ring.submitAndWait(w)
		if err != nil || cqe.Res != 5 {
			return fmt.Errorf("WRITE = (%+v, %v)", cqe, err)
		}
		r := liburingPrepRead(regFD, page+64, 5, 0)
		r.bufIndex = 7
		cqe, err = ring.submitAndWait(r)
		if err != nil || cqe.Res != 5 {
			return fmt.Errorf("READ = (%+v, %v)", cqe, err)
		}
		return nil
	})

	runSub("WRITEV_and_READV", func(task *kernel.Task) error {
		var iov [16]byte
		binary.LittleEndian.PutUint64(iov[0:8], uint64(page))
		binary.LittleEndian.PutUint64(iov[8:16], 5)
		iovAddr := page + 128
		if _, err := task.CopyOutBytes(iovAddr, iov[:]); err != nil {
			return err
		}
		cqe, err := ring.submitAndWait(liburingPrepWritev(regFD, iovAddr, 1, 0))
		if err != nil || cqe.Res != 5 {
			return fmt.Errorf("WRITEV = (%+v, %v)", cqe, err)
		}
		binary.LittleEndian.PutUint64(iov[0:8], uint64(page+64))
		if _, err := task.CopyOutBytes(iovAddr, iov[:]); err != nil {
			return err
		}
		cqe, err = ring.submitAndWait(liburingPrepReadv(regFD, iovAddr, 1, 0))
		if err != nil || cqe.Res != 5 {
			return fmt.Errorf("READV = (%+v, %v)", cqe, err)
		}
		return nil
	})

	runSub("WRITE_FIXED_and_READ_FIXED", func(task *kernel.Task) error {
		cqe, err := ring.submitAndWait(liburingPrepWriteFixed(regFD, page, 5, 0, 0))
		if err != nil || cqe.Res != 5 {
			return fmt.Errorf("WRITE_FIXED = (%+v, %v)", cqe, err)
		}
		cqe, err = ring.submitAndWait(liburingPrepReadFixed(regFD, page+64, 5, 0, 0))
		if err != nil || cqe.Res != 5 {
			return fmt.Errorf("READ_FIXED = (%+v, %v)", cqe, err)
		}
		return nil
	})

	runSub("WRITEV_FIXED_and_READV_FIXED", func(task *kernel.Task) error {
		var iov [16]byte
		binary.LittleEndian.PutUint64(iov[0:8], uint64(page))
		binary.LittleEndian.PutUint64(iov[8:16], 5)
		iovAddr := page + 128
		if _, err := task.CopyOutBytes(iovAddr, iov[:]); err != nil {
			return err
		}
		cqe, err := ring.submitAndWait(liburingPrepWritevFixed(regFD, iovAddr, 1, 0, 0))
		if err != nil || cqe.Res != 5 {
			return fmt.Errorf("WRITEV_FIXED = (%+v, %v)", cqe, err)
		}
		cqe, err = ring.submitAndWait(liburingPrepReadvFixed(regFD, iovAddr, 1, 0, 0))
		if err != nil || cqe.Res != 5 {
			return fmt.Errorf("READV_FIXED = (%+v, %v)", cqe, err)
		}
		return nil
	})

	runSub("FSYNC_SYNC_FILE_RANGE_FALLOCATE_FTRUNCATE_FADVISE_MADVISE", func(task *kernel.Task) error {
		for _, tc := range []struct {
			name string
			sqe  rawIOUringSQE
		}{
			{"FSYNC", liburingPrepFsync(regFD, 0)},
			{"SYNC_FILE_RANGE", liburingPrepSyncFileRange(regFD, 5, 0, 0)},
			{"FALLOCATE", liburingPrepFallocate(regFD, 0, 0, 64)},
			{"FTRUNCATE", liburingPrepFtruncate(regFD, 32)},
			{"FADVISE", liburingPrepFadvise(regFD, 0, 32, linux.POSIX_FADV_NORMAL)},
			{"MADVISE", liburingPrepMadvise(page, uint32(hostarch.PageSize), linux.MADV_NORMAL)},
		} {
			cqe, err := ring.submitAndWait(tc.sqe)
			if err != nil || cqe.Res != 0 {
				return fmt.Errorf("%s = (%+v, %v), want Res=0", tc.name, cqe, err)
			}
		}
		return nil
	})

	runSub("POLL_ADD_POLL_REMOVE_ASYNC_CANCEL", func(task *kernel.Task) error {
		rFD, _, rFile, wFile, err := makePipeFDs(task, h.scratch+768)
		if err != nil {
			return err
		}
		defer rFile.DecRef(task)
		defer wFile.DecRef(task)
		p := liburingPrepPollAdd(rFD, linux.POLLIN)
		p.userData = 9001
		if err := ring.submitOnly(p); err != nil {
			return err
		}
		rem := liburingPrepPollRemove(9001)
		rem.userData = 9011
		cqes, err := submitBatchAndWait(ring, []rawIOUringSQE{rem}, 2)
		if err != nil || len(cqes) != 2 {
			return fmt.Errorf("POLL_REMOVE = (%+v, %v)", cqes, err)
		}
		byUD := map[uint64]int32{cqes[0].UserData: cqes[0].Res, cqes[1].UserData: cqes[1].Res}
		if byUD[9011] != 0 || byUD[9001] != -int32(linuxerr.ECANCELED.Errno()) {
			return fmt.Errorf("POLL_REMOVE cqes = %+v, want {9011:0, 9001:-ECANCELED}", cqes)
		}
		p2 := liburingPrepPollAdd(rFD, linux.POLLIN)
		p2.userData = 9002
		if err := ring.submitOnly(p2); err != nil {
			return err
		}
		cancelSQE := liburingPrepCancel64(9002, 0)
		cancelSQE.userData = 9012
		cqes, err = submitBatchAndWait(ring, []rawIOUringSQE{cancelSQE}, 2)
		if err != nil || len(cqes) != 2 {
			return fmt.Errorf("ASYNC_CANCEL = (%+v, %v)", cqes, err)
		}
		byUD = map[uint64]int32{cqes[0].UserData: cqes[0].Res, cqes[1].UserData: cqes[1].Res}
		if byUD[9012] != 0 || byUD[9002] != -int32(linuxerr.ECANCELED.Errno()) {
			return fmt.Errorf("ASYNC_CANCEL cqes = %+v, want {9012:0, 9002:-ECANCELED}", cqes)
		}
		return nil
	})

	runSub("TIMEOUT_TIMEOUT_REMOVE_LINK_TIMEOUT", func(task *kernel.Task) error {
		tsAddr := page + 256
		ts := linux.Timespec{Sec: 0, Nsec: int64(time.Millisecond)}
		if _, err := ts.CopyOut(task, tsAddr); err != nil {
			return err
		}
		cqe, err := ring.submitAndWait(liburingPrepTimeout(tsAddr, 0, 0))
		if err != nil || cqe.Res != -int32(linuxerr.ETIME.Errno()) {
			return fmt.Errorf("TIMEOUT = (%+v, %v), want -ETIME", cqe, err)
		}
		longTSAddr := page + 288
		longTS := linux.Timespec{Sec: 30}
		if _, err := longTS.CopyOut(task, longTSAddr); err != nil {
			return err
		}
		tSQE := liburingPrepTimeout(longTSAddr, 0, 0)
		tSQE.userData = 9010
		if err := ring.submitOnly(tSQE); err != nil {
			return err
		}
		trSQE := liburingPrepTimeoutRemove(9010, 0)
		trSQE.userData = 9013
		cqes, err := submitBatchAndWait(ring, []rawIOUringSQE{trSQE}, 2)
		if err != nil || len(cqes) != 2 {
			return fmt.Errorf("TIMEOUT_REMOVE = (%+v, %v)", cqes, err)
		}
		byUD := map[uint64]int32{cqes[0].UserData: cqes[0].Res, cqes[1].UserData: cqes[1].Res}
		if byUD[9013] != 0 || byUD[9010] != -int32(linuxerr.ECANCELED.Errno()) {
			return fmt.Errorf("TIMEOUT_REMOVE cqes = %+v, want {9013:0, 9010:-ECANCELED}", cqes)
		}
		nop := liburingPrepNOP()
		nop.flags = linux.IOSQE_IO_LINK
		lt := liburingPrepLinkTimeout(tsAddr, 0)
		cqes, err = submitBatchAndWait(ring, []rawIOUringSQE{nop, lt}, 2)
		if err != nil || cqes[0].Res != 0 || cqes[1].Res != -int32(linuxerr.ECANCELED.Errno()) {
			return fmt.Errorf("LINK_TIMEOUT = (%+v, %v)", cqes, err)
		}
		return nil
	})

	runSub("PIPE_SPLICE_TEE_CLOSE_FILES_UPDATE_FIXED_FD_INSTALL", func(task *kernel.Task) error {
		pipeAddr := page + 320
		cqe, err := ring.submitAndWait(liburingPrepPipe(pipeAddr, linux.O_NONBLOCK))
		if err != nil || cqe.Res != 0 {
			return fmt.Errorf("PIPE = (%+v, %v)", cqe, err)
		}
		var pfds [8]byte
		if _, err := task.CopyInBytes(pipeAddr, pfds[:]); err != nil {
			return err
		}
		p1R := int32(binary.LittleEndian.Uint32(pfds[0:4]))
		p1W := int32(binary.LittleEndian.Uint32(pfds[4:8]))
		cqe, err = ring.submitAndWait(liburingPrepPipe(pipeAddr+16, linux.O_NONBLOCK))
		if err != nil || cqe.Res != 0 {
			return fmt.Errorf("PIPE2 = (%+v, %v)", cqe, err)
		}
		if _, err := task.CopyInBytes(pipeAddr+16, pfds[:]); err != nil {
			return err
		}
		p2R := int32(binary.LittleEndian.Uint32(pfds[0:4]))
		p2W := int32(binary.LittleEndian.Uint32(pfds[4:8]))

		w1 := task.GetFile(p1W)
		if _, err := w1.Write(task, usermem.BytesIOSequence([]byte("abcd")), vfs.WriteOptions{}); err != nil {
			w1.DecRef(task)
			return err
		}
		w1.DecRef(task)

		cqe, err = ring.submitAndWait(liburingPrepTee(p1R, p2W, 4, 0))
		if err != nil || cqe.Res != 4 {
			return fmt.Errorf("TEE = (%+v, %v), want Res=4", cqe, err)
		}
		cqe, err = ring.submitAndWait(liburingPrepSplice(p1R, -1, p2W, -1, 4, 0))
		if err != nil || cqe.Res != 4 {
			return fmt.Errorf("SPLICE = (%+v, %v), want Res=4", cqe, err)
		}

		// FILES_UPDATE + FIXED_FD_INSTALL + CLOSE.
		var fdVal [4]byte
		binary.LittleEndian.PutUint32(fdVal[:], uint32(p2R))
		if _, err := task.CopyOutBytes(page+384, fdVal[:]); err != nil {
			return err
		}
		cqe, err = ring.submitAndWait(liburingPrepFilesUpdate(page+384, 1, 0))
		if err != nil || cqe.Res != 1 {
			return fmt.Errorf("FILES_UPDATE = (%+v, %v), want Res=1", cqe, err)
		}
		cqe, err = ring.submitAndWait(liburingPrepFixedFDInstall(0, 0))
		if err != nil || cqe.Res < 0 {
			return fmt.Errorf("FIXED_FD_INSTALL = (%+v, %v)", cqe, err)
		}
		installedFD := cqe.Res
		for _, fd := range []int32{installedFD, p1R, p1W, p2R, p2W} {
			cqe, err = ring.submitAndWait(liburingPrepClose(fd))
			if err != nil || cqe.Res != 0 {
				return fmt.Errorf("CLOSE(%d) = (%+v, %v)", fd, cqe, err)
			}
		}
		return nil
	})

	runSub("OPENAT_OPENAT2_STATX_MKDIRAT_SYMLINKAT_LINKAT_RENAMEAT_UNLINKAT", func(task *kernel.Task) error {
		pDir := page + 512
		pA := page + 544
		pB := page + 576
		pSym := page + 608
		pLink := page + 640
		pHow := page + 672
		pStatx := page + 704
		for _, s := range []struct {
			addr hostarch.Addr
			val  string
		}{
			{pDir, "/pdir\x00"},
			{pA, "/pdir/a\x00"},
			{pB, "/pdir/b\x00"},
			{pSym, "/pdir/sym\x00"},
			{pLink, "/pdir/lnk\x00"},
		} {
			if _, err := task.CopyOutBytes(s.addr, []byte(s.val)); err != nil {
				return err
			}
		}
		cqe, err := ring.submitAndWait(liburingPrepMkdirat(atFDCWD, pDir, 0o755))
		if err != nil || cqe.Res != 0 {
			return fmt.Errorf("MKDIRAT = (%+v, %v)", cqe, err)
		}
		cqe, err = ring.submitAndWait(liburingPrepOpenat(atFDCWD, pA, linux.O_CREAT|linux.O_RDWR, 0o644))
		if err != nil || cqe.Res < 0 {
			return fmt.Errorf("OPENAT = (%+v, %v)", cqe, err)
		}
		_ = ring.submitOnly(liburingPrepClose(cqe.Res))
		_, _ = ring.waitOne()

		var how linux.OpenHow
		how.Flags = linux.O_RDONLY
		if _, err := how.CopyOut(task, pHow); err != nil {
			return err
		}
		cqe, err = ring.submitAndWait(liburingPrepOpenat2(atFDCWD, pA, pHow))
		if err != nil || cqe.Res < 0 {
			return fmt.Errorf("OPENAT2 = (%+v, %v)", cqe, err)
		}
		_ = ring.submitOnly(liburingPrepClose(cqe.Res))
		_, _ = ring.waitOne()

		cqe, err = ring.submitAndWait(liburingPrepStatx(atFDCWD, pA, 0, linux.STATX_BASIC_STATS, pStatx))
		if err != nil || cqe.Res != 0 {
			return fmt.Errorf("STATX = (%+v, %v)", cqe, err)
		}
		cqe, err = ring.submitAndWait(liburingPrepSymlinkat(pA, atFDCWD, pSym))
		if err != nil || cqe.Res != 0 {
			return fmt.Errorf("SYMLINKAT = (%+v, %v)", cqe, err)
		}
		cqe, err = ring.submitAndWait(liburingPrepLinkat(atFDCWD, pA, atFDCWD, pLink, 0))
		if err != nil || cqe.Res != 0 {
			return fmt.Errorf("LINKAT = (%+v, %v)", cqe, err)
		}
		cqe, err = ring.submitAndWait(liburingPrepRenameat(atFDCWD, pLink, atFDCWD, pB, 0))
		if err != nil || cqe.Res != 0 {
			return fmt.Errorf("RENAMEAT = (%+v, %v)", cqe, err)
		}
		for _, p := range []hostarch.Addr{pSym, pB, pA} {
			cqe, err = ring.submitAndWait(liburingPrepUnlinkat(atFDCWD, p, 0))
			if err != nil || cqe.Res != 0 {
				return fmt.Errorf("UNLINKAT = (%+v, %v)", cqe, err)
			}
		}
		cqe, err = ring.submitAndWait(liburingPrepUnlinkat(atFDCWD, pDir, linux.AT_REMOVEDIR))
		if err != nil || cqe.Res != 0 {
			return fmt.Errorf("UNLINKAT(AT_REMOVEDIR) = (%+v, %v)", cqe, err)
		}
		return nil
	})

	runSub("FSETXATTR_FGETXATTR_SETXATTR_GETXATTR", func(task *kernel.Task) error {
		pPath := page + 1024
		pName := page + 1056
		pVal := page + 1088
		pOut := page + 1120
		if _, err := task.CopyOutBytes(pPath, []byte("/probe.txt\x00")); err != nil {
			return err
		}
		if _, err := task.CopyOutBytes(pName, []byte("user.k\x00")); err != nil {
			return err
		}
		if _, err := task.CopyOutBytes(pVal, []byte("val")); err != nil {
			return err
		}
		cqe, err := ring.submitAndWait(liburingPrepFsetxattr(regFD, pName, pVal, 0, 3))
		if err != nil || cqe.Res != 0 {
			return fmt.Errorf("FSETXATTR = (%+v, %v)", cqe, err)
		}
		cqe, err = ring.submitAndWait(liburingPrepFgetxattr(regFD, pName, pOut, 16))
		if err != nil || cqe.Res != 3 {
			return fmt.Errorf("FGETXATTR = (%+v, %v)", cqe, err)
		}
		cqe, err = ring.submitAndWait(liburingPrepSetxattr(pName, pVal, pPath, 0, 3))
		if err != nil || cqe.Res != 0 {
			return fmt.Errorf("SETXATTR = (%+v, %v)", cqe, err)
		}
		cqe, err = ring.submitAndWait(liburingPrepGetxattr(pName, pOut, pPath, 16))
		if err != nil || cqe.Res != 3 {
			return fmt.Errorf("GETXATTR = (%+v, %v)", cqe, err)
		}
		return nil
	})

	runSub("EPOLL_CTL_EPOLL_WAIT", func(task *kernel.Task) error {
		epFD, _, err := EpollCreate1(task, 0, arch.SyscallArguments{{Value: linux.EPOLL_CLOEXEC}})
		if err != nil {
			return err
		}
		defer func() {
			if f := task.FDTable().Remove(task, int32(epFD)); f != nil {
				f.DecRef(task)
			}
		}()
		rFD, _, rFile, wFile, err := makePipeFDs(task, h.scratch+800)
		if err != nil {
			return err
		}
		defer rFile.DecRef(task)
		defer wFile.DecRef(task)
		evAddr := page + 1200
		ev := linux.EpollEvent{Events: linux.EPOLLIN, Data: [2]int32{42, 0}}
		var evBuf [16]byte
		ev.MarshalBytes(evBuf[:ev.SizeBytes()])
		if _, err := task.CopyOutBytes(evAddr, evBuf[:ev.SizeBytes()]); err != nil {
			return err
		}
		cqe, err := ring.submitAndWait(liburingPrepEpollCtl(int32(epFD), rFD, linux.EPOLL_CTL_ADD, evAddr))
		if err != nil || cqe.Res != 0 {
			return fmt.Errorf("EPOLL_CTL = (%+v, %v)", cqe, err)
		}
		if _, err := wFile.Write(task, usermem.BytesIOSequence([]byte("x")), vfs.WriteOptions{}); err != nil {
			return err
		}
		cqe, err = ring.submitAndWait(liburingPrepEpollWait(int32(epFD), page+1232, 4, 0))
		if err != nil || cqe.Res != 1 {
			return fmt.Errorf("EPOLL_WAIT = (%+v, %v), want Res=1", cqe, err)
		}
		return nil
	})

	runSub("PROVIDE_BUFFERS_REMOVE_BUFFERS_READ_MULTISHOT", func(task *kernel.Task) error {
		cqe, err := ring.submitAndWait(liburingPrepProvideBuffers(page+2048, 32, 2, 11, 0))
		if err != nil || cqe.Res != 0 {
			return fmt.Errorf("PROVIDE_BUFFERS = (%+v, %v)", cqe, err)
		}
		cqe, err = ring.submitAndWait(liburingPrepRemoveBuffers(2, 11))
		if err != nil || cqe.Res != 2 {
			return fmt.Errorf("REMOVE_BUFFERS = (%+v, %v)", cqe, err)
		}
		// Register a 2-entry buffer ring for READ_MULTISHOT.
		ringBufPage, err := mmapTaskAnonPages(task, 1)
		if err != nil {
			return err
		}
		reg := linux.IOUringBufReg{
			RingAddr:    uint64(ringBufPage),
			RingEntries: 2,
			Bgid:        12,
		}
		var regBuf [40]byte
		reg.MarshalBytes(regBuf[:])
		if _, err := task.CopyOutBytes(h.scratch+864, regBuf[:]); err != nil {
			return err
		}
		if _, _, err := ioUringRegisterXplat(task, ioUringRegisterNo, arch.SyscallArguments{
			{Value: uintptr(ring.ringFD)},
			{Value: linux.IORING_REGISTER_PBUF_RING},
			{Value: uintptr(h.scratch + 864)},
			{Value: 1},
		}); err != nil {
			return fmt.Errorf("REGISTER_PBUF_RING: %w", err)
		}
		var entry [16]byte
		binary.LittleEndian.PutUint64(entry[0:8], uint64(page+2048))
		binary.LittleEndian.PutUint32(entry[8:12], 16)
		binary.LittleEndian.PutUint16(entry[12:14], 0)
		if _, err := task.CopyOutBytes(ringBufPage, entry[:]); err != nil {
			return err
		}
		var tailBuf [2]byte
		binary.LittleEndian.PutUint16(tailBuf[:], 1)
		if _, err := task.CopyOutBytes(ringBufPage+14, tailBuf[:]); err != nil {
			return err
		}

		rFD, wFD, rFile, wFile, err := makePipeFDs(task, h.scratch+928)
		if err != nil {
			return err
		}
		defer rFile.DecRef(task)
		if _, err := wFile.Write(task, usermem.BytesIOSequence([]byte("ms")), vfs.WriteOptions{}); err != nil {
			wFile.DecRef(task)
			return err
		}
		wFile.DecRef(task)
		if f := task.FDTable().Remove(task, wFD); f != nil {
			f.DecRef(task)
		}
		cqes, err := submitBatchAndWait(ring, []rawIOUringSQE{liburingPrepReadMultishot(rFD, 0, 0, 12)}, 2)
		if err != nil || cqes[0].Res != 2 {
			return fmt.Errorf("READ_MULTISHOT = (%+v, %v), want first Res=2", cqes, err)
		}
		return nil
	})

	runSub("MSG_RING_FUTEX_WAIT_WAKE_WAITV_WAITID", func(task *kernel.Task) error {
		cqe, err := ring.submitAndWait(liburingPrepMsgRing(peerFD, 77, 0x1234, 0))
		if err != nil || cqe.Res != 0 {
			return fmt.Errorf("MSG_RING = (%+v, %v)", cqe, err)
		}
		futexAddr := page + 2560
		if err := putUserU32(task, futexAddr, 5); err != nil {
			return err
		}
		// FUTEX_WAIT mismatch path.
		cqe, err = ring.submitAndWait(liburingPrepFutexWait(futexAddr, 99, linux.FUTEX_BITSET_MATCH_ANY, linux.FUTEX2_SIZE_U32|linux.FUTEX2_PRIVATE, 0))
		if err != nil || cqe.Res != -int32(linuxerr.EAGAIN.Errno()) {
			return fmt.Errorf("FUTEX_WAIT mismatch = (%+v, %v), want -EAGAIN", cqe, err)
		}
		// FUTEX_WAIT + FUTEX_WAKE success path.
		fw := liburingPrepFutexWait(futexAddr, 5, linux.FUTEX_BITSET_MATCH_ANY, linux.FUTEX2_SIZE_U32|linux.FUTEX2_PRIVATE, 0)
		fw.userData = 9101
		if err := ring.submitOnly(fw); err != nil {
			return err
		}
		wake := liburingPrepFutexWake(futexAddr, 1, linux.FUTEX_BITSET_MATCH_ANY, linux.FUTEX2_SIZE_U32|linux.FUTEX2_PRIVATE, 0)
		wake.userData = 9102
		cqes, err := submitBatchAndWait(ring, []rawIOUringSQE{wake}, 2)
		if err != nil || len(cqes) != 2 {
			return fmt.Errorf("FUTEX_WAIT+WAKE = (%+v, %v)", cqes, err)
		}
		byUD := map[uint64]int32{cqes[0].UserData: cqes[0].Res, cqes[1].UserData: cqes[1].Res}
		if byUD[9101] != 0 || byUD[9102] != 1 {
			return fmt.Errorf("FUTEX_WAIT+WAKE cqes = %+v, want {9101:0, 9102:1}", cqes)
		}

		// FUTEX_WAITV mismatch path.
		waitvAddr := page + 2592
		wv := linux.FutexWaitv{
			Val:   99,
			Uaddr: uint64(futexAddr),
			Flags: linux.FUTEX2_SIZE_U32 | linux.FUTEX2_PRIVATE,
		}
		var wvBuf [24]byte
		wv.MarshalBytes(wvBuf[:])
		if _, err := task.CopyOutBytes(waitvAddr, wvBuf[:]); err != nil {
			return err
		}
		cqe, err = ring.submitAndWait(liburingPrepFutexWaitv(waitvAddr, 1, 0))
		if err != nil || cqe.Res != -int32(linuxerr.EAGAIN.Errno()) {
			return fmt.Errorf("FUTEX_WAITV mismatch = (%+v, %v), want -EAGAIN", cqe, err)
		}
		// FUTEX_WAITV + FUTEX_WAKE success path.
		wv.Val = 5
		wv.MarshalBytes(wvBuf[:])
		if _, err := task.CopyOutBytes(waitvAddr, wvBuf[:]); err != nil {
			return err
		}
		fwv := liburingPrepFutexWaitv(waitvAddr, 1, 0)
		fwv.userData = 9103
		if err := ring.submitOnly(fwv); err != nil {
			return err
		}
		wake2 := liburingPrepFutexWake(futexAddr, 1, linux.FUTEX_BITSET_MATCH_ANY, linux.FUTEX2_SIZE_U32|linux.FUTEX2_PRIVATE, 0)
		wake2.userData = 9104
		cqes, err = submitBatchAndWait(ring, []rawIOUringSQE{wake2}, 2)
		if err != nil || len(cqes) != 2 {
			return fmt.Errorf("FUTEX_WAITV+WAKE = (%+v, %v)", cqes, err)
		}
		byUD = map[uint64]int32{cqes[0].UserData: cqes[0].Res, cqes[1].UserData: cqes[1].Res}
		if byUD[9103] != 0 || byUD[9104] != 1 {
			return fmt.Errorf("FUTEX_WAITV+WAKE cqes = %+v, want {9103:0, 9104:1}", cqes)
		}

		// WAITID no-children error path and real child-exit success path.
		cqe, err = ring.submitAndWait(liburingPrepWaitid(linux.P_ALL, 0, 0, linux.WEXITED, 0))
		if err != nil || cqe.Res != -int32(linuxerr.ECHILD.Errno()) {
			return fmt.Errorf("WAITID no children = (%+v, %v), want -ECHILD", cqe, err)
		}
		childPID, childPctx, err := forkTestChild(task)
		if err != nil {
			return err
		}
		sigAddr := page + 2656
		wid := liburingPrepWaitid(linux.P_PID, childPID, sigAddr, linux.WEXITED, 0)
		wid.userData = 9105
		if err := ring.submitOnly(wid); err != nil {
			return err
		}
		if _, _, err := Kill(task, 62, arch.SyscallArguments{
			{Value: uintptr(childPID)},
			{Value: uintptr(linux.SIGKILL)},
		}); err != nil {
			return fmt.Errorf("Kill(SIGKILL): %w", err)
		}
		if childPctx != nil {
			childPctx.Interrupt()
		}
		cqe, err = ring.waitOne()
		if err != nil || cqe.UserData != 9105 || cqe.Res != 0 {
			return fmt.Errorf("WAITID child exit = (%+v, %v), want {UD:9105 Res:0}", cqe, err)
		}
		si, err := readUserSigInfo(task, sigAddr)
		if err != nil {
			return err
		}
		if si.Signo != int32(linux.SIGCHLD) || si.Code != linux.CLD_KILLED || si.PID() != childPID {
			return fmt.Errorf("WAITID siginfo = {Signo=%d Code=%d PID=%d}, want SIGCHLD/CLD_KILLED/%d", si.Signo, si.Code, si.PID(), childPID)
		}
		return nil
	})

	runSub("NET_ALL_12_OPCODES_WITH_LIBURING_ENCODINGS", func(task *kernel.Task) error {
		// SOCKET, BIND, LISTEN, CONNECT, ACCEPT, SEND, SEND_ZC, SENDMSG (len=1!),
		// SENDMSG_ZC (len=1!), RECV, RECVMSG (len=1!), SHUTDOWN. The sockets
		// are TCP on loopback: Linux v6.12 refuses zero copy on AF_UNIX
		// (io_uring/net.c:1377-1378).
		cqe, err := ring.submitAndWait(liburingPrepSocket(linux.AF_INET, int32(linux.SOCK_STREAM|linux.SOCK_NONBLOCK), 0, 0))
		if err != nil || cqe.Res < 0 {
			return fmt.Errorf("SOCKET(server) = (%+v, %v)", cqe, err)
		}
		srvFD := cqe.Res
		defer func() {
			if f := task.FDTable().Remove(task, srvFD); f != nil {
				f.DecRef(task)
			}
		}()

		addrBytes := inet4Addr(0)
		addrPtr := page + 2800
		if _, err := task.CopyOutBytes(addrPtr, addrBytes); err != nil {
			return err
		}
		cqe, err = ring.submitAndWait(liburingPrepBind(srvFD, addrPtr, uint64(len(addrBytes))))
		if err != nil || cqe.Res != 0 {
			return fmt.Errorf("BIND = (%+v, %v)", cqe, err)
		}
		// Read back the bound port for CONNECT.
		addrLenPtr := page + 2832
		if err := putUserU32(task, addrLenPtr, uint32(len(addrBytes))); err != nil {
			return err
		}
		if _, err := sysFD(GetSockName, task, uintptr(srvFD), uintptr(addrPtr), uintptr(addrLenPtr)); err != nil {
			return fmt.Errorf("getsockname: %w", err)
		}
		cqe, err = ring.submitAndWait(liburingPrepListen(srvFD, 8))
		if err != nil || cqe.Res != 0 {
			return fmt.Errorf("LISTEN = (%+v, %v)", cqe, err)
		}

		cqe, err = ring.submitAndWait(liburingPrepSocket(linux.AF_INET, int32(linux.SOCK_STREAM|linux.SOCK_NONBLOCK), 0, 0))
		if err != nil || cqe.Res < 0 {
			return fmt.Errorf("SOCKET(client) = (%+v, %v)", cqe, err)
		}
		cliFD := cqe.Res
		defer func() {
			if f := task.FDTable().Remove(task, cliFD); f != nil {
				f.DecRef(task)
			}
		}()

		cqe, err = ring.submitAndWait(liburingPrepConnect(cliFD, addrPtr, uint64(len(addrBytes))))
		if err != nil || cqe.Res != 0 {
			return fmt.Errorf("CONNECT = (%+v, %v)", cqe, err)
		}
		cqe, err = ring.submitAndWait(liburingPrepAccept(srvFD, 0, 0, linux.SOCK_NONBLOCK))
		if err != nil || cqe.Res < 0 {
			return fmt.Errorf("ACCEPT = (%+v, %v)", cqe, err)
		}
		accFD := cqe.Res
		defer func() {
			if f := task.FDTable().Remove(task, accFD); f != nil {
				f.DecRef(task)
			}
		}()

		txAddr := page + 3000
		rxAddr := page + 3064
		if _, err := task.CopyOutBytes(txAddr, []byte("send")); err != nil {
			return err
		}
		// SEND + RECV (also verify nonzero unused buf_index is ignored as in Linux).
		sendSQE := liburingPrepSend(cliFD, txAddr, 4, 0)
		sendSQE.bufIndex = 5
		cqe, err = ring.submitAndWait(sendSQE)
		if err != nil || cqe.Res != 4 {
			return fmt.Errorf("SEND = (%+v, %v)", cqe, err)
		}
		recvSQE := liburingPrepRecv(accFD, rxAddr, 4, 0)
		recvSQE.bufIndex = 5
		cqe, err = ring.submitAndWait(recvSQE)
		if err != nil || cqe.Res != 4 {
			return fmt.Errorf("RECV = (%+v, %v)", cqe, err)
		}

		// SEND_ZC (posts 2 CQEs: completion + F_NOTIF).
		cqes, err := submitBatchAndWait(ring, []rawIOUringSQE{liburingPrepSendZC(cliFD, txAddr, 4, 0, 0)}, 2)
		if err != nil || cqes[0].Res != 4 || cqes[1].Flags&linux.IORING_CQE_F_NOTIF == 0 {
			return fmt.Errorf("SEND_ZC = (%+v, %v)", cqes, err)
		}
		cqe, err = ring.submitAndWait(liburingPrepRecv(accFD, rxAddr, 4, 0))
		if err != nil || cqe.Res != 4 {
			return fmt.Errorf("RECV(after SEND_ZC) = (%+v, %v)", cqe, err)
		}

		// SENDMSG with liburing's exact len=1 encoding + RECVMSG with len=1 encoding (BL-2).
		iovAddr := page + 3128
		msgAddr := page + 3168
		var iov [16]byte
		binary.LittleEndian.PutUint64(iov[0:8], uint64(txAddr))
		binary.LittleEndian.PutUint64(iov[8:16], 4)
		if _, err := task.CopyOutBytes(iovAddr, iov[:]); err != nil {
			return err
		}
		hdr := MessageHeader64{Iov: uint64(iovAddr), IovLen: 1}
		hdrBytes := make([]byte, hdr.SizeBytes())
		hdr.MarshalUnsafe(hdrBytes)
		if _, err := task.CopyOutBytes(msgAddr, hdrBytes); err != nil {
			return err
		}

		cqe, err = ring.submitAndWait(liburingPrepSendMsg(cliFD, msgAddr, 0))
		if err != nil || cqe.Res != 4 {
			return fmt.Errorf("SENDMSG(liburing len=1) = (%+v, %v), want Res=4", cqe, err)
		}

		// SENDMSG_ZC with liburing's exact len=1 encoding (BL-2).
		cqes, err = submitBatchAndWait(ring, []rawIOUringSQE{liburingPrepSendMsgZC(cliFD, msgAddr, 0)}, 2)
		if err != nil || cqes[0].Res != 4 || cqes[1].Flags&linux.IORING_CQE_F_NOTIF == 0 {
			return fmt.Errorf("SENDMSG_ZC(liburing len=1) = (%+v, %v)", cqes, err)
		}

		// RECVMSG with liburing's exact len=1 encoding (BL-2).
		binary.LittleEndian.PutUint64(iov[0:8], uint64(rxAddr))
		binary.LittleEndian.PutUint64(iov[8:16], 8)
		if _, err := task.CopyOutBytes(iovAddr, iov[:]); err != nil {
			return err
		}
		// TCP delivers the two 4-byte sends asynchronously, so MSG_WAITALL
		// collects both.
		cqe, err = ring.submitAndWait(liburingPrepRecvMsg(accFD, msgAddr, linux.MSG_WAITALL))
		if err != nil || cqe.Res != 8 {
			return fmt.Errorf("RECVMSG(liburing len=1) = (%+v, %v), want Res=8", cqe, err)
		}

		cqe, err = ring.submitAndWait(liburingPrepShutdown(cliFD, linux.SHUT_WR))
		if err != nil || cqe.Res != 0 {
			return fmt.Errorf("SHUTDOWN = (%+v, %v)", cqe, err)
		}
		return nil
	})
}

// TestIOUringRejectedSQEFieldsLinuxV612 verifies every prep-time EINVAL check
// enforced by Linux v6.12 for SEND, SEND_ZC, SENDMSG, SENDMSG_ZC, RECV,
// RECVMSG, OPENAT, OPENAT2, and PROVIDE_BUFFERS (NEW-2).
func TestIOUringRejectedSQEFieldsLinuxV612(t *testing.T) {
	h := bootIOUringTestTask(t, "iouring-rejected-sqe-fields")
	h.run(t, func(task *kernel.Task) error {
		ring, err := newTaskRingHelper(task, h.scratch, 32, 0)
		if err != nil {
			return err
		}
		page, err := mmapTaskAnonPages(task, 1)
		if err != nil {
			return err
		}

		svAddr := page
		if _, _, err := SocketPair(task, 0, arch.SyscallArguments{
			{Value: linux.AF_UNIX},
			{Value: uintptr(linux.SOCK_STREAM)},
			{Value: 0},
			{Value: uintptr(svAddr)},
		}); err != nil {
			return fmt.Errorf("socketpair: %w", err)
		}
		sv, err := getInt32Slice(task, svAddr, 2)
		if err != nil {
			return err
		}
		defer func() {
			for _, fd := range sv {
				if f := task.FDTable().Remove(task, fd); f != nil {
					f.DecRef(task)
				}
			}
		}()

		txAddr := page + 64
		iovAddr := page + 128
		msgAddr := page + 160
		pathAddr := page + 256
		howAddr := page + 320
		if _, err := task.CopyOutBytes(txAddr, []byte("abcd")); err != nil {
			return err
		}
		var iov [16]byte
		binary.LittleEndian.PutUint64(iov[0:8], uint64(txAddr))
		binary.LittleEndian.PutUint64(iov[8:16], 4)
		if _, err := task.CopyOutBytes(iovAddr, iov[:]); err != nil {
			return err
		}
		hdr := MessageHeader64{Iov: uint64(iovAddr), IovLen: 1}
		hdrBytes := make([]byte, hdr.SizeBytes())
		hdr.MarshalUnsafe(hdrBytes)
		if _, err := task.CopyOutBytes(msgAddr, hdrBytes); err != nil {
			return err
		}
		if _, err := task.CopyOutBytes(pathAddr, []byte("/rejected.txt\x00")); err != nil {
			return err
		}
		var how linux.OpenHow
		how.Flags = linux.O_RDONLY
		if _, err := how.CopyOut(task, howAddr); err != nil {
			return err
		}

		atFDCWD := int32(linux.AT_FDCWD)
		cases := []struct {
			name string
			sqe  rawIOUringSQE
		}{
			{
				name: "SEND_pad3_nonzero",
				sqe: func() rawIOUringSQE {
					s := liburingPrepSend(sv[0], txAddr, 4, 0)
					s.spliceFD = 1 << 16
					return s
				}(),
			},
			{
				name: "SEND_ZC_pad3_nonzero",
				sqe: func() rawIOUringSQE {
					s := liburingPrepSendZC(sv[0], txAddr, 4, 0, 0)
					s.spliceFD = 1 << 16
					return s
				}(),
			},
			{
				name: "SEND_ZC_addr3_nonzero",
				sqe: func() rawIOUringSQE {
					s := liburingPrepSendZC(sv[0], txAddr, 4, 0, 0)
					s.addr3 = 1
					return s
				}(),
			},
			{
				name: "SEND_ZC_pad2_nonzero",
				sqe: func() rawIOUringSQE {
					s := liburingPrepSendZC(sv[0], txAddr, 4, 0, 0)
					s.pad2 = 1
					return s
				}(),
			},
			{
				name: "SENDMSG_addr2_nonzero",
				sqe: func() rawIOUringSQE {
					s := liburingPrepSendMsg(sv[0], msgAddr, 0)
					s.off = 1
					return s
				}(),
			},
			{
				name: "SENDMSG_file_index_nonzero",
				sqe: func() rawIOUringSQE {
					s := liburingPrepSendMsg(sv[0], msgAddr, 0)
					s.spliceFD = 1
					return s
				}(),
			},
			{
				name: "SENDMSG_ZC_addr2_nonzero",
				sqe: func() rawIOUringSQE {
					s := liburingPrepSendMsgZC(sv[0], msgAddr, 0)
					s.off = 1
					return s
				}(),
			},
			{
				name: "SENDMSG_ZC_file_index_nonzero",
				sqe: func() rawIOUringSQE {
					s := liburingPrepSendMsgZC(sv[0], msgAddr, 0)
					s.spliceFD = 1
					return s
				}(),
			},
			{
				name: "SENDMSG_ZC_addr3_nonzero",
				sqe: func() rawIOUringSQE {
					s := liburingPrepSendMsgZC(sv[0], msgAddr, 0)
					s.addr3 = 1
					return s
				}(),
			},
			{
				name: "SENDMSG_ZC_pad2_nonzero",
				sqe: func() rawIOUringSQE {
					s := liburingPrepSendMsgZC(sv[0], msgAddr, 0)
					s.pad2 = 1
					return s
				}(),
			},
			{
				name: "RECV_addr2_nonzero",
				sqe: func() rawIOUringSQE {
					s := liburingPrepRecv(sv[1], txAddr, 4, 0)
					s.off = 1
					return s
				}(),
			},
			{
				name: "RECV_file_index_nonzero",
				sqe: func() rawIOUringSQE {
					s := liburingPrepRecv(sv[1], txAddr, 4, 0)
					s.spliceFD = 1
					return s
				}(),
			},
			{
				name: "RECVMSG_addr2_nonzero",
				sqe: func() rawIOUringSQE {
					s := liburingPrepRecvMsg(sv[1], msgAddr, 0)
					s.off = 1
					return s
				}(),
			},
			{
				name: "RECVMSG_file_index_nonzero",
				sqe: func() rawIOUringSQE {
					s := liburingPrepRecvMsg(sv[1], msgAddr, 0)
					s.spliceFD = 1
					return s
				}(),
			},
			{
				name: "OPENAT_buf_index_nonzero",
				sqe: func() rawIOUringSQE {
					s := liburingPrepOpenat(atFDCWD, pathAddr, linux.O_RDONLY, 0)
					s.bufIndex = 1
					return s
				}(),
			},
			{
				name: "OPENAT2_buf_index_nonzero",
				sqe: func() rawIOUringSQE {
					s := liburingPrepOpenat2(atFDCWD, pathAddr, howAddr)
					s.bufIndex = 1
					return s
				}(),
			},
			{
				name: "PROVIDE_BUFFERS_rw_flags_nonzero",
				sqe: func() rawIOUringSQE {
					s := liburingPrepProvideBuffers(page+512, 32, 1, 7, 0)
					s.opFlags = 1
					return s
				}(),
			},
			{
				name: "PROVIDE_BUFFERS_splice_fd_in_nonzero",
				sqe: func() rawIOUringSQE {
					s := liburingPrepProvideBuffers(page+512, 32, 1, 7, 0)
					s.spliceFD = 1
					return s
				}(),
			},
		}

		want := -int32(linuxerr.EINVAL.Errno())
		for i, tc := range cases {
			tc.sqe.userData = uint64(8000 + i)
			cqe, err := ring.submitAndWait(tc.sqe)
			if err != nil || cqe.Res != want || cqe.Flags != 0 {
				return fmt.Errorf("%s = (%+v, %v), want Res=%d Flags=0", tc.name, cqe, err, want)
			}
		}
		return nil
	})
}
