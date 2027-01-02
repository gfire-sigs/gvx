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
	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/hostarch"
)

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

// liburingPrepRead mirrors liburing.h:io_uring_prep_read.
func liburingPrepRead(fd int32, buf hostarch.Addr, nbytes uint32, offset uint64) rawIOUringSQE {
	return liburingPrepRW(linux.IORING_OP_READ, fd, uint64(buf), nbytes, offset)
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

// liburingPrepAccept mirrors liburing.h:io_uring_prep_accept without flags.
func liburingPrepAccept(fd int32, addr, addrLen hostarch.Addr) rawIOUringSQE {
	return liburingPrepRW(linux.IORING_OP_ACCEPT, fd, uint64(addr), 0, uint64(addrLen))
}

// liburingPrepCancel64 mirrors liburing.h:io_uring_prep_cancel64.
func liburingPrepCancel64(userData uint64, flags uint32) rawIOUringSQE {
	sqe := liburingPrepRW(linux.IORING_OP_ASYNC_CANCEL, -1, userData, 0, 0)
	sqe.opFlags = flags
	return sqe
}

// liburingPrepLinkTimeout mirrors liburing.h:io_uring_prep_link_timeout without flags.
func liburingPrepLinkTimeout(ts hostarch.Addr) rawIOUringSQE {
	return liburingPrepRW(linux.IORING_OP_LINK_TIMEOUT, -1, uint64(ts), 1, 0)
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

// liburingPrepRecv mirrors liburing.h:io_uring_prep_recv without flags.
func liburingPrepRecv(sockfd int32, buf hostarch.Addr, length uint32) rawIOUringSQE {
	return liburingPrepRW(linux.IORING_OP_RECV, sockfd, uint64(buf), length, 0)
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
