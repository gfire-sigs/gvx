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
	"cmp"
	"errors"
	"fmt"
	"time"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/sentry/arch"
	"z.gfire.dev/gvx/pkg/sentry/iouring"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
	"z.gfire.dev/gvx/pkg/usermem"
)

// Per-cell slab layout. Each chain owns one page.
const (
	cellData    = 0x000 // 512-byte data buffer.
	cellIov     = 0x200 // Two iovecs over cellData.
	cellPath    = 0x240 // NUL-terminated path relative to the kind's descriptor.
	cellPath2   = 0x2c0 // NUL-terminated new name for create opcodes.
	cellEmpty   = 0x33f // Empty NUL-terminated string.
	cellTS      = 0x340 // Timespec of 1 ms.
	cellMsg     = 0x350 // Msghdr over cellIov.
	cellAddr    = 0x390 // Socket address.
	cellAddrLen = 0x410 // Socket address length.
	cellEpEv    = 0x420 // Epoll event.
	cellFutex   = 0x430 // Futex word (zero).
	cellWaitv   = 0x440 // futex_waitv entry.
	cellHow     = 0x460 // open_how.
	cellXName   = 0x480 // Extended attribute name, unique to the cell.
	cellXVal    = 0x4a0 // Extended attribute value.
	cellFds     = 0x4e0 // Descriptor array.
	cellInfo    = 0x500 // siginfo for WAITID.
	cellEvents  = 0x580 // Epoll events out.
	cellAbsPath = 0x600 // NUL-terminated absolute path of the kind.
	cellStatx   = 0x700 // statx buffer.
	cellPbuf    = 0x800 // Buffer for PROVIDE_BUFFERS.
	cellSize    = 0x1000
)

// offTaskWriteData is written by write opcodes. Many proc and sysfs files
// accept "0\n".
var offTaskWriteData = []byte("0\n")

// offTaskCell gives an SQE builder its addresses and descriptors.
type offTaskCell struct {
	env  *offTaskEnv
	task *kernel.Task
	idx  int
	base hostarch.Addr
	f    matrixFile
	// want, when set, checks the result of the chain's last SQE.
	want func(res int32) error
}

// wantRes requires the chain's last SQE to complete with res.
func (c *offTaskCell) wantRes(res int32) {
	c.want = func(got int32) error {
		if got != res {
			return fmt.Errorf("res %d, want %d", got, res)
		}
		return nil
	}
}

// wantNewFD requires the chain's last SQE to return a new descriptor.
func (c *offTaskCell) wantNewFD() {
	c.want = func(got int32) error {
		if got < 0 {
			return fmt.Errorf("res %d, want a new descriptor", got)
		}
		return nil
	}
}

// pbufGroup returns the cell's buffer group for BUFFER_SELECT consumers.
func (c *offTaskCell) pbufGroup() uint16 {
	c.env.pbufCells = append(c.env.pbufCells, c.idx)
	return uint16(offTaskPbufGroup + c.idx)
}

// cellGroup returns the cell's buffer group for PROVIDE_BUFFERS and
// REMOVE_BUFFERS.
func (c *offTaskCell) cellGroup() uint16 {
	g := uint16(offTaskCellGroup + c.idx)
	c.env.cellGroups = append(c.env.cellGroups, g)
	return g
}

func (c *offTaskCell) addr(off uint64) hostarch.Addr { return c.base + hostarch.Addr(off) }

func (c *offTaskCell) u64(off uint64) uint64 { return uint64(c.addr(off)) }

// destructivePath returns relPath when the instance owns its child, and a
// cell-unique missing name otherwise.
func (c *offTaskCell) destructivePath() hostarch.Addr {
	if c.f.mutableChild {
		return c.addr(cellPath)
	}
	return c.addr(cellPath2)
}

// helperPipe returns a pipe whose read end holds data. The batch closes both
// ends.
func (c *offTaskCell) helperPipe() (rfd, wfd int32, err error) {
	rfd, wfd, err = makeFileOpsPipeFDs(c.task, c.env.argPage)
	if err != nil {
		return -1, -1, err
	}
	f := c.task.GetFile(wfd)
	if f == nil {
		return -1, -1, linuxerr.EBADF
	}
	defer f.DecRef(c.task)
	if _, err := f.Write(c.task, usermem.BytesIOSequence([]byte("matrix")), vfs.WriteOptions{}); err != nil {
		return -1, -1, err
	}
	return rfd, wfd, nil
}

// offTaskOpBuilder returns one or more SQE chains for a cell. The harness
// assigns user data, mode flags, and links between SQEs of one chain must be
// set by the builder.
type offTaskOpBuilder func(c *offTaskCell) ([][]rawIOUringSQE, error)

func one(s rawIOUringSQE) ([][]rawIOUringSQE, error) { return [][]rawIOUringSQE{{s}}, nil }

// errFixedSlotFilled reports a fixed slot that accepted a file that Linux
// refuses.
var errFixedSlotFilled = errors.New("the fixed slot accepted the file")

// offTaskBuilders holds one builder for each opcode. TestIOUringOffTaskMatrix
// fails when the engine registers an opcode without an entry here.
var offTaskBuilders = map[uint8]offTaskOpBuilder{
	linux.IORING_OP_NOP: func(c *offTaskCell) ([][]rawIOUringSQE, error) { return one(liburingPrepNOP()) },
	linux.IORING_OP_READV: func(c *offTaskCell) ([][]rawIOUringSQE, error) {
		return one(liburingPrepReadv(c.f.fd, c.addr(cellIov), 1, ^uint64(0)))
	},
	linux.IORING_OP_WRITEV: func(c *offTaskCell) ([][]rawIOUringSQE, error) {
		return one(liburingPrepWritev(c.f.fd, c.addr(cellIov), 1, ^uint64(0)))
	},
	linux.IORING_OP_FSYNC: func(c *offTaskCell) ([][]rawIOUringSQE, error) {
		return [][]rawIOUringSQE{{liburingPrepFsync(c.f.fd, 0)}, {liburingPrepFsync(c.f.fd, linux.IORING_FSYNC_DATASYNC)}}, nil
	},
	linux.IORING_OP_READ_FIXED: func(c *offTaskCell) ([][]rawIOUringSQE, error) {
		return one(liburingPrepReadFixed(c.f.fd, c.addr(cellData), 64, ^uint64(0), 0))
	},
	linux.IORING_OP_WRITE_FIXED: func(c *offTaskCell) ([][]rawIOUringSQE, error) {
		return one(liburingPrepWriteFixed(c.f.fd, c.addr(cellData), uint32(len(offTaskWriteData)), ^uint64(0), 0))
	},
	linux.IORING_OP_POLL_ADD: func(c *offTaskCell) ([][]rawIOUringSQE, error) {
		return [][]rawIOUringSQE{
			{liburingPrepPollAdd(c.f.fd, linux.POLLIN)},
			{liburingPrepPollAdd(c.f.fd, linux.POLLOUT)},
		}, nil
	},
	linux.IORING_OP_POLL_REMOVE: func(c *offTaskCell) ([][]rawIOUringSQE, error) {
		return one(liburingPrepPollRemove(offTaskMissingUD))
	},
	linux.IORING_OP_SYNC_FILE_RANGE: func(c *offTaskCell) ([][]rawIOUringSQE, error) {
		return one(liburingPrepSyncFileRange(c.f.fd, 64, 0, 0))
	},
	linux.IORING_OP_SENDMSG: func(c *offTaskCell) ([][]rawIOUringSQE, error) {
		return one(liburingPrepSendMsg(c.f.fd, c.addr(cellMsg), linux.MSG_NOSIGNAL))
	},
	linux.IORING_OP_RECVMSG: func(c *offTaskCell) ([][]rawIOUringSQE, error) {
		return one(liburingPrepRecvMsg(c.f.fd, c.addr(cellMsg), 0))
	},
	linux.IORING_OP_TIMEOUT: func(c *offTaskCell) ([][]rawIOUringSQE, error) {
		return one(liburingPrepTimeout(c.addr(cellTS), 0, 0))
	},
	linux.IORING_OP_TIMEOUT_REMOVE: func(c *offTaskCell) ([][]rawIOUringSQE, error) {
		return one(liburingPrepTimeoutRemove(offTaskMissingUD, 0))
	},
	linux.IORING_OP_ACCEPT: func(c *offTaskCell) ([][]rawIOUringSQE, error) {
		return one(liburingPrepAccept(c.f.fd, c.addr(cellAddr), c.addr(cellAddrLen)))
	},
	linux.IORING_OP_ASYNC_CANCEL: func(c *offTaskCell) ([][]rawIOUringSQE, error) {
		byFD := liburingPrepCancel64(0, linux.IORING_ASYNC_CANCEL_FD)
		byFD.fd = c.f.fd
		return [][]rawIOUringSQE{{liburingPrepCancel64(offTaskMissingUD, 0)}, {byFD}}, nil
	},
	linux.IORING_OP_LINK_TIMEOUT: func(c *offTaskCell) ([][]rawIOUringSQE, error) {
		head := liburingPrepPollAdd(c.f.fd, linux.POLLIN)
		head.flags |= linux.IOSQE_IO_LINK
		return [][]rawIOUringSQE{{head, liburingPrepLinkTimeout(c.addr(cellTS))}}, nil
	},
	linux.IORING_OP_CONNECT: func(c *offTaskCell) ([][]rawIOUringSQE, error) {
		return one(liburingPrepConnect(c.f.fd, c.addr(cellAddr), uint64(len(c.sockaddr()))))
	},
	linux.IORING_OP_FALLOCATE: func(c *offTaskCell) ([][]rawIOUringSQE, error) {
		return one(liburingPrepFallocate(c.f.fd, 0, 0, 4096))
	},
	linux.IORING_OP_OPENAT: func(c *offTaskCell) ([][]rawIOUringSQE, error) {
		chains := [][]rawIOUringSQE{
			{liburingPrepOpenat(c.f.fd, c.addr(cellPath), linux.O_RDONLY, 0)},
			{liburingPrepOpenat(c.f.fd, c.addr(cellPath2), linux.O_RDWR|linux.O_CREAT, 0o644)},
		}
		if c.f.absPath != "" {
			chains = append(chains, []rawIOUringSQE{liburingPrepOpenat(linux.AT_FDCWD, c.addr(cellAbsPath), linux.O_RDONLY, 0)})
		}
		return chains, nil
	},
	linux.IORING_OP_CLOSE: func(c *offTaskCell) ([][]rawIOUringSQE, error) { return one(liburingPrepClose(c.f.fd)) },
	linux.IORING_OP_FILES_UPDATE: func(c *offTaskCell) ([][]rawIOUringSQE, error) {
		c.env.fixedSlots[uint32(c.idx)] = true
		return one(liburingPrepFilesUpdate(c.addr(cellFds), 1, int32(c.idx)))
	},
	linux.IORING_OP_STATX: func(c *offTaskCell) ([][]rawIOUringSQE, error) {
		return [][]rawIOUringSQE{
			{liburingPrepStatx(c.f.fd, c.addr(cellPath), 0, linux.STATX_BASIC_STATS, c.addr(cellStatx))},
			{liburingPrepStatx(c.f.fd, c.addr(cellEmpty), linux.AT_EMPTY_PATH, linux.STATX_BASIC_STATS, c.addr(cellStatx))},
		}, nil
	},
	linux.IORING_OP_READ: func(c *offTaskCell) ([][]rawIOUringSQE, error) {
		return [][]rawIOUringSQE{
			{liburingPrepRead(c.f.fd, c.addr(cellData), 64, ^uint64(0))},
			{liburingPrepRead(c.f.fd, c.addr(cellData), 64, 0)},
		}, nil
	},
	linux.IORING_OP_WRITE: func(c *offTaskCell) ([][]rawIOUringSQE, error) {
		return [][]rawIOUringSQE{
			{liburingPrepWrite(c.f.fd, c.addr(cellData), uint32(len(offTaskWriteData)), ^uint64(0))},
			{liburingPrepWrite(c.f.fd, c.addr(cellData), uint32(len(offTaskWriteData)), 0)},
		}, nil
	},
	linux.IORING_OP_FADVISE: func(c *offTaskCell) ([][]rawIOUringSQE, error) {
		return one(liburingPrepFadvise(c.f.fd, 0, 64, linux.POSIX_FADV_NORMAL))
	},
	linux.IORING_OP_MADVISE: func(c *offTaskCell) ([][]rawIOUringSQE, error) {
		return one(liburingPrepMadvise(c.base, cellSize, linux.MADV_WILLNEED))
	},
	linux.IORING_OP_SEND: func(c *offTaskCell) ([][]rawIOUringSQE, error) {
		return one(liburingPrepSend(c.f.fd, c.addr(cellData), uint32(len(offTaskWriteData)), linux.MSG_NOSIGNAL))
	},
	linux.IORING_OP_RECV: func(c *offTaskCell) ([][]rawIOUringSQE, error) {
		sel := liburingPrepRecv(c.f.fd, 0, 0)
		sel.flags |= linux.IOSQE_BUFFER_SELECT
		sel.bufIndex = c.pbufGroup()
		return [][]rawIOUringSQE{{liburingPrepRecv(c.f.fd, c.addr(cellData), 64)}, {sel}}, nil
	},
	linux.IORING_OP_OPENAT2: func(c *offTaskCell) ([][]rawIOUringSQE, error) {
		return one(liburingPrepOpenat2(c.f.fd, c.addr(cellPath), c.addr(cellHow)))
	},
	linux.IORING_OP_EPOLL_CTL: func(c *offTaskCell) ([][]rawIOUringSQE, error) {
		ep, err := c.newEpoll()
		if err != nil {
			return nil, err
		}
		return one(liburingPrepEpollCtl(ep, c.f.fd, linux.EPOLL_CTL_ADD, c.addr(cellEpEv)))
	},
	linux.IORING_OP_SPLICE: func(c *offTaskCell) ([][]rawIOUringSQE, error) {
		rfd, wfd, err := c.helperPipe()
		if err != nil {
			return nil, err
		}
		return [][]rawIOUringSQE{
			{liburingPrepSplice(c.f.fd, -1, wfd, -1, 64, 0)},
			{liburingPrepSplice(rfd, -1, c.f.fd, -1, 64, 0)},
		}, nil
	},
	linux.IORING_OP_PROVIDE_BUFFERS: func(c *offTaskCell) ([][]rawIOUringSQE, error) {
		return one(liburingPrepProvideBuffers(c.addr(cellPbuf), 64, 1, c.cellGroup(), 0))
	},
	linux.IORING_OP_REMOVE_BUFFERS: func(c *offTaskCell) ([][]rawIOUringSQE, error) {
		// Provide the buffer that the cell removes, so the result does
		// not depend on another cell.
		group := c.cellGroup()
		provide := liburingPrepProvideBuffers(c.addr(cellPbuf), 64, 1, group, 0)
		provide.flags |= linux.IOSQE_IO_LINK
		return [][]rawIOUringSQE{{provide, liburingPrepRemoveBuffers(1, group)}}, nil
	},
	linux.IORING_OP_TEE: func(c *offTaskCell) ([][]rawIOUringSQE, error) {
		rfd, wfd, err := c.helperPipe()
		if err != nil {
			return nil, err
		}
		return [][]rawIOUringSQE{
			{liburingPrepTee(c.f.fd, wfd, 64, 0)},
			{liburingPrepTee(rfd, c.f.fd, 64, 0)},
		}, nil
	},
	linux.IORING_OP_SHUTDOWN: func(c *offTaskCell) ([][]rawIOUringSQE, error) {
		return one(liburingPrepShutdown(c.f.fd, linux.SHUT_RDWR))
	},
	linux.IORING_OP_RENAMEAT: func(c *offTaskCell) ([][]rawIOUringSQE, error) {
		return one(liburingPrepRenameat(c.f.fd, c.destructivePath(), c.f.fd, c.addr(cellPath2), 0))
	},
	linux.IORING_OP_UNLINKAT: func(c *offTaskCell) ([][]rawIOUringSQE, error) {
		return one(liburingPrepUnlinkat(c.f.fd, c.destructivePath(), 0))
	},
	linux.IORING_OP_MKDIRAT: func(c *offTaskCell) ([][]rawIOUringSQE, error) {
		return one(liburingPrepMkdirat(c.f.fd, c.addr(cellPath2), 0o755))
	},
	linux.IORING_OP_SYMLINKAT: func(c *offTaskCell) ([][]rawIOUringSQE, error) {
		return one(liburingPrepSymlinkat(c.addr(cellPath), c.f.fd, c.addr(cellPath2)))
	},
	linux.IORING_OP_LINKAT: func(c *offTaskCell) ([][]rawIOUringSQE, error) {
		return [][]rawIOUringSQE{
			{liburingPrepLinkat(c.f.fd, c.addr(cellPath), c.f.fd, c.addr(cellPath2), 0)},
			{liburingPrepLinkat(c.f.fd, c.addr(cellEmpty), c.f.fd, c.addr(cellPath2), linux.AT_EMPTY_PATH)},
		}, nil
	},
	linux.IORING_OP_MSG_RING: func(c *offTaskCell) ([][]rawIOUringSQE, error) {
		return one(liburingPrepMsgRing(c.f.fd, 0, 0x77, 0))
	},
	linux.IORING_OP_FSETXATTR: func(c *offTaskCell) ([][]rawIOUringSQE, error) {
		return one(liburingPrepFsetxattr(c.f.fd, c.addr(cellXName), c.addr(cellXVal), 0, 4))
	},
	linux.IORING_OP_SETXATTR: func(c *offTaskCell) ([][]rawIOUringSQE, error) {
		return one(liburingPrepSetxattr(c.addr(cellXName), c.addr(cellXVal), c.xattrPath(), 0, 4))
	},
	linux.IORING_OP_FGETXATTR: func(c *offTaskCell) ([][]rawIOUringSQE, error) {
		return one(liburingPrepFgetxattr(c.f.fd, c.addr(cellXName), c.addr(cellXVal), 64))
	},
	linux.IORING_OP_GETXATTR: func(c *offTaskCell) ([][]rawIOUringSQE, error) {
		return one(liburingPrepGetxattr(c.addr(cellXName), c.addr(cellXVal), c.xattrPath(), 64))
	},
	linux.IORING_OP_SOCKET: func(c *offTaskCell) ([][]rawIOUringSQE, error) {
		triple := [3]int32{linux.AF_UNIX, int32(linux.SOCK_STREAM), 0}
		if c.f.socket != nil {
			triple = *c.f.socket
		}
		return one(liburingPrepSocket(triple[0], triple[1], triple[2], 0))
	},
	linux.IORING_OP_SEND_ZC: func(c *offTaskCell) ([][]rawIOUringSQE, error) {
		return one(liburingPrepSendZC(c.f.fd, c.addr(cellData), uint32(len(offTaskWriteData)), linux.MSG_NOSIGNAL, 0))
	},
	linux.IORING_OP_SENDMSG_ZC: func(c *offTaskCell) ([][]rawIOUringSQE, error) {
		return one(liburingPrepSendMsgZC(c.f.fd, c.addr(cellMsg), linux.MSG_NOSIGNAL))
	},
	linux.IORING_OP_READ_MULTISHOT: func(c *offTaskCell) ([][]rawIOUringSQE, error) {
		return one(liburingPrepReadMultishot(c.f.fd, 0, 0, c.pbufGroup()))
	},
	linux.IORING_OP_WAITID: func(c *offTaskCell) ([][]rawIOUringSQE, error) {
		return one(liburingPrepWaitid(linux.P_ALL, 0, c.addr(cellInfo), linux.WEXITED, 0))
	},
	linux.IORING_OP_FUTEX_WAIT: func(c *offTaskCell) ([][]rawIOUringSQE, error) {
		return one(liburingPrepFutexWait(c.addr(cellFutex), 0, linux.FUTEX_BITSET_MATCH_ANY, linux.FUTEX2_SIZE_U32, 0))
	},
	linux.IORING_OP_FUTEX_WAKE: func(c *offTaskCell) ([][]rawIOUringSQE, error) {
		return one(liburingPrepFutexWake(c.addr(cellFutex), 1, linux.FUTEX_BITSET_MATCH_ANY, linux.FUTEX2_SIZE_U32, 0))
	},
	linux.IORING_OP_FUTEX_WAITV: func(c *offTaskCell) ([][]rawIOUringSQE, error) {
		return one(liburingPrepFutexWaitv(c.addr(cellWaitv), 1, 0))
	},
	linux.IORING_OP_FIXED_FD_INSTALL: func(c *offTaskCell) ([][]rawIOUringSQE, error) {
		slot := uint32(offTaskFixedInstall + c.idx)
		// runBatch clears the slot. The file kind alone decides both
		// results. Linux refuses some files in a fixed table with EBADF,
		// so the slot stays empty and the opcode fails with EBADF.
		// Any other file must fill the slot, and the opcode installs it as
		// a new descriptor.
		c.env.fixedSlots[slot] = true
		err := c.env.updateFixedFiles(c.task, slot, []int32{c.f.fd})
		refused := c.refusesFixedSlot()
		if refused != linuxerr.Equals(linuxerr.EBADF, err) || (err != nil && !refused) {
			return nil, fmt.Errorf("install fd %d in fixed slot %d (want EBADF: %t): %w", c.f.fd, slot, refused, cmp.Or(err, errFixedSlotFilled))
		}
		c.wantNewFD()
		if refused {
			c.wantRes(-int32(linuxerr.EBADF.Errno()))
		}
		// Linux io_install_fixed_fd_prep refuses REQ_F_CREDS before it
		// reads the slot.
		if c.env.mode.personality {
			c.wantRes(-int32(linuxerr.EPERM.Errno()))
		}
		return one(liburingPrepFixedFDInstall(int32(slot), 0))
	},
	linux.IORING_OP_FTRUNCATE: func(c *offTaskCell) ([][]rawIOUringSQE, error) {
		return one(liburingPrepFtruncate(c.f.fd, 0))
	},
	linux.IORING_OP_BIND: func(c *offTaskCell) ([][]rawIOUringSQE, error) {
		return one(liburingPrepBind(c.f.fd, c.addr(cellAddr), uint64(len(c.sockaddr()))))
	},
	linux.IORING_OP_LISTEN: func(c *offTaskCell) ([][]rawIOUringSQE, error) { return one(liburingPrepListen(c.f.fd, 1)) },
	linux.IORING_OP_EPOLL_WAIT: func(c *offTaskCell) ([][]rawIOUringSQE, error) {
		return one(liburingPrepEpollWait(c.f.fd, c.addr(cellEvents), 1, 0))
	},
	linux.IORING_OP_READV_FIXED: func(c *offTaskCell) ([][]rawIOUringSQE, error) {
		return one(liburingPrepReadvFixed(c.f.fd, c.addr(cellIov), 1, ^uint64(0), 0))
	},
	linux.IORING_OP_WRITEV_FIXED: func(c *offTaskCell) ([][]rawIOUringSQE, error) {
		return one(liburingPrepWritevFixed(c.f.fd, c.addr(cellIov), 1, ^uint64(0), 0))
	},
	linux.IORING_OP_PIPE: func(c *offTaskCell) ([][]rawIOUringSQE, error) {
		return one(liburingPrepPipe(c.addr(cellFds), 0))
	},
}

func (c *offTaskCell) xattrPath() hostarch.Addr {
	if c.f.absPath != "" {
		return c.addr(cellAbsPath)
	}
	return c.addr(cellPath)
}

// sockaddr returns the address that BIND and CONNECT use. A kind without a
// socket address uses an abstract AF_UNIX name.
func (c *offTaskCell) sockaddr() []byte {
	if c.f.sockaddr != nil {
		return c.f.sockaddr
	}
	return netUnixAddr(fmt.Sprintf("gvx-matrix-%d-%d", c.env.batch, c.idx))
}

func (c *offTaskCell) newEpoll() (int32, error) {
	fd, _, err := EpollCreate1(c.task, 0, arch.SyscallArguments{{Value: 0}})
	return int32(fd), err
}

// fill writes the cell's argument structures. The buffers from cellStatx on
// hold only output.
func (c *offTaskCell) fill() error {
	page := c.env.page[:]
	clear(page)
	copy(page[cellData:], offTaskWriteData)
	le := hostarch.ByteOrder
	// iovecs: {data, 64}, {data+64, 64}.
	le.PutUint64(page[cellIov:], c.u64(cellData))
	le.PutUint64(page[cellIov+8:], 64)
	le.PutUint64(page[cellIov+16:], c.u64(cellData+64))
	le.PutUint64(page[cellIov+24:], 64)
	rel := c.f.relPath
	if rel == "" {
		rel = "x"
	}
	copy(page[cellPath:cellPath2-1], rel)
	copy(page[cellPath2:cellEmpty-1], fmt.Sprintf("mxn-%d-%d", c.env.batch, c.idx))
	ts := linux.Timespec{Nsec: int64(time.Millisecond)}
	ts.MarshalBytes(page[cellTS:])
	// msghdr: name=0, namelen=0, iov=cellIov, iovlen=1, control=0.
	le.PutUint64(page[cellMsg+16:], c.u64(cellIov))
	le.PutUint64(page[cellMsg+24:], 1)
	sa := c.sockaddr()
	copy(page[cellAddr:cellAddrLen], sa)
	le.PutUint32(page[cellAddrLen:], 128)
	le.PutUint32(page[cellEpEv:], linux.EPOLLIN)
	// futex_waitv: val=0 (the word holds 0), uaddr=cellFutex, flags=FUTEX2_SIZE_U32.
	le.PutUint64(page[cellWaitv+8:], c.u64(cellFutex))
	le.PutUint32(page[cellWaitv+16:], linux.FUTEX2_SIZE_U32)
	// open_how: flags=O_RDONLY, mode=0, resolve=0.
	copy(page[cellXName:], fmt.Sprintf("user.gvx-%d-%d\x00", c.env.batch, c.idx))
	copy(page[cellXVal:], "val\x00")
	le.PutUint32(page[cellFds:], uint32(c.f.fd))
	if c.f.absPath != "" {
		copy(page[cellAbsPath:cellStatx-1], c.f.absPath)
	}
	_, err := c.task.CopyOutBytes(c.base, page)
	return err
}

// refusesFixedSlot reports whether Linux refuses the cell's file in a fixed
// table: fget returns no O_PATH file, and io_uring_fops excludes a ring.
func (c *offTaskCell) refusesFixedSlot() bool {
	f := c.task.GetFile(c.f.fd)
	if f == nil {
		return false
	}
	defer f.DecRef(c.task)
	_, ring := iouring.FromFile(f)
	return ring || f.StatusFlags()&linux.O_PATH != 0
}

// offTaskOpNames names opcodes in failure messages.
var offTaskOpNames = map[uint8]string{
	linux.IORING_OP_NOP: "NOP", linux.IORING_OP_READV: "READV", linux.IORING_OP_WRITEV: "WRITEV",
	linux.IORING_OP_FSYNC: "FSYNC", linux.IORING_OP_READ_FIXED: "READ_FIXED", linux.IORING_OP_WRITE_FIXED: "WRITE_FIXED",
	linux.IORING_OP_POLL_ADD: "POLL_ADD", linux.IORING_OP_POLL_REMOVE: "POLL_REMOVE", linux.IORING_OP_SYNC_FILE_RANGE: "SYNC_FILE_RANGE",
	linux.IORING_OP_SENDMSG: "SENDMSG", linux.IORING_OP_RECVMSG: "RECVMSG", linux.IORING_OP_TIMEOUT: "TIMEOUT",
	linux.IORING_OP_TIMEOUT_REMOVE: "TIMEOUT_REMOVE", linux.IORING_OP_ACCEPT: "ACCEPT", linux.IORING_OP_ASYNC_CANCEL: "ASYNC_CANCEL",
	linux.IORING_OP_LINK_TIMEOUT: "LINK_TIMEOUT", linux.IORING_OP_CONNECT: "CONNECT", linux.IORING_OP_FALLOCATE: "FALLOCATE",
	linux.IORING_OP_OPENAT: "OPENAT", linux.IORING_OP_CLOSE: "CLOSE", linux.IORING_OP_FILES_UPDATE: "FILES_UPDATE",
	linux.IORING_OP_STATX: "STATX", linux.IORING_OP_READ: "READ", linux.IORING_OP_WRITE: "WRITE",
	linux.IORING_OP_FADVISE: "FADVISE", linux.IORING_OP_MADVISE: "MADVISE", linux.IORING_OP_SEND: "SEND",
	linux.IORING_OP_RECV: "RECV", linux.IORING_OP_OPENAT2: "OPENAT2", linux.IORING_OP_EPOLL_CTL: "EPOLL_CTL",
	linux.IORING_OP_SPLICE: "SPLICE", linux.IORING_OP_PROVIDE_BUFFERS: "PROVIDE_BUFFERS", linux.IORING_OP_REMOVE_BUFFERS: "REMOVE_BUFFERS",
	linux.IORING_OP_TEE: "TEE", linux.IORING_OP_SHUTDOWN: "SHUTDOWN", linux.IORING_OP_RENAMEAT: "RENAMEAT",
	linux.IORING_OP_UNLINKAT: "UNLINKAT", linux.IORING_OP_MKDIRAT: "MKDIRAT", linux.IORING_OP_SYMLINKAT: "SYMLINKAT",
	linux.IORING_OP_LINKAT: "LINKAT", linux.IORING_OP_MSG_RING: "MSG_RING", linux.IORING_OP_FSETXATTR: "FSETXATTR",
	linux.IORING_OP_SETXATTR: "SETXATTR", linux.IORING_OP_FGETXATTR: "FGETXATTR", linux.IORING_OP_GETXATTR: "GETXATTR",
	linux.IORING_OP_SOCKET: "SOCKET", linux.IORING_OP_URING_CMD: "URING_CMD", linux.IORING_OP_SEND_ZC: "SEND_ZC",
	linux.IORING_OP_SENDMSG_ZC: "SENDMSG_ZC", linux.IORING_OP_READ_MULTISHOT: "READ_MULTISHOT", linux.IORING_OP_WAITID: "WAITID",
	linux.IORING_OP_FUTEX_WAIT: "FUTEX_WAIT", linux.IORING_OP_FUTEX_WAKE: "FUTEX_WAKE", linux.IORING_OP_FUTEX_WAITV: "FUTEX_WAITV",
	linux.IORING_OP_FIXED_FD_INSTALL: "FIXED_FD_INSTALL", linux.IORING_OP_FTRUNCATE: "FTRUNCATE", linux.IORING_OP_BIND: "BIND",
	linux.IORING_OP_LISTEN: "LISTEN", linux.IORING_OP_RECV_ZC: "RECV_ZC", linux.IORING_OP_EPOLL_WAIT: "EPOLL_WAIT",
	linux.IORING_OP_READV_FIXED: "READV_FIXED", linux.IORING_OP_WRITEV_FIXED: "WRITEV_FIXED", linux.IORING_OP_PIPE: "PIPE",
}

func offTaskOpName(op uint8) string {
	if n, ok := offTaskOpNames[op]; ok {
		return n
	}
	return fmt.Sprintf("OP_%d", op)
}
