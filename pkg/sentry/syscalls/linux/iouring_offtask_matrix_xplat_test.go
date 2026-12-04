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

// This file holds the off-task execution matrix. It runs every opcode that
// the engine registers against every file kind that the test sandbox can
// produce, in every execution mode, and requires that each SQE completes
// exactly once with a non-negative result or a Linux errno. A Sentry panic
// kills the test binary, and a request that ignores cancellation fails the
// test after a bound. See docs/components/io-uring.md, Section 12.5.

import (
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"testing"
	"time"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/sentry/arch"
	"z.gfire.dev/gvx/pkg/sentry/iouring"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
)

// offTaskMode is one execution axis value of the matrix.
type offTaskMode struct {
	name string
	// sqpoll creates the ring with IORING_SETUP_SQPOLL.
	sqpoll bool
	// sqeFlags are added to every SQE of a cell.
	sqeFlags uint8
	// link puts a NOP with IOSQE_IO_LINK before every cell, so that the
	// cell runs as a linked successor.
	link bool
	// personality sets a registered personality on every SQE of a cell.
	personality bool
}

// offTaskModes lists the execution modes. "inline" is the on-task control.
var offTaskModes = []offTaskMode{
	{name: "inline"},
	{name: "async", sqeFlags: linux.IOSQE_ASYNC},
	{name: "sqpoll", sqpoll: true},
	{name: "sqpoll-async", sqpoll: true, sqeFlags: linux.IOSQE_ASYNC},
	{name: "link-async", link: true, sqeFlags: linux.IOSQE_ASYNC},
	{name: "sqpoll-link", sqpoll: true, link: true},
	{name: "personality-async", personality: true, sqeFlags: linux.IOSQE_ASYNC},
}

// Matrix bounds. A cell that has not completed after offTaskQuiet without
// progress is cancelled. Every request must complete within offTaskCancelBound
// after IORING_OP_ASYNC_CANCEL with IORING_ASYNC_CANCEL_ALL.
const (
	offTaskQuiet        = 5 * time.Millisecond
	offTaskBatchBound   = 3 * time.Second
	offTaskCancelBound  = 5 * time.Second
	offTaskMaxChains    = 160
	offTaskSQEntries    = 1024
	offTaskCQEntries    = 4096
	offTaskFixedFiles   = 1024
	offTaskFixedInstall = 512 // First fixed slot that FIXED_FD_INSTALL uses.
	// Each cell owns two buffer groups, so no cell consumes the input of
	// another: offTaskPbufGroup+idx holds offTaskPbufPerCell buffers for
	// READ_MULTISHOT and BUFFER_SELECT, and offTaskCellGroup+idx serves the
	// PROVIDE_BUFFERS and REMOVE_BUFFERS cells.
	offTaskPbufGroup   = 1000
	offTaskPbufPerCell = 4
	offTaskPbufSize    = 64
	offTaskCellGroup   = 2000
	offTaskCancelUD    = 0xC0FFEE00
	offTaskSetupUD     = 0xB0FF0000 // Setup SQEs use offTaskSetupUD+i.
	// offTaskUDBase marks a cell SQE. Bits 24 to 39 hold the batch, bits 8
	// to 23 the chain, and bits 0 to 7 the SQE index.
	offTaskUDBase        = uint64(1) << 40
	offTaskMissingUD     = 0xDEAD0000
	offTaskMaxLinuxErrno = 133 // EHWPOISON, the largest errno that Linux returns to user space.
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

// matrixFile is one instance of a file kind, installed in the task's
// descriptor table.
type matrixFile struct {
	fd int32
	// relPath is a child of fd for path opcodes when fd is a directory.
	relPath string
	// mutableChild allows UNLINKAT and RENAMEAT on relPath. Set it only for
	// directories that the instance owns.
	mutableChild bool
	// absPath is an absolute path of the file for GETXATTR and SETXATTR.
	absPath string
	// sockaddr is an address of the socket's family for BIND and CONNECT.
	sockaddr []byte
	// socket is the (family, type, protocol) of a socket kind for
	// IORING_OP_SOCKET.
	socket *[3]int32
}

// offTaskKind produces instances of one file kind.
type offTaskKind struct {
	name string
	open func(e *offTaskEnv, task *kernel.Task) (matrixFile, error)
}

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
func (c *offTaskCell) pbufGroup() uint16 { return uint16(offTaskPbufGroup + c.idx) }

// cellGroup returns the cell's buffer group for PROVIDE_BUFFERS and
// REMOVE_BUFFERS.
func (c *offTaskCell) cellGroup() uint16 { return uint16(offTaskCellGroup + c.idx) }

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
	rfd, wfd, err = makeFileOpsPipeFDs(c.task, c.env.argPage, 0)
	if err != nil {
		return -1, -1, err
	}
	f := c.task.GetFile(wfd)
	if f == nil {
		return -1, -1, linuxerr.EBADF
	}
	defer f.DecRef(c.task)
	if _, err := f.Write(c.task, writeBytesIOSeq("matrix"), vfsWriteOpts()); err != nil {
		return -1, -1, err
	}
	return rfd, wfd, nil
}

// offTaskOpBuilder returns one or more SQE chains for a cell. The harness
// assigns user data, mode flags, and links between SQEs of one chain must be
// set by the builder.
type offTaskOpBuilder func(c *offTaskCell) ([][]rawIOUringSQE, error)

func one(s rawIOUringSQE) ([][]rawIOUringSQE, error) { return [][]rawIOUringSQE{{s}}, nil }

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
		return one(liburingPrepAccept(c.f.fd, c.addr(cellAddr), c.addr(cellAddrLen), 0))
	},
	linux.IORING_OP_ASYNC_CANCEL: func(c *offTaskCell) ([][]rawIOUringSQE, error) {
		byFD := liburingPrepCancel64(0, linux.IORING_ASYNC_CANCEL_FD)
		byFD.fd = c.f.fd
		return [][]rawIOUringSQE{{liburingPrepCancel64(offTaskMissingUD, 0)}, {byFD}}, nil
	},
	linux.IORING_OP_LINK_TIMEOUT: func(c *offTaskCell) ([][]rawIOUringSQE, error) {
		head := liburingPrepPollAdd(c.f.fd, linux.POLLIN)
		head.flags |= linux.IOSQE_IO_LINK
		return [][]rawIOUringSQE{{head, liburingPrepLinkTimeout(c.addr(cellTS), 0)}}, nil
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
		sel := liburingPrepRecv(c.f.fd, 0, 0, 0)
		sel.flags |= linux.IOSQE_BUFFER_SELECT
		sel.bufIndex = c.pbufGroup()
		return [][]rawIOUringSQE{{liburingPrepRecv(c.f.fd, c.addr(cellData), 64, 0)}, {sel}}, nil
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
		provide := liburingPrepProvideBuffers(c.addr(cellPbuf), 64, 1, c.cellGroup(), 0)
		provide.flags |= linux.IOSQE_IO_LINK
		return [][]rawIOUringSQE{{provide, liburingPrepRemoveBuffers(1, c.cellGroup())}}, nil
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
		// runKind cleared the slot. The file kind alone decides both
		// results. Linux refuses an io_uring file in a fixed table with
		// EBADF, so the slot stays empty and the opcode fails with EBADF.
		// Any other file must fill the slot, and the opcode installs it as
		// a new descriptor.
		err := c.env.updateFixedFiles(c.task, slot, []int32{c.f.fd})
		if c.isRing() {
			if !linuxerr.Equals(linuxerr.EBADF, err) {
				return nil, fmt.Errorf("install ring fd %d in fixed slot %d: got %v, want EBADF", c.f.fd, slot, err)
			}
			c.wantRes(-int32(linuxerr.EBADF.Errno()))
		} else {
			if err != nil {
				return nil, fmt.Errorf("install fd %d in fixed slot %d: %w", c.f.fd, slot, err)
			}
			c.wantNewFD()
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
	return unixAbstractAddr(fmt.Sprintf("gvx-matrix-%d-%d", c.env.batch, c.idx))
}

func (c *offTaskCell) newEpoll() (int32, error) {
	fd, _, err := EpollCreate1(c.task, 0, arch.SyscallArguments{{Value: 0}})
	return int32(fd), err
}

// fill writes the cell's argument structures.
func (c *offTaskCell) fill() error {
	page := make([]byte, cellSize)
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
	// futex_waitv: val=1 (the word holds 0), uaddr=cellFutex, flags=FUTEX2_SIZE_U32.
	le.PutUint64(page[cellWaitv:], 1)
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

// offTaskEnv is one booted kernel, one ring, and one execution mode.
type offTaskEnv struct {
	t    *testing.T
	h    *ioUringTaskHarness
	mode offTaskMode

	ringFD    int32
	params    linux.IOUringParams
	ringsAddr hostarch.Addr
	sqesAddr  hostarch.Addr
	sqTail    uint32
	cqHead    uint32

	slab     hostarch.Addr // offTaskMaxChains pages, registered as fixed buffer 0.
	pbufArea hostarch.Addr // offTaskPbufPerCell buffers of offTaskPbufSize bytes per cell.
	argPage  hostarch.Addr // Scratch page for setup syscalls.

	personality uint16
	keep        map[int32]bool // Descriptors that survive batch cleanup.
	batch       int
	uniq        int
	slots       map[string]int
	ops         []uint8
	stats       offTaskStats
	// dump collects "kind, chain, SQE, result" lines when
	// GVX_IOURING_MATRIX_DUMP names a directory.
	dump *strings.Builder
}

type offTaskStats struct {
	cells   int
	sqes    int
	errnos  map[string]int
	timeout int // Cells that needed cancellation.
}

// newOffTaskEnv boots a kernel with networking and the matrix filesystems,
// creates the ring for mode, and registers its resources.
func newOffTaskEnv(t *testing.T, mode offTaskMode) *offTaskEnv {
	t.Helper()
	h := bootIOUringTestTask(t, "iouring-offtask-"+mode.name, withIOUringTestNetwork(t))
	e := &offTaskEnv{t: t, h: h, mode: mode, keep: map[int32]bool{}, slots: map[string]int{}}
	e.stats.errnos = map[string]int{}
	h.run(t, func(task *kernel.Task) error {
		if err := ignoreMatrixSignals(task, h.scratch); err != nil {
			return err
		}
		if err := setupOffTaskFilesystems(h, task); err != nil {
			return err
		}
		var err error
		if e.argPage, err = mmapTaskAnonPages(task, 1); err != nil {
			return err
		}
		if e.slab, err = mmapTaskAnonPages(task, offTaskMaxChains); err != nil {
			return err
		}
		if e.pbufArea, err = mmapTaskAnonPages(task, uint64(offTaskMaxChains*offTaskPbufPerCell*offTaskPbufSize)/uint64(hostarch.PageSize)+1); err != nil {
			return err
		}
		flags := uint32(linux.IORING_SETUP_NO_SQARRAY | linux.IORING_SETUP_SUBMIT_ALL | linux.IORING_SETUP_CQSIZE)
		if mode.sqpoll {
			e.ringFD, e.params, e.ringsAddr, e.sqesAddr, err = setupSQPollRingForTask(task, e.argPage, offTaskSQEntries, linux.IOUringParams{
				Flags:        flags | linux.IORING_SETUP_SQPOLL,
				CqEntries:    offTaskCQEntries,
				SqThreadIdle: 20,
			})
		} else {
			e.ringFD, e.params, e.ringsAddr, e.sqesAddr, err = setupRingForTask(task, e.argPage, offTaskSQEntries, flags, offTaskCQEntries)
		}
		if err != nil {
			return fmt.Errorf("ring setup: %w", err)
		}
		e.keep[e.ringFD] = true
		if err := e.registerResources(task); err != nil {
			return err
		}
		e.ops, err = probeRegisteredOps(task, e.ringFD, e.argPage)
		if err != nil {
			return err
		}
		for _, fd := range task.FDTable().GetFDs(task) {
			e.keep[fd] = true
		}
		return nil
	})
	return e
}

func (e *offTaskEnv) registerResources(task *kernel.Task) error {
	var iov [16]byte
	binary.LittleEndian.PutUint64(iov[0:8], uint64(e.slab))
	binary.LittleEndian.PutUint64(iov[8:16], uint64(offTaskMaxChains*cellSize))
	if _, err := task.CopyOutBytes(e.argPage, iov[:]); err != nil {
		return err
	}
	if _, err := registerIOUringOp(task, e.ringFD, linux.IORING_REGISTER_BUFFERS, e.argPage, 1); err != nil {
		return fmt.Errorf("REGISTER_BUFFERS: %w", err)
	}
	if err := registerSparseFiles(task, e.ringFD, e.argPage, offTaskFixedFiles); err != nil {
		return fmt.Errorf("REGISTER_FILES2: %w", err)
	}
	if e.mode.personality {
		id, err := registerIOUringOp(task, e.ringFD, linux.IORING_REGISTER_PERSONALITY, 0, 0)
		if err != nil {
			return fmt.Errorf("REGISTER_PERSONALITY: %w", err)
		}
		e.personality = uint16(id)
	}
	return nil
}

// updateFixedFiles sets the fixed slots from slot on to fds. A descriptor of
// -1 clears its slot.
func (e *offTaskEnv) updateFixedFiles(task *kernel.Task, slot uint32, fds []int32) error {
	fdsAddr := e.argPage + 256
	raw := make([]byte, 4*len(fds))
	for i, fd := range fds {
		hostarch.ByteOrder.PutUint32(raw[4*i:], uint32(fd))
	}
	if _, err := task.CopyOutBytes(fdsAddr, raw); err != nil {
		return err
	}
	upd := linux.IOUringFilesUpdate{Offset: slot, Fds: uint64(fdsAddr)}
	buf := make([]byte, upd.SizeBytes())
	upd.MarshalBytes(buf)
	if _, err := task.CopyOutBytes(e.argPage, buf); err != nil {
		return err
	}
	n, err := registerIOUringOp(task, e.ringFD, linux.IORING_REGISTER_FILES_UPDATE, e.argPage, uint32(len(fds)))
	if err == nil && int(n) != len(fds) {
		err = fmt.Errorf("FILES_UPDATE updated %d of %d slots", n, len(fds))
	}
	return err
}

// clearFixedSlots empties the fixed slots that cells use, so no cell sees a
// file that an earlier batch left there.
func (e *offTaskEnv) clearFixedSlots(task *kernel.Task) error {
	empty := make([]int32, offTaskMaxChains)
	for i := range empty {
		empty[i] = -1
	}
	for _, base := range []uint32{0, offTaskFixedInstall} {
		if err := e.updateFixedFiles(task, base, empty); err != nil {
			return fmt.Errorf("clear fixed slots from %d: %w", base, err)
		}
	}
	return nil
}

// isRing reports whether the cell's file is an io_uring instance.
func (c *offTaskCell) isRing() bool {
	f := c.task.GetFile(c.f.fd)
	if f == nil {
		return false
	}
	defer f.DecRef(c.task)
	_, ok := iouring.FromFile(f)
	return ok
}

// probeRegisteredOps reads IORING_REGISTER_PROBE, which reports the engine's
// opcode registration table.
func probeRegisteredOps(task *kernel.Task, ringFD int32, scratch hostarch.Addr) ([]uint8, error) {
	var hdr linux.IOUringProbeHeader
	var op linux.IOUringProbeOp
	n := 256
	size := hdr.SizeBytes() + n*op.SizeBytes()
	addr, err := mmapTaskAnonPages(task, uint64(size)/uint64(hostarch.PageSize)+1)
	if err != nil {
		return nil, err
	}
	if _, err := registerIOUringOp(task, ringFD, linux.IORING_REGISTER_PROBE, addr, uint32(n)); err != nil {
		return nil, fmt.Errorf("REGISTER_PROBE: %w", err)
	}
	buf := make([]byte, size)
	if _, err := task.CopyInBytes(addr, buf); err != nil {
		return nil, err
	}
	hdr.UnmarshalBytes(buf)
	var ops []uint8
	rest := buf[hdr.SizeBytes():]
	for i := 0; i < int(hdr.OpsLen); i++ {
		op.UnmarshalBytes(rest[i*op.SizeBytes():])
		if op.Flags&linux.IO_URING_OP_SUPPORTED != 0 {
			ops = append(ops, op.Op)
		}
	}
	return ops, nil
}

// ignoreMatrixSignals sets SIG_IGN for signals that cells can raise against
// the task (SIGPIPE from broken streams, terminal job control, file size).
func ignoreMatrixSignals(task *kernel.Task, scratch hostarch.Addr) error {
	act := linux.SigAction{Handler: linux.SIG_IGN}
	buf := make([]byte, act.SizeBytes())
	act.MarshalBytes(buf)
	if _, err := task.CopyOutBytes(scratch, buf); err != nil {
		return err
	}
	for _, sig := range []linux.Signal{linux.SIGPIPE, linux.SIGTTOU, linux.SIGTTIN, linux.SIGXFSZ, linux.SIGIO} {
		if _, _, err := RtSigaction(task, 0, arch.SyscallArguments{
			{Value: uintptr(sig)}, {Value: uintptr(scratch)}, {Value: 0}, {Value: linux.SignalSetSize},
		}); err != nil {
			return fmt.Errorf("rt_sigaction(%d): %w", sig, err)
		}
	}
	return nil
}

// offTaskChain is one submitted SQE chain and its completion record.
type offTaskChain struct {
	label string
	sqes  []rawIOUringSQE
	want  func(res int32) error // Checks the last SQE's result, if set.
	// done counts terminal CQEs per SQE index.
	done []int
	res  []int32
}

// cqeStatus classifies a CQE result.
func checkCQEResult(res int32) error {
	// Compare without negating res, which overflows for math.MinInt32.
	if res < -offTaskMaxLinuxErrno {
		return fmt.Errorf("res %d is not a Linux errno (kernel-internal or invalid)", res)
	}
	return nil
}

// runKind runs one batch: one fresh instance of kind per chain, every opcode.
func (e *offTaskEnv) runKind(t *testing.T, kind offTaskKind) {
	t.Helper()
	e.h.run(t, func(task *kernel.Task) error {
		e.batch++
		defer e.cleanupFDs(task)
		if err := e.clearFixedSlots(task); err != nil {
			return err
		}
		if err := e.provideBuffers(task); err != nil {
			return err
		}
		var chains []*offTaskChain
		for _, op := range e.ops {
			b, ok := offTaskBuilders[op]
			if !ok {
				return fmt.Errorf("opcode %d has no builder", op)
			}
			// Build each variant with its own instance.
			for v := 0; ; v++ {
				idx := len(chains)
				if idx >= offTaskMaxChains {
					return fmt.Errorf("batch needs more than %d chains", offTaskMaxChains)
				}
				f, err := kind.open(e, task)
				if err != nil {
					return fmt.Errorf("open %s: %w", kind.name, err)
				}
				c := &offTaskCell{env: e, task: task, idx: idx, base: e.slab + hostarch.Addr(idx*cellSize), f: f}
				if err := c.fill(); err != nil {
					return err
				}
				variants, err := b(c)
				if err != nil {
					return fmt.Errorf("build op %d: %w", op, err)
				}
				if v >= len(variants) {
					break
				}
				chains = append(chains, &offTaskChain{
					label: fmt.Sprintf("op=%d/%s v%d", op, offTaskOpName(op), v),
					sqes:  e.applyMode(variants[v]),
					want:  c.want,
				})
				if v == len(variants)-1 {
					break
				}
			}
		}
		return e.submitAndCheck(task, kind.name, chains)
	})
}

// applyMode adds the mode's flags, personality, and link head to a chain.
func (e *offTaskEnv) applyMode(chain []rawIOUringSQE) []rawIOUringSQE {
	out := make([]rawIOUringSQE, 0, len(chain)+1)
	if e.mode.link {
		head := liburingPrepNOP()
		head.flags = linux.IOSQE_IO_LINK | e.mode.sqeFlags
		out = append(out, head)
	}
	for _, s := range chain {
		s.flags |= e.mode.sqeFlags
		if e.mode.personality {
			s.personality = e.personality
		}
		out = append(out, s)
	}
	return out
}

func (e *offTaskEnv) provideBuffers(task *kernel.Task) error {
	// For each cell, empty both of its groups and refill the
	// BUFFER_SELECT group. A hard link keeps the refill after the ENOENT
	// of an empty group.
	var sqes []rawIOUringSQE
	for idx := 0; idx < offTaskMaxChains; idx++ {
		g := uint16(offTaskPbufGroup + idx)
		drop := liburingPrepRemoveBuffers(1<<16-1, g)
		drop.flags = linux.IOSQE_IO_HARDLINK
		area := e.pbufArea + hostarch.Addr(idx*offTaskPbufPerCell*offTaskPbufSize)
		sqes = append(sqes, drop,
			liburingPrepProvideBuffers(area, offTaskPbufSize, offTaskPbufPerCell, g, 0),
			liburingPrepRemoveBuffers(1<<16-1, uint16(offTaskCellGroup+idx)))
	}
	res, err := e.submitSetup(task, sqes)
	if err != nil {
		return err
	}
	enoent := -int32(linuxerr.ENOENT.Errno())
	for i, r := range res {
		if r < 0 && (sqes[i].opcode != linux.IORING_OP_REMOVE_BUFFERS || r != enoent) {
			return fmt.Errorf("setup SQE %d (opcode %d): errno %d", i, sqes[i].opcode, -r)
		}
	}
	return nil
}

// setupResults records the terminal CQE of each setup SQE by index.
type setupResults struct {
	res  []int32
	seen []bool
	done int
}

func newSetupResults(n int) *setupResults {
	return &setupResults{res: make([]int32, n), seen: make([]bool, n)}
}

// record accepts one CQE. A CQE outside the setup range belongs to no
// request in flight. A setup SQE posts exactly one CQE, without
// IORING_CQE_F_MORE.
func (s *setupResults) record(cqe linux.IOUringCqe) error {
	i := cqe.UserData - offTaskSetupUD
	switch {
	case cqe.UserData < offTaskSetupUD || i >= uint64(len(s.res)):
		return fmt.Errorf("unexpected CQE during setup: user_data=%#x res=%d flags=%#x", cqe.UserData, cqe.Res, cqe.Flags)
	case cqe.Flags&linux.IORING_CQE_F_MORE != 0:
		return fmt.Errorf("setup SQE %d posted a CQE with IORING_CQE_F_MORE: res=%d", i, cqe.Res)
	case s.seen[i]:
		return fmt.Errorf("setup SQE %d completed twice: res %d, then %d", i, s.res[i], cqe.Res)
	}
	s.seen[i] = true
	s.res[i] = cqe.Res
	s.done++
	return nil
}

// complete reports whether every setup SQE has completed.
func (s *setupResults) complete() bool { return s.done == len(s.res) }

// submitSetup submits setup SQEs and returns their results in order.
func (e *offTaskEnv) submitSetup(task *kernel.Task, sqes []rawIOUringSQE) ([]int32, error) {
	for i := range sqes {
		sqes[i].userData = offTaskSetupUD + uint64(i)
	}
	if err := e.push(task, sqes); err != nil {
		return nil, err
	}
	results := newSetupResults(len(sqes))
	deadline := time.Now().Add(offTaskCancelBound)
	for !results.complete() && time.Now().Before(deadline) {
		cqes, err := e.reap(task, offTaskQuiet)
		if err != nil {
			return nil, err
		}
		for _, cqe := range cqes {
			if err := results.record(cqe); err != nil {
				return nil, err
			}
		}
	}
	if !results.complete() {
		return nil, fmt.Errorf("%d of %d setup SQEs did not complete", len(sqes)-results.done, len(sqes))
	}
	return results.res, nil
}

// push writes SQEs to the SQ ring and submits them.
func (e *offTaskEnv) push(task *kernel.Task, sqes []rawIOUringSQE) error {
	for _, s := range sqes {
		slot := e.sqTail & (e.params.SqEntries - 1)
		raw := s.marshal()
		if _, err := task.CopyOutBytes(e.sqesAddr+hostarch.Addr(slot)*64, raw[:]); err != nil {
			return err
		}
		e.sqTail++
	}
	if err := putUserU32(task, e.ringsAddr+hostarch.Addr(e.params.SqOff.Tail), e.sqTail); err != nil {
		return err
	}
	if e.mode.sqpoll {
		_, _, err := ioUringEnterXplat(task, ioUringEnterNo, arch.SyscallArguments{
			{Value: uintptr(e.ringFD)}, {Value: 0}, {Value: 0}, {Value: linux.IORING_ENTER_SQ_WAKEUP},
		})
		return err
	}
	n, _, err := ioUringEnterXplat(task, ioUringEnterNo, arch.SyscallArguments{
		{Value: uintptr(e.ringFD)}, {Value: uintptr(len(sqes))},
	})
	if err != nil {
		return err
	}
	if int(n) != len(sqes) {
		return fmt.Errorf("io_uring_enter submitted %d of %d SQEs", n, len(sqes))
	}
	return nil
}

// reap waits up to d for at least one CQE and returns all available CQEs.
func (e *offTaskEnv) reap(task *kernel.Task, d time.Duration) ([]linux.IOUringCqe, error) {
	if _, err := ioUringEnterBounded(task, e.ringFD, 0, 1, 0, d); err != nil &&
		!errors.Is(err, linuxerr.ETIME) && !errors.Is(err, linuxerr.EINTR) && !linuxerr.IsRestartError(err) {
		return nil, err
	}
	tail, err := e.cqTail(task)
	if err != nil {
		return nil, err
	}
	var out []linux.IOUringCqe
	for e.cqHead != tail {
		cqe, err := getUserCQE(task, e.ringsAddr, e.params, e.cqHead)
		if err != nil {
			return nil, err
		}
		out = append(out, cqe)
		e.cqHead++
	}
	if err := putUserU32(task, e.ringsAddr+hostarch.Addr(e.params.CqOff.Head), e.cqHead); err != nil {
		return nil, err
	}
	return out, nil
}

func (e *offTaskEnv) cqTail(task *kernel.Task) (uint32, error) {
	var buf [4]byte
	if _, err := task.CopyInBytes(e.ringsAddr+hostarch.Addr(e.params.CqOff.Tail), buf[:]); err != nil {
		return 0, err
	}
	return hostarch.ByteOrder.Uint32(buf[:]), nil
}

func offTaskUD(batch, chain, sqe int) uint64 {
	return offTaskUDBase | uint64(batch&0xffff)<<24 | uint64(chain)<<8 | uint64(sqe)
}

// offTaskDeterministicOps never wait for an event, so a cell of one of them
// must complete before the batch is cancelled.
var offTaskDeterministicOps = map[uint8]bool{
	linux.IORING_OP_NOP: true, linux.IORING_OP_FILES_UPDATE: true, linux.IORING_OP_PROVIDE_BUFFERS: true,
	linux.IORING_OP_REMOVE_BUFFERS: true, linux.IORING_OP_FIXED_FD_INSTALL: true, linux.IORING_OP_CLOSE: true,
	linux.IORING_OP_FADVISE: true, linux.IORING_OP_MADVISE: true, linux.IORING_OP_ASYNC_CANCEL: true,
	linux.IORING_OP_POLL_REMOVE: true, linux.IORING_OP_TIMEOUT_REMOVE: true, linux.IORING_OP_FUTEX_WAKE: true,
	linux.IORING_OP_EPOLL_CTL: true, linux.IORING_OP_SOCKET: true, linux.IORING_OP_PIPE: true,
}

// submitAndCheck submits chains, waits for quiescence, cancels what is left,
// and checks every completion.
func (e *offTaskEnv) submitAndCheck(task *kernel.Task, kindName string, chains []*offTaskChain) error {
	var all []rawIOUringSQE
	for ci, ch := range chains {
		ch.done = make([]int, len(ch.sqes))
		ch.res = make([]int32, len(ch.sqes))
		for si := range ch.sqes {
			ch.sqes[si].userData = offTaskUD(e.batch, ci, si)
			all = append(all, ch.sqes[si])
		}
	}
	e.stats.cells += len(chains)
	e.stats.sqes += len(all)
	if err := e.push(task, all); err != nil {
		return fmt.Errorf("%s: submit: %w", kindName, err)
	}

	var problems []string
	pending := len(all)
	cancelled, cancelDone := false, false
	record := func(cqes []linux.IOUringCqe) {
		for _, cqe := range cqes {
			if cqe.UserData == offTaskCancelUD && cancelled && !cancelDone {
				cancelDone = true
				continue
			}
			batch := int(cqe.UserData>>24) & 0xffff
			ci := int(cqe.UserData>>8) & 0xffff
			si := int(cqe.UserData & 0xff)
			if cqe.UserData&^(offTaskUDBase-1) != offTaskUDBase || batch != e.batch&0xffff || ci >= len(chains) || si >= len(chains[ci].sqes) {
				problems = append(problems, fmt.Sprintf("unexpected CQE user_data=%#x res=%d flags=%#x", cqe.UserData, cqe.Res, cqe.Flags))
				continue
			}
			ch := chains[ci]
			if err := checkCQEResult(cqe.Res); err != nil {
				problems = append(problems, fmt.Sprintf("%s sqe %d: %v", ch.label, si, err))
			}
			if cqe.Flags&linux.IORING_CQE_F_MORE != 0 {
				continue
			}
			ch.done[si]++
			ch.res[si] = cqe.Res
			if ch.done[si] == 1 {
				pending--
			} else {
				problems = append(problems, fmt.Sprintf("%s sqe %d: completed %d times (res %d)", ch.label, si, ch.done[si], cqe.Res))
			}
		}
	}

	// Phase 1: wait until the kernel has consumed every SQE, no worker
	// runs, and no CQE arrives for two consecutive offTaskQuiet periods.
	// Requests that still wait then are blocked on an event that the
	// batch does not produce.
	deadline := time.Now().Add(offTaskBatchBound)
	for idle := 0; pending > 0 && idle < 2 && time.Now().Before(deadline); {
		cqes, err := e.reap(task, offTaskQuiet)
		if err != nil {
			return err
		}
		record(cqes)
		// The SQPOLL goroutine can lag behind the tail, so a batch is idle
		// only after the kernel has consumed every SQE.
		head, err := getUserU32(task, e.ringsAddr+hostarch.Addr(e.params.SqOff.Head))
		if err != nil {
			return err
		}
		if len(cqes) == 0 && head == e.sqTail && iouring.SandboxStats(task.Kernel()).Workers == 0 {
			idle++
		} else {
			idle = 0
		}
	}

	// A deterministic SQE whose predecessors completed must not wait.
	for _, ch := range chains {
		for si, d := range ch.done {
			if d != 0 {
				continue
			}
			if offTaskDeterministicOps[ch.sqes[si].opcode] {
				problems = append(problems, fmt.Sprintf("%s sqe %d: deterministic opcode %s still waits before cancellation", ch.label, si, offTaskOpName(ch.sqes[si].opcode)))
			}
			break
		}
	}

	// Phase 2: cancel what still waits and require every request to finish.
	if pending > 0 {
		e.stats.timeout += pending
		cancelled = true
		cancel := liburingPrepCancel64(0, linux.IORING_ASYNC_CANCEL_ANY|linux.IORING_ASYNC_CANCEL_ALL)
		cancel.userData = offTaskCancelUD
		if err := e.push(task, []rawIOUringSQE{cancel}); err != nil {
			return fmt.Errorf("%s: submit cancel: %w", kindName, err)
		}
		deadline := time.Now().Add(offTaskCancelBound)
		for (pending > 0 || !cancelDone) && time.Now().Before(deadline) {
			cqes, err := e.reap(task, 50*time.Millisecond)
			if err != nil {
				return err
			}
			record(cqes)
		}
	}
	if pending > 0 {
		var stuck []string
		for _, ch := range chains {
			for si, d := range ch.done {
				if d == 0 {
					stuck = append(stuck, fmt.Sprintf("%s sqe %d (opcode %d)", ch.label, si, ch.sqes[si].opcode))
				}
			}
		}
		problems = append(problems, fmt.Sprintf("%d SQEs did not complete within %v after ASYNC_CANCEL_ALL: %s", pending, offTaskCancelBound, strings.Join(stuck, "; ")))
	}
	if cancelled && !cancelDone {
		problems = append(problems, fmt.Sprintf("ASYNC_CANCEL_ALL did not complete within %v", offTaskCancelBound))
	}
	for _, ch := range chains {
		if last := len(ch.res) - 1; ch.want != nil && ch.done[last] != 0 {
			if err := ch.want(ch.res[last]); err != nil {
				problems = append(problems, fmt.Sprintf("%s sqe %d: %v", ch.label, last, err))
			}
		}
		for si, r := range ch.res {
			if r < 0 {
				e.stats.errnos[fmt.Sprintf("%s:%d", offTaskOpName(ch.sqes[si].opcode), -r)]++
			}
			if e.dump != nil {
				fmt.Fprintf(e.dump, "%s\t%s\t%d\t%d\n", kindName, ch.label, si, r)
			}
		}
	}
	if len(problems) > 0 {
		return fmt.Errorf("mode %s kind %s:\n  %s", e.mode.name, kindName, strings.Join(problems, "\n  "))
	}
	return nil
}

// cleanupFDs closes every descriptor that a batch created.
func (e *offTaskEnv) cleanupFDs(task *kernel.Task) {
	for _, fd := range task.FDTable().GetFDs(task) {
		if e.keep[fd] {
			continue
		}
		if f := task.FDTable().Remove(task, fd); f != nil {
			f.DecRef(task)
		}
	}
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

// filterOffTaskKinds keeps the kinds whose name matches the regular
// expression in GVX_IOURING_MATRIX_KINDS, for diagnosis of one cell.
func filterOffTaskKinds(t *testing.T, kinds []offTaskKind, expr string) []offTaskKind {
	re, err := regexp.Compile(expr)
	if err != nil {
		t.Fatalf("GVX_IOURING_MATRIX_KINDS: %v", err)
	}
	var out []offTaskKind
	for _, k := range kinds {
		if re.MatchString(k.name) {
			out = append(out, k)
		}
	}
	return out
}

// TestIOUringOffTaskMatrixBuilderCoverage fails when the engine registers an
// opcode without an SQE builder, so the matrix cannot skip it silently.
func TestIOUringOffTaskMatrixBuilderCoverage(t *testing.T) {
	h := bootIOUringTestTask(t, "iouring-offtask-coverage")
	h.run(t, func(task *kernel.Task) error {
		ring, err := newTaskRingHelper(task, h.scratch, 8, 0)
		if err != nil {
			return err
		}
		ops, err := probeRegisteredOps(task, ring.ringFD, h.scratch)
		if err != nil {
			return err
		}
		if len(ops) == 0 {
			return fmt.Errorf("REGISTER_PROBE reports no opcodes")
		}
		var missing []string
		for _, op := range ops {
			if _, ok := offTaskBuilders[op]; !ok {
				missing = append(missing, offTaskOpName(op))
			}
		}
		if len(missing) > 0 {
			return fmt.Errorf("registered opcodes without an off-task matrix builder in offTaskBuilders: %v", missing)
		}
		var stale []string
		for op := range offTaskBuilders {
			if !slices.Contains(ops, op) {
				stale = append(stale, offTaskOpName(op))
			}
		}
		sort.Strings(stale)
		if len(stale) > 0 {
			t.Logf("builders for unregistered opcodes (unused): %v", stale)
		}
		return nil
	})
}

// TestIOUringOffTaskMatrix runs every registered opcode against every file
// kind in every execution mode.
func TestIOUringOffTaskMatrix(t *testing.T) {
	for _, mode := range offTaskModes {
		t.Run(mode.name, func(t *testing.T) {
			t.Parallel()
			start := time.Now()
			e := newOffTaskEnv(t, mode)
			dumpDir := os.Getenv("GVX_IOURING_MATRIX_DUMP")
			if dumpDir != "" {
				e.dump = &strings.Builder{}
				defer func() {
					if err := os.MkdirAll(dumpDir, 0o755); err != nil {
						t.Errorf("create matrix dump directory: %v", err)
					}
					if err := os.WriteFile(filepath.Join(dumpDir, mode.name+".tsv"), []byte(e.dump.String()), 0o644); err != nil {
						t.Errorf("write matrix dump: %v", err)
					}
				}()
			}
			kinds := e.kinds(t)
			if re := os.Getenv("GVX_IOURING_MATRIX_KINDS"); re != "" {
				kinds = filterOffTaskKinds(t, kinds, re)
			}
			for _, kind := range kinds {
				if t.Failed() {
					break
				}
				e.runKind(t, kind)
			}
			t.Logf("mode %s: %d opcodes x %d kinds: %d cells, %d SQEs, %d cancelled, %v",
				mode.name, len(e.ops), len(kinds), e.stats.cells, e.stats.sqes, e.stats.timeout, time.Since(start).Round(time.Millisecond))
		})
	}
}
