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

package iouring

import (
	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/sentry/fsimpl/eventfd"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/sentry/limits"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
)

// execSite identifies where one request runs its Issue callback.
type execSite uint8

const (
	// siteInline executes directly on the submission goroutine.
	siteInline execSite = iota
	// sitePoll tries a non-blocking Issue and arms readiness on ErrWouldBlock.
	sitePoll
	// siteWorker dispatches to the per-sandbox bounded worker pool.
	siteWorker
	// siteWait captures identity, registers in-flight, and arms a timer or
	// wait-queue operation without blocking the submitter.
	siteWait
)

// isMemoryBackedFS reports whether fsName names an in-memory Sentry filesystem
// whose regular-file I/O never blocks on host storage.
func isMemoryBackedFS(fsName string) bool {
	switch fsName {
	case "tmpfs", "proc", "sysfs", "cgroup2", "devtmpfs":
		return true
	default:
		return false
	}
}

// FileMayBlock reports whether a read or write of file can wait for storage or
// a guest daemon without a way to poll for it. It never calls Stat, which can
// itself wait for the daemon.
func FileMayBlock(file *vfs.FileDescription) bool {
	if file == nil || file.Epollable() {
		return false
	}
	mnt := file.Mount()
	if mnt == nil {
		return false
	}
	fs := mnt.Filesystem()
	if fs == nil {
		return false
	}
	fst := fs.FilesystemType()
	if fst == nil {
		return false
	}
	return !isMemoryBackedFS(fst.Name())
}

// isNowaitInlineFS reports whether fsName can execute RWF_NOWAIT regular-file
// I/O inline on the submitter goroutine without blocking on host storage or
// remote RPC. Memory-backed filesystems, erofs, and overlay qualify; hostfs,
// ext4lite, and rpcfs stay on siteWorker so io_uring_enter never stalls.
func isNowaitInlineFS(fsName string) bool {
	return isMemoryBackedFS(fsName) || fsName == "erofs" || fsName == "overlay"
}

// isBlockingFileType reports whether a stat mode identifies a regular file,
// block device, or directory.
func isBlockingFileType(mode uint16) bool {
	switch mode & linux.S_IFMT {
	case linux.S_IFREG, linux.S_IFBLK, linux.S_IFDIR:
		return true
	default:
		return false
	}
}

// fileTypeAndFS inspects file to determine its POSIX file type bits and mount
// filesystem name.
func fileTypeAndFS(ctx context.Context, file *vfs.FileDescription) (mode uint16, fsName string) {
	if file == nil {
		return 0, ""
	}
	if mnt := file.Mount(); mnt != nil {
		if fs := mnt.Filesystem(); fs != nil {
			if fst := fs.FilesystemType(); fst != nil {
				fsName = fst.Name()
			}
		}
	}
	st, err := file.Stat(ctx, vfs.StatOptions{
		Mask: linux.STATX_TYPE,
		Sync: linux.AT_STATX_DONT_SYNC,
	})
	if err == nil {
		mode = st.Mode
	}
	return mode, fsName
}

// classifyTarget chooses the execution site from file type, filesystem name,
// opcode descriptor, and IOSQE_ASYNC.
func classifyTarget(mode uint16, fsName string, desc OpDesc, asyncFlag bool) execSite {
	switch desc.Class {
	case ClassInline:
		if asyncFlag && !desc.NeedsTask {
			return siteWorker
		}
		return siteInline
	case ClassPoll:
		return sitePoll
	case ClassWait:
		return siteWait
	case ClassWorker:
		if desc.Caps&OpCapNeedPath != 0 {
			return siteWorker
		}
		if desc.PollMask != 0 && !isBlockingFileType(mode) {
			return sitePoll
		}
		if asyncFlag || !isMemoryBackedFS(fsName) {
			return siteWorker
		}
		return siteInline
	default:
		return siteInline
	}
}

// rwfNowaitFlag matches Linux RWF_NOWAIT (0x00000008).
const rwfNowaitFlag = 0x00000008

// isRWNowait reports whether sqe is a read or write operation requesting
// non-blocking inline execution via RWF_NOWAIT.
func isRWNowait(sqe *linux.IOUringSqe) bool {
	if sqe == nil || sqe.OpFlags()&rwfNowaitFlag == 0 {
		return false
	}
	switch sqe.Opcode {
	case linux.IORING_OP_READ, linux.IORING_OP_WRITE,
		linux.IORING_OP_READV, linux.IORING_OP_WRITEV,
		linux.IORING_OP_READ_FIXED, linux.IORING_OP_WRITE_FIXED,
		linux.IORING_OP_READV_FIXED, linux.IORING_OP_WRITEV_FIXED:
		return true
	default:
		return false
	}
}

// isWriteOp reports whether sqe is a write opcode subject to RLIMIT_FSIZE.
func isWriteOp(sqe *linux.IOUringSqe) bool {
	if sqe == nil {
		return false
	}
	switch sqe.Opcode {
	case linux.IORING_OP_WRITE, linux.IORING_OP_WRITEV,
		linux.IORING_OP_WRITE_FIXED, linux.IORING_OP_WRITEV_FIXED:
		return true
	default:
		return false
	}
}

// isRegularWriteAtFSizeLimit reports whether sqe writes to a regular file at or
// beyond RLIMIT_FSIZE. Linux v6.12 io_write (io_uring/rw.c:1036-1083) executes
// buffered writes inline on FOP_BUFFER_WASYNC filesystems (tmpfs, ext4,
// overlayfs), so generic_write_check_limits (fs/read_write.c:1747) sends
// SIGXFSZ to the submitting task. Promoting writes at or beyond RLIMIT_FSIZE to
// siteInline preserves on-task SIGXFSZ delivery across overlay, ext4lite, and
// hostfs while keeping IOSQE_ASYNC and SQPOLL off-task.
func isRegularWriteAtFSizeLimit(ctx context.Context, file *vfs.FileDescription, sqe *linux.IOUringSqe) bool {
	if !isWriteOp(sqe) || file == nil {
		return false
	}
	limSet := limits.FromContext(ctx)
	if limSet == nil {
		return false
	}
	lim := limSet.Get(limits.FileSize).Cur
	if lim == limits.Infinity {
		return false
	}
	if file.StatusFlags()&linux.O_APPEND != 0 {
		st, err := file.Stat(ctx, vfs.StatOptions{
			Mask: linux.STATX_SIZE,
			Sync: linux.AT_STATX_DONT_SYNC,
		})
		return err == nil && st.Size >= lim
	}
	if sqe.OffOrAddrOrCmdOp == ^uint64(0) || file.Options().DenyPWrite {
		pos, err := file.Seek(ctx, 0, linux.SEEK_CUR)
		return err == nil && pos >= 0 && uint64(pos) >= lim
	}
	pos := int64(sqe.OffOrAddrOrCmdOp)
	return pos >= 0 && uint64(pos) >= lim
}

// classifyRequest selects the execution site for req, promoting regular-file
// RWF_NOWAIT reads and writes (without IOSQE_ASYNC) on non-blocking
// filesystems (isNowaitInlineFS) and regular-file writes at or beyond
// RLIMIT_FSIZE to siteInline so non-blocking regular-file I/O completes
// synchronously before io_uring_submit returns (matching Linux v6.12
// io_uring/io_uring.c:1924 REQ_F_NOWAIT and io_uring/rw.c:1036-1083).
func classifyRequest(ctx context.Context, file *vfs.FileDescription, desc OpDesc, sqe *linux.IOUringSqe) (site execSite, isRegular bool, isSocket bool) {
	asyncFlag := sqe != nil && sqe.Flags&linux.IOSQE_ASYNC != 0
	var fsName string
	site, isRegular, isSocket, fsName = classifyWithModeAndFS(ctx, file, desc, asyncFlag)
	if site == siteWorker && isRegular && !asyncFlag {
		if (isRWNowait(sqe) && isNowaitInlineFS(fsName)) || isRegularWriteAtFSizeLimit(ctx, file, sqe) {
			site = siteInline
		}
	}
	return site, isRegular, isSocket
}

// classify determines the execution site and whether file is a regular file.
func classify(ctx context.Context, file *vfs.FileDescription, desc OpDesc, asyncFlag bool) (site execSite, isRegular bool) {
	site, isRegular, _, _ = classifyWithModeAndFS(ctx, file, desc, asyncFlag)
	return site, isRegular
}

// classifyWithModeAndFS determines the execution site, regular-file / socket
// flags, and mount filesystem name.
func classifyWithModeAndFS(ctx context.Context, file *vfs.FileDescription, desc OpDesc, asyncFlag bool) (site execSite, isRegular bool, isSocket bool, fsName string) {
	if file == nil {
		return classifyTarget(0, "", desc, asyncFlag), false, false, ""
	}
	var mode uint16
	mode, fsName = fileTypeAndFS(ctx, file)
	ft := mode & linux.S_IFMT
	return classifyTarget(mode, fsName, desc, asyncFlag), ft == linux.S_IFREG, ft == linux.S_IFSOCK, fsName
}

// inlineMayBlock evaluates OpDesc.InlineMayBlock of req with the descriptor
// table that its Issue uses: the captured table, or the table of t or sub.
func (req *Request) inlineMayBlock(t *kernel.Task, sub *sqPollBatch) bool {
	if req.desc.InlineMayBlock == nil {
		return false
	}
	fdt := req.id.fdTable
	switch {
	case fdt != nil:
	case t != nil:
		fdt = t.FDTable()
	case sub != nil:
		fdt = sub.fdTable
	}
	return fdt != nil && req.desc.InlineMayBlock(t, fdt, req)
}

// FileHasFlush reports whether close(2) of file can wait in its flush
// operation. In Linux, fuse_file_operations and ovl_file_operations define
// flush; the overlay flush calls the flush of the lower file. The result is
// also true for a directory of these filesystems, which Linux closes inline.
// Its type is unknown without a Stat, which can itself wait for the daemon.
func FileHasFlush(file *vfs.FileDescription) bool {
	if file == nil {
		return false
	}
	mnt := file.Mount()
	if mnt == nil {
		return false
	}
	fs := mnt.Filesystem()
	if fs == nil {
		return false
	}
	fst := fs.FilesystemType()
	if fst == nil {
		return false
	}
	switch fst.Name() {
	case "fuse", "overlay":
		return true
	default:
		return false
	}
}

// isAsyncMultishot reports whether sqe is an IOSQE_ASYNC request that Linux
// v6.12 marks REQ_F_APOLL_MULTISHOT: multishot RECV, RECVMSG, ACCEPT, and
// READ_MULTISHOT.
func isAsyncMultishot(sqe *linux.IOUringSqe) bool {
	if sqe.Flags&linux.IOSQE_ASYNC == 0 {
		return false
	}
	switch sqe.Opcode {
	case linux.IORING_OP_RECV, linux.IORING_OP_RECVMSG:
		return sqe.IoPrio&linux.IORING_RECV_MULTISHOT != 0
	case linux.IORING_OP_ACCEPT:
		return sqe.IoPrio&linux.IORING_ACCEPT_MULTISHOT != 0
	case linux.IORING_OP_READ_MULTISHOT:
		return true
	}
	return false
}

// FileCanPoll mirrors Linux io_file_can_poll, which tests
// file_operations::poll. A file implementation reports the same through
// Epollable: FileDescriptionDefaultImpl returns false, like a NULL poll. The
// file type does not decide it; /proc/[pid]/mountinfo is a regular file
// with a poll operation (fs/proc_namespace.c:332). /dev/random is the one
// exception that isRandomDevice covers.
func FileCanPoll(ctx context.Context, file *vfs.FileDescription) bool {
	return file != nil && (file.Epollable() || isRandomDevice(ctx, file))
}

// linuxRandomMinor is the minor number of /dev/random on MEM_MAJOR
// (drivers/char/mem.c:705).
const linuxRandomMinor = 8

// isRandomDevice reports whether file is /dev/random. Linux random_fops
// has a poll method (drivers/char/random.c:1566), and the mem driver gives
// the file FMODE_NOWAIT (drivers/char/mem.c:705). /dev/urandom has
// FMODE_NOWAIT but no poll method (random.c:1575-1584). The upstream memdev
// files implement neither, so the engine keys these capabilities on the
// device number. An O_PATH file shares the device number but has no file
// operations, so it is excluded; Linux fget refuses it outright
// (fs/file.c:1016-1019).
func isRandomDevice(ctx context.Context, file *vfs.FileDescription) bool {
	if file.StatusFlags()&linux.O_PATH != 0 {
		return false
	}
	st, err := file.Stat(ctx, vfs.StatOptions{
		Mask: linux.STATX_TYPE,
		Sync: linux.AT_STATX_DONT_SYNC,
	})
	return err == nil && st.Mode&linux.S_IFMT == linux.S_IFCHR &&
		st.RdevMajor == linux.MEM_MAJOR && st.RdevMinor == linuxRandomMinor
}

// fileSupportsNowait mirrors the O_NONBLOCK and FMODE_NOWAIT test in Linux
// v6.12 io_wq_submit_work (io_uring/io_uring.c:1827-1828). FMODE_NOWAIT
// marks sockets (net/socket.c:476), pipe2 pipes (fs/pipe.c:991-992), eventfd
// (fs/eventfd.c:419), timerfd (fs/timerfd.c:465), and signalfd
// (fs/signalfd.c:287), and /dev/random (isRandomDevice). A FIFO opened by
// path does not get it.
//
// The package boundary forbids importing timerfd and signalfd, so their
// file descriptions match by methods that only they implement.
func fileSupportsNowait(ctx context.Context, file *vfs.FileDescription) bool {
	if file.StatusFlags()&linux.O_NONBLOCK != 0 {
		return true
	}
	mode, fsName := fileTypeAndFS(ctx, file)
	if mode&linux.S_IFMT == linux.S_IFSOCK || fsName == "pipefs" {
		return true
	}
	switch file.Impl().(type) {
	case *eventfd.EventFileDescription, timerFile, signalFile:
		return true
	}
	return isRandomDevice(ctx, file)
}

// timerFile matches timerfd.TimerFileDescription.
type timerFile interface {
	PauseTimer()
	ResumeTimer()
}

// signalFile matches signalfd.SignalFileDescription.
type signalFile interface {
	Mask() linux.SignalSet
	SetMask(mask linux.SignalSet)
}

// multishotStart is how an IOSQE_ASYNC request starts on a poll site.
type multishotStart uint8

const (
	// startAttempt issues the request once before it arms readiness.
	startAttempt multishotStart = iota
	// startArm arms readiness before the first issue.
	startArm
	// startBadFD fails the request with EBADFD.
	startBadFD
)

// asyncMultishotStart applies Linux v6.12 io_wq_submit_work
// (io_uring/io_uring.c:1823-1836) to a REQ_F_APOLL_MULTISHOT request. A file
// that cannot poll fails with EBADFD. A file with O_NONBLOCK or FMODE_NOWAIT
// arms poll before the first issue. Any other file drops multishot and
// issues at once; here it only issues at once, and the request stays
// multishot. Every other request attempts first.
func asyncMultishotStart(ctx context.Context, sqe *linux.IOUringSqe, file *vfs.FileDescription) multishotStart {
	if !isAsyncMultishot(sqe) || file == nil {
		return startAttempt
	}
	if !FileCanPoll(ctx, file) {
		return startBadFD
	}
	if fileSupportsNowait(ctx, file) {
		return startArm
	}
	return startAttempt
}
