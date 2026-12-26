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
	"bytes"
	"cmp"
	"context"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"z.gfire.dev/gvx/pkg/abi/linux"
	gvcontext "z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/fspath"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/sentry/arch"
	"z.gfire.dev/gvx/pkg/sentry/fsimpl/eventfd"
	"z.gfire.dev/gvx/pkg/sentry/fsimpl/fuse"
	"z.gfire.dev/gvx/pkg/sentry/fsimpl/overlay"
	"z.gfire.dev/gvx/pkg/sentry/iouring"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
	"z.gfire.dev/gvx/pkg/usermem"
)

// fuseTestDaemon serves a real in-sandbox FUSE connection from a Go
// goroutine. It creates a directory on the first FUSE_MKDIR, holds that reply
// until release closes, and answers a later FUSE_MKDIR for the same name with
// EEXIST, as a normal daemon does. It also serves the regular file
// fuseTestFileName, and holds the reply to each FUSE_FLUSH until release closes.
type fuseTestDaemon struct {
	dev        *vfs.FileDescription
	mkdirs     atomic.Int32
	flushes    atomic.Int32
	interrupts atomic.Int32
	entered    chan struct{}
	release    chan struct{}
	stop       chan struct{}
	done       chan struct{}
	err        atomic.Pointer[error]
}

func (d *fuseTestDaemon) fail(err error) {
	d.err.CompareAndSwap(nil, &err)
}

// fuseTestPayload is a FUSE reply body with a fixed wire layout.
type fuseTestPayload interface {
	SizeBytes() int
	MarshalBytes(dst []byte) []byte
}

func (d *fuseTestDaemon) reply(ctx gvcontext.Context, unique linux.FUSEOpID, errno int32, payload fuseTestPayload) {
	n := int(linux.SizeOfFUSEHeaderOut)
	if payload != nil {
		n += payload.SizeBytes()
	}
	buf := make([]byte, n)
	hdr := linux.FUSEHeaderOut{Len: uint32(n), Error: errno, Unique: unique}
	hdr.MarshalBytes(buf)
	if payload != nil {
		payload.MarshalBytes(buf[linux.SizeOfFUSEHeaderOut:])
	}
	if _, err := d.dev.Write(ctx, usermem.BytesIOSequence(buf), vfs.WriteOptions{}); err != nil {
		d.fail(fmt.Errorf("write FUSE reply for unique %d: %w", unique, err))
	}
}

const (
	fuseTestFileName = "file"
	fuseTestFileNode = 3
)

func fuseTestFileAttr() linux.FUSEAttr {
	return linux.FUSEAttr{Ino: fuseTestFileNode, Mode: linux.S_IFREG | 0o644, Nlink: 1, BlkSize: 4096}
}

func fuseTestDirAttr(ino uint64) linux.FUSEAttr {
	return linux.FUSEAttr{Ino: ino, Mode: linux.S_IFDIR | 0o755, Nlink: 2, BlkSize: 4096}
}

func (d *fuseTestDaemon) serve(ctx gvcontext.Context) {
	defer close(d.done)
	buf := make([]byte, 2*linux.FUSE_MIN_READ_BUFFER)
	for {
		select {
		case <-d.stop:
			return
		default:
		}
		n, err := d.dev.Read(ctx, usermem.BytesIOSequence(buf), vfs.ReadOptions{})
		if linuxerr.Equals(linuxerr.ErrWouldBlock, err) {
			time.Sleep(time.Millisecond)
			continue
		}
		if err != nil {
			select {
			case <-d.stop:
			default:
				d.fail(fmt.Errorf("read /dev/fuse: %w", err))
			}
			return
		}
		if n < int64(linux.SizeOfFUSEHeaderIn) {
			d.fail(fmt.Errorf("short FUSE request: %d bytes", n))
			return
		}
		var hdr linux.FUSEHeaderIn
		hdr.UnmarshalBytes(buf)
		d.dispatch(ctx, &hdr, buf[linux.SizeOfFUSEHeaderIn:n])
	}
}

// dispatch answers one request with the arguments body.
func (d *fuseTestDaemon) dispatch(ctx gvcontext.Context, hdr *linux.FUSEHeaderIn, body []byte) {
	switch hdr.Opcode {
	case linux.FUSE_INIT:
		d.reply(ctx, hdr.Unique, 0, &linux.FUSEInitOut{
			Major:        linux.FUSE_KERNEL_VERSION,
			Minor:        linux.FUSE_KERNEL_MINOR_VERSION,
			MaxReadahead: 4096,
			MaxWrite:     4096,
		})
	case linux.FUSE_GETATTR:
		attr := fuseTestDirAttr(hdr.NodeID)
		if hdr.NodeID == fuseTestFileNode {
			attr = fuseTestFileAttr()
		}
		d.reply(ctx, hdr.Unique, 0, &linux.FUSEAttrOut{Attr: attr})
	case linux.FUSE_LOOKUP:
		d.lookup(ctx, hdr.Unique, string(bytes.TrimRight(body, "\x00")))
	case linux.FUSE_OPEN:
		d.reply(ctx, hdr.Unique, 0, &linux.FUSEOpenOut{Fh: 1})
	case linux.FUSE_FLUSH:
		d.flush(ctx, hdr.Unique)
	case linux.FUSE_INTERRUPT:
		// The interrupted request was already applied; ignore the
		// interruption and send its real reply later.
		d.interrupts.Add(1)
	case linux.FUSE_MKDIR:
		d.mkdir(ctx, hdr.Unique)
	default:
		d.reply(ctx, hdr.Unique, -int32(linuxerr.ENOSYS.Errno()), nil)
	}
}

// lookup finds only fuseTestFileName.
func (d *fuseTestDaemon) lookup(ctx gvcontext.Context, unique linux.FUSEOpID, name string) {
	if name != fuseTestFileName {
		d.reply(ctx, unique, -int32(linuxerr.ENOENT.Errno()), nil)
		return
	}
	d.reply(ctx, unique, 0, &linux.FUSEEntryOut{NodeID: fuseTestFileNode, Generation: 1, Attr: fuseTestFileAttr()})
}

// flush holds the reply until release closes.
func (d *fuseTestDaemon) flush(ctx gvcontext.Context, unique linux.FUSEOpID) {
	if d.flushes.Add(1) == 1 {
		close(d.entered)
	}
	select {
	case <-d.release:
		d.reply(ctx, unique, 0, nil)
	case <-d.stop:
	}
}

// mkdir applies the first request and holds its reply until release closes.
// Every later request fails with EEXIST.
func (d *fuseTestDaemon) mkdir(ctx gvcontext.Context, unique linux.FUSEOpID) {
	if d.mkdirs.Add(1) > 1 {
		d.reply(ctx, unique, -int32(linuxerr.EEXIST.Errno()), nil)
		return
	}
	close(d.entered)
	select {
	case <-d.release:
		d.reply(ctx, unique, 0, &linux.FUSEEntryOut{NodeID: 2, Generation: 1, Attr: fuseTestDirAttr(2)})
	case <-d.stop:
	}
}

// mountFUSETestDaemon registers FUSE in the test kernel, mounts it at /fuse
// with a /dev/fuse descriptor of the init task, and starts a daemon goroutine.
func mountFUSETestDaemon(t *testing.T, h *ckptTaskHarness) *fuseTestDaemon {
	t.Helper()
	vfsObj := h.k.VFS()
	vfsObj.MustRegisterFilesystemType(fuse.Name, &fuse.FilesystemType{}, &vfs.RegisterFilesystemTypeOptions{AllowUserMount: true})
	if err := fuse.Register(vfsObj); err != nil {
		t.Fatalf("fuse.Register: %v", err)
	}
	d := &fuseTestDaemon{
		entered: make(chan struct{}),
		release: make(chan struct{}),
		stop:    make(chan struct{}),
		done:    make(chan struct{}),
	}
	h.run(t, func(task *kernel.Task) error {
		creds := task.Credentials()
		root := task.FSContext().RootDirectory()
		defer root.DecRef(task)
		pop := func(p string) *vfs.PathOperation {
			return &vfs.PathOperation{Root: root, Start: root, Path: fspath.Parse(p)}
		}
		if err := vfsObj.MknodAt(task, creds, pop("/fusedev"), &vfs.MknodOptions{
			Mode:     linux.S_IFCHR | 0o666,
			DevMajor: linux.MISC_MAJOR,
			DevMinor: 229,
		}); err != nil {
			return fmt.Errorf("mknod /fusedev: %w", err)
		}
		dev, err := vfsObj.OpenAt(task, creds, pop("/fusedev"), &vfs.OpenOptions{Flags: linux.O_RDWR})
		if err != nil {
			return fmt.Errorf("open /fusedev: %w", err)
		}
		d.dev = dev
		devFD, err := task.NewFDFrom(0, dev, kernel.FDFlags{})
		if err != nil {
			return err
		}
		if err := vfsObj.MkdirAt(task, creds, pop("/fuse"), &vfs.MkdirOptions{Mode: 0o755}); err != nil {
			return fmt.Errorf("mkdir /fuse: %w", err)
		}
		if _, err := vfsObj.MountAt(task, creds, "fuse", pop("/fuse"), fuse.Name, &vfs.MountOptions{
			GetFilesystemOptions: vfs.GetFilesystemOptions{
				Data: fmt.Sprintf("fd=%d,rootmode=40755,user_id=0,group_id=0", devFD),
			},
		}); err != nil {
			return fmt.Errorf("mount fuse at /fuse: %w", err)
		}
		return nil
	})
	sctx := h.k.SupervisorContext()
	go d.serve(sctx)
	t.Cleanup(func() {
		close(d.stop)
		<-d.done
		d.dev.DecRef(sctx)
		if errp := d.err.Load(); errp != nil {
			t.Errorf("FUSE test daemon: %v", *errp)
		}
	})
	return d
}

// TestIOUringCheckpointFUSEMkdirNotRequeued verifies the Section 9.2
// allowlist against a real FUSE connection: MKDIRAT on a FUSE mount is not
// tracked, so checkpoint quiesce must not soft-interrupt it after the daemon
// received it. FUSE forgets a delivered request on interruption, so a requeue
// would send FUSE_MKDIR again and report EEXIST for the directory that this
// request created. Quiesce must return ErrBusy, and the request must complete
// once with the daemon's real reply.
func TestIOUringCheckpointFUSEMkdirNotRequeued(t *testing.T) {
	h := bootCkptIOUringKernel(t, "iouring-fuse-mkdir")
	d := mountFUSETestDaemon(t, h)

	var (
		ringFD    int32
		params    linux.IOUringParams
		ringsAddr hostarch.Addr
		sqesAddr  hostarch.Addr
		sqTail    uint32
		cqHead    uint32
	)
	const ud = 0x8201
	h.run(t, func(task *kernel.Task) error {
		var err error
		ringFD, params, ringsAddr, sqesAddr, err = ckptSetupRing(task, h.scratch, 8, linux.IORING_SETUP_NO_SQARRAY)
		if err != nil {
			return err
		}
		pathAddr := h.scratch + 512
		if _, err := task.CopyOutBytes(pathAddr, append([]byte("/fuse/d"), 0)); err != nil {
			return err
		}
		return newQ2RawRing(ringFD, params, ringsAddr, sqesAddr, &sqTail).submit(task, linux.IOUringSqe{
			Opcode:          linux.IORING_OP_MKDIRAT,
			Fd:              linux.AT_FDCWD,
			AddrOrSpliceOff: uint64(pathAddr),
			Len:             0o755,
			UserData:        ud,
		}, 0)
	})

	select {
	case <-d.entered:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for FUSE_MKDIR at the daemon")
	}

	err := iouring.PreQuiesceForSave(context.Background(), h.k, 100*time.Millisecond)
	if !errors.Is(err, iouring.ErrBusy) {
		// Show the guest-visible damage: the requeued MKDIRAT is sent again.
		iouring.ResumeAfterSave(h.k)
		close(d.release)
		var res int32
		h.run(t, func(task *kernel.Task) error {
			cqe, rerr := q2ReapOne(task, ringFD, params, ringsAddr, &cqHead)
			res = cqe.Res
			return rerr
		})
		t.Fatalf("PreQuiesceForSave with a delivered FUSE_MKDIR = %v, want ErrBusy; after requeue the CQE res = %d and the daemon saw %d FUSE_MKDIR", err, res, d.mkdirs.Load())
	}
	close(d.release)

	h.run(t, func(task *kernel.Task) error {
		cqe, err := q2ReapOne(task, ringFD, params, ringsAddr, &cqHead)
		if err != nil {
			return err
		}
		if cqe.UserData != ud || cqe.Res != 0 {
			return fmt.Errorf("MKDIRAT CQE = %+v, want ud=%#x res=0", cqe, ud)
		}
		return vetoExpectNoMoreCQEs(task, params, ringsAddr, cqHead)
	})
	if got := d.mkdirs.Load(); got != 1 {
		t.Fatalf("daemon FUSE_MKDIR count = %d, want 1", got)
	}
	if got := d.interrupts.Load(); got != 0 {
		t.Fatalf("daemon FUSE_INTERRUPT count = %d, want 0", got)
	}
}

// TestIOUringCloseFUSEFlushRunsOnWorker verifies that CLOSE of a FUSE file does
// not wait for the FUSE_FLUSH reply in io_uring_enter or on the SQPOLL poller.
// Linux v6.18 io_uring/openclose.c:io_close sends a file with a flush operation
// to io-wq. The guest can serve the mount from the submitting thread, so an
// inline flush would deadlock.
func TestIOUringCloseFUSEFlushRunsOnWorker(t *testing.T) {
	for _, tc := range []fuseCloseCase{
		{name: "enter"},
		{name: "sqpoll", setupFlags: linux.IORING_SETUP_SQPOLL, enterFlags: linux.IORING_ENTER_SQ_WAKEUP},
		{name: "linked", predecessor: true},
		{name: "follow-up", predecessor: true, blockFirst: true},
		{name: "overlay", dir: "/ov"},
	} {
		t.Run(tc.name, func(t *testing.T) { testCloseFUSEFlush(t, tc) })
	}
}

// fuseCloseCase selects how the CLOSE reaches the engine. With predecessor,
// the CLOSE is linked after a NOP. With blockFirst too, it is linked after a
// READ that waits on an eventfd, so task work issues the CLOSE as a deferred
// follow-up. dir is the directory of the file, or "" for the FUSE mount.
type fuseCloseCase struct {
	name       string
	dir        string
	setupFlags uint32
	enterFlags uint32

	predecessor, blockFirst bool
}

func testCloseFUSEFlush(t *testing.T, tc fuseCloseCase) {
	h := bootCkptIOUringKernel(t, "iouring-fuse-close-"+tc.name)
	d := mountFUSETestDaemon(t, h)
	release := sync.OnceFunc(func() { close(d.release) })
	t.Cleanup(release)
	// An inline flush blocks the submission until the watchdog fires.
	watchdog := time.AfterFunc(10*time.Second, release)
	defer watchdog.Stop()

	f := &fuseCloseRing{fuseCloseCase: tc}
	h.run(t, func(task *kernel.Task) error {
		if tc.dir != "" {
			if err := mountOverlayOnFUSE(task, tc.dir); err != nil {
				return err
			}
		}
		return f.submitClose(task, h.scratch)
	})
	h.run(t, f.expectNOPFirst)
	select {
	case <-d.entered:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for FUSE_FLUSH at the daemon")
	}
	if !watchdog.Stop() {
		t.Fatal("the submission waited for the FUSE_FLUSH reply")
	}
	release()
	h.run(t, func(task *kernel.Task) error { return f.expectCQE(task, fuseCloseUD) })
	if got := d.flushes.Load(); got != 1 {
		t.Fatalf("daemon FUSE_FLUSH count = %d, want 1", got)
	}
}

// mountOverlayOnFUSE mounts an overlay with the lower directory /fuse at dir.
func mountOverlayOnFUSE(task *kernel.Task, dir string) error {
	vfsObj, creds := task.Kernel().VFS(), task.Credentials()
	if err := vfsObj.RegisterFilesystemType(overlay.Name, &overlay.FilesystemType{}, &vfs.RegisterFilesystemTypeOptions{AllowUserMount: true}); err != nil {
		return err
	}
	root := task.FSContext().RootDirectory()
	defer root.DecRef(task)
	pop := func(p string) *vfs.PathOperation {
		return &vfs.PathOperation{Root: root, Start: root, Path: fspath.Parse(p)}
	}
	for _, p := range []string{dir, "/upper", "/work"} {
		if err := vfsObj.MkdirAt(task, creds, pop(p), &vfs.MkdirOptions{Mode: 0o755}); err != nil {
			return fmt.Errorf("mkdir %s: %w", p, err)
		}
	}
	if _, err := vfsObj.MountAt(task, creds, "overlay", pop(dir), overlay.Name, &vfs.MountOptions{
		GetFilesystemOptions: vfs.GetFilesystemOptions{Data: "lowerdir=/fuse,upperdir=/upper,workdir=/work"},
	}); err != nil {
		return fmt.Errorf("mount overlay at %s: %w", dir, err)
	}
	return nil
}

const (
	fuseCloseUD = 0x8301
	fuseNOPUD   = 0x8302
	fuseFirstUD = 0x8303
)

// fuseCloseRing is the ring of TestIOUringCloseFUSEFlushRunsOnWorker.
type fuseCloseRing struct {
	fuseCloseCase
	ring   ckptRing
	cqHead uint32
}

// submitClose opens the file and submits its CLOSE after the first request.
func (f *fuseCloseRing) submitClose(task *kernel.Task, scratch hostarch.Addr) error {
	fd, err := q2OpenGuestFile(task, cmp.Or(f.dir, "/fuse")+"/"+fuseTestFileName, linux.O_RDONLY)
	if err != nil {
		return fmt.Errorf("open the FUSE file: %w", err)
	}
	r := &f.ring
	r.ringFD, r.params, r.ringsAddr, r.sqesAddr, err = ckptSetupRing(task, scratch, 8, linux.IORING_SETUP_NO_SQARRAY|f.setupFlags)
	if err != nil {
		return err
	}
	closeSQE := linux.IOUringSqe{Opcode: linux.IORING_OP_CLOSE, Fd: fd, UserData: fuseCloseUD}
	if !f.predecessor {
		return f.submit(task, []linux.IOUringSqe{closeSQE})
	}
	first := linux.IOUringSqe{Opcode: linux.IORING_OP_NOP, Flags: linux.IOSQE_IO_LINK | linux.IOSQE_CQE_SKIP_SUCCESS, UserData: fuseFirstUD}
	if !f.blockFirst {
		return f.submit(task, []linux.IOUringSqe{first, closeSQE})
	}
	event, err := eventfd.New(task, task.Kernel().VFS(), 0, false, linux.O_RDWR)
	if err != nil {
		return err
	}
	defer event.DecRef(task)
	if first.Fd, err = task.NewFDFrom(0, event, kernel.FDFlags{}); err != nil {
		return err
	}
	first.Opcode = linux.IORING_OP_READ
	first.AddrOrSpliceOff, first.Len = uint64(scratch+2048), 8
	if err := f.submit(task, []linux.IOUringSqe{first, closeSQE}); err != nil {
		return err
	}
	one := make([]byte, 8)
	hostarch.ByteOrder.PutUint64(one, 1)
	_, err = event.Write(task, usermem.BytesIOSequence(one), vfs.WriteOptions{})
	return err
}

func (f *fuseCloseRing) submit(task *kernel.Task, sqes []linux.IOUringSqe) error {
	r := &f.ring
	for _, sqe := range sqes {
		if err := ckptPutSQE(task, r.sqesAddr, r.sqTail&(r.params.SqEntries-1), sqe, 0); err != nil {
			return err
		}
		r.sqTail++
	}
	if err := ckptPutU32(task, r.ringsAddr+hostarch.Addr(r.params.SqOff.Tail), r.sqTail); err != nil {
		return err
	}
	_, err := ckptInvokeSyscall(task, 426, arch.SyscallArguments{
		{Value: uintptr(r.ringFD)}, {Value: uintptr(len(sqes))}, {Value: 0}, {Value: uintptr(f.enterFlags)},
	})
	return err
}

// expectNOPFirst submits a NOP and verifies that it completes before the CLOSE.
func (f *fuseCloseRing) expectNOPFirst(task *kernel.Task) error {
	if err := f.submit(task, []linux.IOUringSqe{{Opcode: linux.IORING_OP_NOP, UserData: fuseNOPUD}}); err != nil {
		return err
	}
	return f.expectCQE(task, fuseNOPUD)
}

// expectCQE verifies that the next CQE reports success for userData.
func (f *fuseCloseRing) expectCQE(task *kernel.Task, userData uint64) error {
	cqe, err := q2ReapOne(task, f.ring.ringFD, f.ring.params, f.ring.ringsAddr, &f.cqHead)
	if err != nil {
		return err
	}
	if cqe.UserData != userData || cqe.Res != 0 {
		return fmt.Errorf("next CQE = %+v, want ud=%#x res=0", cqe, userData)
	}
	return nil
}
