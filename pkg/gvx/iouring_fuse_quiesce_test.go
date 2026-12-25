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
	"context"
	"errors"
	"fmt"
	"sync/atomic"
	"testing"
	"time"

	"z.gfire.dev/gvx/pkg/abi/linux"
	gvcontext "z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/fspath"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/sentry/fsimpl/fuse"
	"z.gfire.dev/gvx/pkg/sentry/iouring"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
	"z.gfire.dev/gvx/pkg/usermem"
)

// fuseTestDaemon serves a real in-sandbox FUSE connection from a Go
// goroutine. It creates a directory on the first FUSE_MKDIR, holds that reply
// until release closes, and answers a later FUSE_MKDIR for the same name with
// EEXIST, as a normal daemon does.
type fuseTestDaemon struct {
	dev        *vfs.FileDescription
	mkdirs     atomic.Int32
	interrupts atomic.Int32
	created    atomic.Bool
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
		var hdr linux.FUSEHeaderIn
		if n < int64(hdr.SizeBytes()) {
			d.fail(fmt.Errorf("short FUSE request: %d bytes", n))
			return
		}
		hdr.UnmarshalBytes(buf)
		switch hdr.Opcode {
		case linux.FUSE_INIT:
			d.reply(ctx, hdr.Unique, 0, &linux.FUSEInitOut{
				Major:        linux.FUSE_KERNEL_VERSION,
				Minor:        linux.FUSE_KERNEL_MINOR_VERSION,
				MaxReadahead: 4096,
				MaxWrite:     4096,
			})
		case linux.FUSE_GETATTR:
			d.reply(ctx, hdr.Unique, 0, &linux.FUSEAttrOut{Attr: fuseTestDirAttr(hdr.NodeID)})
		case linux.FUSE_LOOKUP:
			d.reply(ctx, hdr.Unique, -int32(linuxerr.ENOENT.Errno()), nil)
		case linux.FUSE_INTERRUPT:
			// The interrupted request was already applied; ignore the
			// interruption and send its real reply later.
			d.interrupts.Add(1)
		case linux.FUSE_MKDIR:
			if d.mkdirs.Add(1) == 1 {
				// Apply the mkdir, then hold its reply.
				d.created.Store(true)
				close(d.entered)
				select {
				case <-d.release:
				case <-d.stop:
					return
				}
				d.reply(ctx, hdr.Unique, 0, &linux.FUSEEntryOut{
					NodeID:     2,
					Generation: 1,
					Attr:       fuseTestDirAttr(2),
				})
				continue
			}
			if d.created.Load() {
				d.reply(ctx, hdr.Unique, -int32(linuxerr.EEXIST.Errno()), nil)
				continue
			}
			d.reply(ctx, hdr.Unique, 0, &linux.FUSEEntryOut{NodeID: 2, Generation: 1, Attr: fuseTestDirAttr(2)})
		default:
			d.reply(ctx, hdr.Unique, -int32(linuxerr.ENOSYS.Errno()), nil)
		}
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
