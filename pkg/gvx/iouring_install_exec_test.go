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
	"fmt"
	"maps"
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
	"z.gfire.dev/gvx/pkg/sentry/fsimpl/tmpfs"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/sentry/kernel/auth"
	"z.gfire.dev/gvx/pkg/sentry/limits"
	"z.gfire.dev/gvx/pkg/sentry/memmap"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
)

// blockingOpenFSType implements vfs.FilesystemType for blockingOpenFS.
type blockingOpenFSType struct{}

func (*blockingOpenFSType) GetFilesystem(gvcontext.Context, *vfs.VirtualFilesystem, *auth.Credentials, string, vfs.GetFilesystemOptions) (*vfs.Filesystem, *vfs.Dentry, error) {
	return nil, nil, linuxerr.EOPNOTSUPP
}

func (*blockingOpenFSType) Name() string              { return "blockingopen" }
func (*blockingOpenFSType) Release(gvcontext.Context) {}

// blockingOpenFS wraps a tmpfs filesystem and holds OpenAt calls until release
// closes once gateArmed is true, modeling a non-interruptible host open.
type blockingOpenFS struct {
	vfs.FilesystemImpl
	vfsfs   vfs.Filesystem
	innerFS *vfs.Filesystem

	gateArmed atomic.Bool
	startOnce sync.Once
	started   chan struct{}
	release   chan struct{}
}

func (fs *blockingOpenFS) Release(ctx gvcontext.Context) {
	fs.innerFS.DecRef(ctx)
}

func (fs *blockingOpenFS) OpenAt(ctx gvcontext.Context, rp *vfs.ResolvingPath, opts vfs.OpenOptions) (*vfs.FileDescription, error) {
	if fs.gateArmed.Load() {
		fs.startOnce.Do(func() { close(fs.started) })
		<-fs.release
	}
	return fs.FilesystemImpl.OpenAt(ctx, rp, opts)
}

// mountBlockingOpenFS mounts blockingOpenFS at /slow, creates /slow/target,
// arms the OpenAt gate, and registers cleanup to release blocked openers.
func mountBlockingOpenFS(t *testing.T, h *ckptTaskHarness) (started <-chan struct{}, release func()) {
	t.Helper()
	startedCh := make(chan struct{})
	releaseCh := make(chan struct{})
	var releaseOnce sync.Once
	release = func() { releaseOnce.Do(func() { close(releaseCh) }) }
	t.Cleanup(release)

	var bfs *blockingOpenFS
	h.run(t, func(task *kernel.Task) error {
		vfsObj := task.Kernel().VFS()
		creds := task.Credentials()
		root := task.FSContext().RootDirectory()
		defer root.DecRef(task)

		if err := vfsObj.MkdirAt(task, creds, &vfs.PathOperation{
			Root:  root,
			Start: root,
			Path:  fspath.Parse("/slow"),
		}, &vfs.MkdirOptions{Mode: 0o755}); err != nil {
			return fmt.Errorf("mkdir /slow: %w", err)
		}
		innerFS, rootD, err := (tmpfs.FilesystemType{}).GetFilesystem(task, vfsObj, creds, "", vfs.GetFilesystemOptions{})
		if err != nil {
			return fmt.Errorf("tmpfs.GetFilesystem: %w", err)
		}
		bfs = &blockingOpenFS{
			FilesystemImpl: innerFS.Impl(),
			innerFS:        innerFS,
			started:        startedCh,
			release:        releaseCh,
		}
		bfs.vfsfs.Init(vfsObj, &blockingOpenFSType{}, bfs)
		mnt := vfsObj.NewDisconnectedMount(&bfs.vfsfs, rootD, &vfs.MountOptions{})
		bfs.vfsfs.DecRef(task)
		rootD.DecRef(task)
		if err := vfsObj.ConnectMountAt(task, creds, mnt, &vfs.PathOperation{
			Root:  root,
			Start: root,
			Path:  fspath.Parse("/slow"),
		}); err != nil {
			mnt.DecRef(task)
			return fmt.Errorf("ConnectMountAt /slow: %w", err)
		}
		mnt.DecRef(task)

		f, err := vfsObj.OpenAt(task, creds, &vfs.PathOperation{
			Root:  root,
			Start: root,
			Path:  fspath.Parse("/slow/target"),
		}, &vfs.OpenOptions{Flags: linux.O_CREAT | linux.O_WRONLY, Mode: 0o644})
		if err != nil {
			return fmt.Errorf("create /slow/target: %w", err)
		}
		f.DecRef(task)
		bfs.gateArmed.Store(true)
		return nil
	})
	return startedCh, release
}

// mapRingFile installs ringFile into task's FDTable and maps its ring page.
func mapRingFile(task *kernel.Task, ringFile *vfs.FileDescription) (int32, hostarch.Addr, error) {
	peerFD, err := task.NewFDFrom(0, ringFile, kernel.FDFlags{})
	if err != nil {
		return -1, 0, err
	}
	ringsOpts := memmap.MMapOpts{
		Length:   uint64(hostarch.PageSize),
		Offset:   linux.IORING_OFF_SQ_RING,
		Perms:    hostarch.ReadWrite,
		MaxPerms: hostarch.ReadWrite,
	}
	if err := ringFile.ConfigureMMap(task, &ringsOpts); err != nil {
		return -1, 0, err
	}
	if ringsOpts.MappingIdentity != nil {
		defer ringsOpts.MappingIdentity.DecRef(task)
	}
	ringsAddr, err := task.MemoryManager().MMap(task, ringsOpts)
	if err != nil {
		return -1, 0, err
	}
	return peerFD, ringsAddr, nil
}

// snapshotOpenFDs returns the set of open descriptor numbers in task's FDTable.
func snapshotOpenFDs(task *kernel.Task) map[int32]struct{} {
	out := map[int32]struct{}{}
	fdt := task.FDTable()
	for _, fd := range fdt.GetFDs(task) {
		out[fd] = struct{}{}
	}
	return out
}

// waitRingCQE polls the shared mapped ring until one CQE appears.
func waitRingCQE(task *kernel.Task, params linux.IOUringParams, ringsAddr hostarch.Addr) (linux.IOUringCqe, error) {
	deadline := time.Now().Add(5 * time.Second)
	for {
		tail, err := ckptGetU32(task, ringsAddr+hostarch.Addr(params.CqOff.Tail))
		if err != nil {
			return linux.IOUringCqe{}, err
		}
		if tail > 0 {
			var cqe linux.IOUringCqe
			if _, err := cqe.CopyIn(task, ringsAddr+hostarch.Addr(params.CqOff.Cqes)); err != nil {
				return linux.IOUringCqe{}, err
			}
			if err := ckptPutU32(task, ringsAddr+hostarch.Addr(params.CqOff.Head), 1); err != nil {
				return linux.IOUringCqe{}, err
			}
			return cqe, nil
		}
		if time.Now().After(deadline) {
			return linux.IOUringCqe{}, fmt.Errorf("timed out waiting for CQE")
		}
		time.Sleep(time.Millisecond)
	}
}

// TestIOUringSQPollOpenatOutlivingExecNeverInstallsInPostExecTable verifies
// that an SQPOLL OPENAT worker outliving creator execve never installs a
// descriptor into the creator's post-exec FDTable. Both ownerless (after
// unshare(CLONE_FILES)) and owner-attached requests are covered.
func TestIOUringSQPollOpenatOutlivingExecNeverInstallsInPostExecTable(t *testing.T) {
	for _, tc := range []struct {
		name         string
		unshareFiles bool
	}{
		{name: "ownerless", unshareFiles: true},
		{name: "with_owner", unshareFiles: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := bootCkptIOUringKernel(t, "iouring-sqpoll-openat-exec-"+tc.name)
			openStarted, releaseOpen := mountBlockingOpenFS(t, h)
			creator := spawnCkptPeerTask(t, h)

			var (
				params       linux.IOUringParams
				ringFile     *vfs.FileDescription
				peerRings    hostarch.Addr
				preExecFDs   map[int32]struct{}
				postExecFDs  map[int32]struct{}
				afterOpenFDs map[int32]struct{}
			)

			creator.run(t, func(task *kernel.Task) error {
				ringFD, p, ringsAddr, sqesAddr, err := ckptSetupRing(task, creator.scratch, 8, linux.IORING_SETUP_NO_SQARRAY|linux.IORING_SETUP_SQPOLL)
				if err != nil {
					return err
				}
				params = p
				ringFile = task.GetFile(ringFD)
				if ringFile == nil {
					return linuxerr.EBADF
				}
				if tc.unshareFiles {
					if _, err := ckptInvokeSyscall(task, ckptSysUnshare, arch.SyscallArguments{{Value: linux.CLONE_FILES}}); err != nil {
						return fmt.Errorf("unshare(CLONE_FILES): %w", err)
					}
				}
				pathAddr := creator.scratch + 512
				if _, err := task.CopyOutBytes(pathAddr, append([]byte("/slow/target"), 0)); err != nil {
					return err
				}
				sqe := linux.IOUringSqe{
					Opcode:          linux.IORING_OP_OPENAT,
					Fd:              linux.AT_FDCWD,
					AddrOrSpliceOff: uint64(pathAddr),
					UserData:        0x5101,
				}
				if err := ckptPutSQE(task, sqesAddr, 0, sqe, linux.O_RDONLY, 0); err != nil {
					return err
				}
				if err := ckptPutU32(task, ringsAddr+hostarch.Addr(params.SqOff.Tail), 1); err != nil {
					return err
				}
				_, _ = ckptInvokeSyscall(task, 426, arch.SyscallArguments{
					{Value: uintptr(ringFD)}, {Value: 0}, {Value: 0}, {Value: linux.IORING_ENTER_SQ_WAKEUP},
				})
				preExecFDs = snapshotOpenFDs(task)
				return nil
			})

			h.run(t, func(task *kernel.Task) error {
				defer ringFile.DecRef(task)
				var err error
				_, peerRings, err = mapRingFile(task, ringFile)
				return err
			})

			select {
			case <-openStarted:
			case <-time.After(5 * time.Second):
				t.Fatal("timed out waiting for SQPOLL OPENAT worker to reach OpenAt")
			}

			// Creator runs real execve; the stopped poller clears creator pointers.
			execInit(t, creator)

			creator.run(t, func(task *kernel.Task) error {
				postExecFDs = snapshotOpenFDs(task)
				return nil
			})

			releaseOpen()

			var cqe linux.IOUringCqe
			h.run(t, func(task *kernel.Task) error {
				var err error
				cqe, err = waitRingCQE(task, params, peerRings)
				return err
			})

			creator.run(t, func(task *kernel.Task) error {
				afterOpenFDs = snapshotOpenFDs(task)
				return nil
			})

			if cqe.UserData != 0x5101 || cqe.Res >= 0 {
				t.Fatalf("SQPOLL OPENAT outliving execve CQE = %+v (preFDs=%v postFDs=%v afterFDs=%v), want Res < 0",
					cqe, preExecFDs, postExecFDs, afterOpenFDs)
			}
			if !maps.Equal(postExecFDs, afterOpenFDs) {
				t.Fatalf("post-exec FDTable mutated by pre-exec SQPOLL OPENAT: before=%v after=%v (CQE=%+v)",
					postExecFDs, afterOpenFDs, cqe)
			}
		})
	}
}

// TestIOUringWorkerOpenatAcrossExecNeverInstallsInPostExecTable verifies that
// a non-SQPOLL OPENAT worker running across execve never installs a descriptor
// into the task's post-exec FDTable.
func TestIOUringWorkerOpenatAcrossExecNeverInstallsInPostExecTable(t *testing.T) {
	h := bootCkptIOUringKernel(t, "iouring-worker-openat-exec")
	openStarted, releaseOpen := mountBlockingOpenFS(t, h)
	runner := spawnCkptPeerTask(t, h)

	var (
		params       linux.IOUringParams
		ringFile     *vfs.FileDescription
		peerRings    hostarch.Addr
		postExecFDs  map[int32]struct{}
		afterOpenFDs map[int32]struct{}
	)

	runner.run(t, func(task *kernel.Task) error {
		ringFD, p, ringsAddr, sqesAddr, err := ckptSetupRing(task, runner.scratch, 8, linux.IORING_SETUP_NO_SQARRAY)
		if err != nil {
			return err
		}
		params = p
		ringFile = task.GetFile(ringFD)
		if ringFile == nil {
			return linuxerr.EBADF
		}
		pathAddr := runner.scratch + 512
		if _, err := task.CopyOutBytes(pathAddr, append([]byte("/slow/target"), 0)); err != nil {
			return err
		}
		var sqTail uint32
		sqe := linux.IOUringSqe{
			Opcode:          linux.IORING_OP_OPENAT,
			Fd:              linux.AT_FDCWD,
			AddrOrSpliceOff: uint64(pathAddr),
			UserData:        0x5201,
		}
		return q2SubmitOne(task, ringFD, params, ringsAddr, sqesAddr, &sqTail, sqe, linux.O_RDONLY)
	})

	h.run(t, func(task *kernel.Task) error {
		defer ringFile.DecRef(task)
		var err error
		_, peerRings, err = mapRingFile(task, ringFile)
		return err
	})

	select {
	case <-openStarted:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for non-SQPOLL OPENAT worker to reach OpenAt")
	}

	execInit(t, runner)

	runner.run(t, func(task *kernel.Task) error {
		postExecFDs = snapshotOpenFDs(task)
		return nil
	})

	releaseOpen()

	var cqe linux.IOUringCqe
	h.run(t, func(task *kernel.Task) error {
		var err error
		cqe, err = waitRingCQE(task, params, peerRings)
		return err
	})

	runner.run(t, func(task *kernel.Task) error {
		afterOpenFDs = snapshotOpenFDs(task)
		return nil
	})

	if cqe.UserData != 0x5201 || cqe.Res >= 0 {
		t.Fatalf("non-SQPOLL OPENAT outliving execve CQE = %+v (postFDs=%v afterFDs=%v), want Res < 0",
			cqe, postExecFDs, afterOpenFDs)
	}
	if !maps.Equal(postExecFDs, afterOpenFDs) {
		t.Fatalf("post-exec FDTable mutated by pre-exec worker OPENAT: before=%v after=%v (CQE=%+v)",
			postExecFDs, afterOpenFDs, cqe)
	}
}

// waitRingCQEs polls the shared mapped ring until want CQEs appear.
func waitRingCQEs(task *kernel.Task, params linux.IOUringParams, ringsAddr hostarch.Addr, want int) ([]linux.IOUringCqe, error) {
	deadline := time.Now().Add(5 * time.Second)
	var (
		head uint32
		out  []linux.IOUringCqe
	)
	for len(out) < want {
		tail, err := ckptGetU32(task, ringsAddr+hostarch.Addr(params.CqOff.Tail))
		if err != nil {
			return out, err
		}
		for head != tail && len(out) < want {
			slot := head & (params.CqEntries - 1)
			var cqe linux.IOUringCqe
			if _, err := cqe.CopyIn(task, ringsAddr+hostarch.Addr(params.CqOff.Cqes)+hostarch.Addr(slot)*16); err != nil {
				return out, err
			}
			out = append(out, cqe)
			head++
			if err := ckptPutU32(task, ringsAddr+hostarch.Addr(params.CqOff.Head), head); err != nil {
				return out, err
			}
		}
		if len(out) >= want {
			return out, nil
		}
		if time.Now().After(deadline) {
			return out, fmt.Errorf("timed out waiting for %d CQEs (got %d: %+v)", want, len(out), out)
		}
		time.Sleep(time.Millisecond)
	}
	return out, nil
}

// TestIOUringWorkerOpenatMidExecWindowNeverInstallsInPostExecTable releases a
// non-SQPOLL OPENAT worker inside PrepareExecve (after UnshareFdTable and
// CloseOnExec cleanup, before task_exec switches MemoryManager). The worker
// must not acquire or install into the replacement post-exec FDTable.
func TestIOUringWorkerOpenatMidExecWindowNeverInstallsInPostExecTable(t *testing.T) {
	h := bootCkptIOUringKernel(t, "iouring-worker-openat-mid-exec")
	openStarted, releaseOpen := mountBlockingOpenFS(t, h)
	runner := spawnCkptPeerTask(t, h)

	var (
		params    linux.IOUringParams
		ringFile  *vfs.FileDescription
		peerRings hostarch.Addr
	)
	runner.run(t, func(task *kernel.Task) error {
		ringFD, p, ringsAddr, sqesAddr, err := ckptSetupRing(task, runner.scratch, 8, linux.IORING_SETUP_NO_SQARRAY)
		if err != nil {
			return err
		}
		params = p
		ringFile = task.GetFile(ringFD)
		if ringFile == nil {
			return linuxerr.EBADF
		}
		pathAddr := runner.scratch + 512
		if _, err := task.CopyOutBytes(pathAddr, append([]byte("/slow/target"), 0)); err != nil {
			return err
		}
		var sqTail uint32
		sqe := linux.IOUringSqe{
			Opcode:          linux.IORING_OP_OPENAT,
			Fd:              linux.AT_FDCWD,
			AddrOrSpliceOff: uint64(pathAddr),
			UserData:        0x5301,
		}
		return q2SubmitOne(task, ringFD, params, ringsAddr, sqesAddr, &sqTail, sqe, linux.O_RDONLY|linux.O_CLOEXEC)
	})

	h.run(t, func(task *kernel.Task) error {
		defer ringFile.DecRef(task)
		var err error
		_, peerRings, err = mapRingFile(task, ringFile)
		return err
	})

	select {
	case <-openStarted:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for non-SQPOLL OPENAT worker to reach OpenAt")
	}

	cqeDone := make(chan linux.IOUringCqe, 1)
	cqeErr := make(chan error, 1)
	hook := func() {
		releaseOpen()
		go func() {
			var got linux.IOUringCqe
			done := h.sqpollTestRunAsync(func(task *kernel.Task) error {
				var err error
				got, err = waitRingCQE(task, params, peerRings)
				return err
			})
			if err := <-done; err != nil {
				cqeErr <- err
				return
			}
			cqeDone <- got
		}()
		select {
		case c := <-cqeDone:
			cqeDone <- c
		case err := <-cqeErr:
			cqeErr <- err
		case <-time.After(5 * time.Second):
		}
	}
	runner.pctx.onPrepareExecve.Store(&hook)
	t.Cleanup(func() { runner.pctx.onPrepareExecve.Store(nil) })

	execInit(t, runner)

	select {
	case err := <-cqeErr:
		t.Fatalf("reap CQE during PrepareExecve: %v", err)
	case cqe := <-cqeDone:
		var postExecFDs map[int32]struct{}
		runner.run(t, func(task *kernel.Task) error {
			postExecFDs = snapshotOpenFDs(task)
			return nil
		})
		if cqe.UserData != 0x5301 || cqe.Res >= 0 {
			t.Fatalf("mid-exec OPENAT CQE = %+v (postExecFDs=%v), want Res < 0", cqe, postExecFDs)
		}
		if len(postExecFDs) != 0 {
			t.Fatalf("mid-exec OPENAT leaked fd into post-exec FDTable: %v (CQE=%+v)", postExecFDs, cqe)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for OPENAT CQE during PrepareExecve")
	}
}

// TestIOUringHardLinkedSocketAfterExecNeverInstallsInPostExecTable verifies
// that a hard-linked SOCKET successor promoted after an exec sweep is rejected
// by task-work submitMM validation and never installs into the post-exec table.
func TestIOUringHardLinkedSocketAfterExecNeverInstallsInPostExecTable(t *testing.T) {
	h := bootCkptIOUringKernel(t, "iouring-hardlink-socket-exec")
	openStarted, releaseOpen := mountBlockingOpenFS(t, h)
	runner := spawnCkptPeerTask(t, h)

	var (
		params      linux.IOUringParams
		ringFile    *vfs.FileDescription
		peerRings   hostarch.Addr
		postExecFDs map[int32]struct{}
		afterFDs    map[int32]struct{}
	)
	runner.run(t, func(task *kernel.Task) error {
		ringFD, p, ringsAddr, sqesAddr, err := ckptSetupRing(task, runner.scratch, 8, linux.IORING_SETUP_NO_SQARRAY)
		if err != nil {
			return err
		}
		params = p
		ringFile = task.GetFile(ringFD)
		if ringFile == nil {
			return linuxerr.EBADF
		}
		pathAddr := runner.scratch + 512
		if _, err := task.CopyOutBytes(pathAddr, append([]byte("/slow/target"), 0)); err != nil {
			return err
		}
		if err := ckptPutSQE(task, sqesAddr, 0, linux.IOUringSqe{
			Opcode:          linux.IORING_OP_OPENAT,
			Flags:           linux.IOSQE_IO_HARDLINK,
			Fd:              linux.AT_FDCWD,
			AddrOrSpliceOff: uint64(pathAddr),
			UserData:        0x5401,
		}, linux.O_RDONLY, 0); err != nil {
			return err
		}
		if err := ckptPutSQE(task, sqesAddr, 1, linux.IOUringSqe{
			Opcode:           linux.IORING_OP_SOCKET,
			Fd:               linux.AF_UNIX,
			OffOrAddrOrCmdOp: uint64(linux.SOCK_STREAM),
			UserData:         0x5402,
		}, 0, 0); err != nil {
			return err
		}
		if err := ckptPutU32(task, ringsAddr+hostarch.Addr(params.SqOff.Tail), 2); err != nil {
			return err
		}
		n, err := ckptInvokeSyscall(task, 426, arch.SyscallArguments{
			{Value: uintptr(ringFD)}, {Value: 2}, {Value: 0}, {Value: 0},
		})
		if err != nil || n != 2 {
			return fmt.Errorf("io_uring_enter(2,0) = (%d, %v)", n, err)
		}
		return nil
	})

	h.run(t, func(task *kernel.Task) error {
		defer ringFile.DecRef(task)
		var err error
		_, peerRings, err = mapRingFile(task, ringFile)
		return err
	})

	select {
	case <-openStarted:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for chain head OPENAT to reach OpenAt")
	}

	execInit(t, runner)

	runner.run(t, func(task *kernel.Task) error {
		postExecFDs = snapshotOpenFDs(task)
		return nil
	})

	releaseOpen()

	// Wait for both CQEs while nudging runner so queued task work runs.
	var cqes []linux.IOUringCqe
	done := h.sqpollTestRunAsync(func(task *kernel.Task) error {
		var err error
		cqes, err = waitRingCQEs(task, params, peerRings, 2)
		return err
	})
	deadline := time.Now().Add(5 * time.Second)
	for {
		select {
		case err := <-done:
			if err != nil {
				t.Fatalf("waitRingCQEs(2): %v", err)
			}
			goto gotCQEs
		case <-time.After(5 * time.Millisecond):
			if time.Now().After(deadline) {
				t.Fatal("timed out waiting for hard-linked SOCKET CQE")
			}
			runner.pctx.Interrupt()
		}
	}
gotCQEs:
	runner.run(t, func(task *kernel.Task) error {
		afterFDs = snapshotOpenFDs(task)
		return nil
	})

	got := map[uint64]linux.IOUringCqe{}
	for _, c := range cqes {
		got[c.UserData] = c
	}
	if sockCQE, ok := got[0x5402]; !ok || sockCQE.Res >= 0 {
		t.Fatalf("hard-linked SOCKET after exec CQE = %+v (all=%+v postFDs=%v afterFDs=%v), want Res < 0",
			sockCQE, cqes, postExecFDs, afterFDs)
	}
	if !maps.Equal(postExecFDs, afterFDs) {
		t.Fatalf("post-exec FDTable mutated by hard-linked SOCKET: before=%v after=%v (CQEs=%+v)",
			postExecFDs, afterFDs, cqes)
	}
}

// TestIOUringHardLinkedFixedFDInstallAfterExecNeverInstallsInPostExecTable
// verifies that an inline on-task FIXED_FD_INSTALL successor hard-linked after
// SOCKET (which runs on the post-exec task goroutine) rejects installation into
// the post-exec FDTable.
func TestIOUringHardLinkedFixedFDInstallAfterExecNeverInstallsInPostExecTable(t *testing.T) {
	h := bootCkptIOUringKernel(t, "iouring-hardlink-fixedfd-exec")
	openStarted, releaseOpen := mountBlockingOpenFS(t, h)
	runner := spawnCkptPeerTask(t, h)

	var (
		params      linux.IOUringParams
		ringFile    *vfs.FileDescription
		peerRings   hostarch.Addr
		postExecFDs map[int32]struct{}
		afterFDs    map[int32]struct{}
	)
	runner.run(t, func(task *kernel.Task) error {
		ringFD, p, ringsAddr, sqesAddr, err := ckptSetupRing(task, runner.scratch, 8, linux.IORING_SETUP_NO_SQARRAY)
		if err != nil {
			return err
		}
		params = p
		ringFile = task.GetFile(ringFD)
		if ringFile == nil {
			return linuxerr.EBADF
		}
		// Register /init in fixed file slot 0.
		initFD, err := q2OpenGuestFile(task, "/init", linux.O_RDONLY|linux.O_CLOEXEC)
		if err != nil {
			return err
		}
		var fdBytes [4]byte
		hostarch.ByteOrder.PutUint32(fdBytes[:], uint32(initFD))
		fdArrAddr := runner.scratch + 600
		if _, err := task.CopyOutBytes(fdArrAddr, fdBytes[:]); err != nil {
			return err
		}
		if _, err := ckptInvokeSyscall(task, 427, arch.SyscallArguments{
			{Value: uintptr(ringFD)}, {Value: linux.IORING_REGISTER_FILES}, {Value: uintptr(fdArrAddr)}, {Value: 1},
		}); err != nil {
			return fmt.Errorf("REGISTER_FILES: %w", err)
		}

		pathAddr := runner.scratch + 512
		if _, err := task.CopyOutBytes(pathAddr, append([]byte("/slow/target"), 0)); err != nil {
			return err
		}
		if err := ckptPutSQE(task, sqesAddr, 0, linux.IOUringSqe{
			Opcode:          linux.IORING_OP_OPENAT,
			Flags:           linux.IOSQE_IO_HARDLINK,
			Fd:              linux.AT_FDCWD,
			AddrOrSpliceOff: uint64(pathAddr),
			UserData:        0x5411,
		}, linux.O_RDONLY, 0); err != nil {
			return err
		}
		if err := ckptPutSQE(task, sqesAddr, 1, linux.IOUringSqe{
			Opcode:           linux.IORING_OP_SOCKET,
			Flags:            linux.IOSQE_IO_HARDLINK,
			Fd:               linux.AF_UNIX,
			OffOrAddrOrCmdOp: uint64(linux.SOCK_STREAM),
			UserData:         0x5412,
		}, 0, 0); err != nil {
			return err
		}
		if err := ckptPutSQE(task, sqesAddr, 2, linux.IOUringSqe{
			Opcode:   linux.IORING_OP_FIXED_FD_INSTALL,
			Flags:    linux.IOSQE_FIXED_FILE,
			Fd:       0,
			UserData: 0x5413,
		}, 0, 0); err != nil {
			return err
		}
		if err := ckptPutU32(task, ringsAddr+hostarch.Addr(params.SqOff.Tail), 3); err != nil {
			return err
		}
		n, err := ckptInvokeSyscall(task, 426, arch.SyscallArguments{
			{Value: uintptr(ringFD)}, {Value: 3}, {Value: 0}, {Value: 0},
		})
		if err != nil || n != 3 {
			return fmt.Errorf("io_uring_enter(3,0) = (%d, %v)", n, err)
		}
		return nil
	})

	h.run(t, func(task *kernel.Task) error {
		defer ringFile.DecRef(task)
		var err error
		_, peerRings, err = mapRingFile(task, ringFile)
		return err
	})

	select {
	case <-openStarted:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for chain head OPENAT to reach OpenAt")
	}

	execInit(t, runner)

	runner.run(t, func(task *kernel.Task) error {
		postExecFDs = snapshotOpenFDs(task)
		return nil
	})

	releaseOpen()

	var cqes []linux.IOUringCqe
	done := h.sqpollTestRunAsync(func(task *kernel.Task) error {
		var err error
		cqes, err = waitRingCQEs(task, params, peerRings, 3)
		return err
	})
	deadline := time.Now().Add(5 * time.Second)
	for {
		select {
		case err := <-done:
			if err != nil {
				t.Fatalf("waitRingCQEs(3): %v", err)
			}
			goto gotAll3
		case <-time.After(5 * time.Millisecond):
			if time.Now().After(deadline) {
				t.Fatal("timed out waiting for hard-linked FIXED_FD_INSTALL CQE")
			}
			runner.pctx.Interrupt()
		}
	}
gotAll3:
	runner.run(t, func(task *kernel.Task) error {
		afterFDs = snapshotOpenFDs(task)
		return nil
	})

	got := map[uint64]linux.IOUringCqe{}
	for _, c := range cqes {
		got[c.UserData] = c
	}
	if instCQE, ok := got[0x5413]; !ok || instCQE.Res >= 0 {
		t.Fatalf("hard-linked FIXED_FD_INSTALL after exec CQE = %+v (all=%+v postFDs=%v afterFDs=%v), want Res < 0",
			instCQE, cqes, postExecFDs, afterFDs)
	}
	if !maps.Equal(postExecFDs, afterFDs) {
		t.Fatalf("post-exec FDTable mutated by hard-linked FIXED_FD_INSTALL: before=%v after=%v (CQEs=%+v)",
			postExecFDs, afterFDs, cqes)
	}
}

// TestIOUringSQPollOpenatAfterUnshareInstallsInSharedCreatorTable verifies
// that when a live SQPOLL creator calls unshare(CLONE_FILES) while a peer
// still shares the original creator FDTable (with no exec), off-task OPENAT
// installs a usable descriptor into that shared creator FDTable.
func TestIOUringSQPollOpenatAfterUnshareInstallsInSharedCreatorTable(t *testing.T) {
	h := bootCkptIOUringKernel(t, "iouring-sqpoll-unshare-shared-fdt")
	creator := spawnCkptPeerTask(t, h)

	var (
		params    linux.IOUringParams
		ringFD    int32
		ringsAddr hostarch.Addr
		sqesAddr  hostarch.Addr
		origFDT   *kernel.FDTable
	)
	creator.run(t, func(task *kernel.Task) error {
		var err error
		ringFD, params, ringsAddr, sqesAddr, err = ckptSetupRing(task, creator.scratch, 8, linux.IORING_SETUP_NO_SQARRAY|linux.IORING_SETUP_SQPOLL)
		if err != nil {
			return err
		}
		origFDT = task.FDTable()
		origFDT.IncRef()
		return nil
	})
	defer origFDT.DecRef(h.k.SupervisorContext())

	// Spawn a peer process sharing origFDT with creator.
	k := h.k
	plat := k.Platform.(*ckptTestPlatform)
	ls, err := limits.NewLinuxLimitSet()
	if err != nil {
		t.Fatalf("NewLinuxLimitSet: %v", err)
	}
	ls.SetUnchecked(limits.AS, limits.Limit{Cur: limits.Infinity, Max: limits.Infinity})
	mntns := creator.task.MountNamespace()
	mntns.IncRef()
	tg, tid, err := k.CreateProcess(kernel.CreateProcessArgs{
		Filename:             "/init",
		Argv:                 []string{"/init"},
		WorkingDirectory:     "/",
		Credentials:          creator.task.Credentials(),
		FDTable:              origFDT,
		MountNamespace:       mntns,
		Limits:               ls,
		MaxSymlinkTraversals: linux.MaxSymlinkTraversals,
		UTSNamespace:         k.RootUTSNamespace(),
		IPCNamespace:         k.RootIPCNamespace(),
		PIDNamespace:         k.RootPIDNamespace(),
		Origin:               kernel.OriginExec,
	})
	if err != nil {
		t.Fatalf("CreateProcess(sharedFDT peer): %v", err)
	}
	plat.mu.Lock()
	peerPctx := plat.contexts[len(plat.contexts)-1]
	plat.mu.Unlock()
	tg.Leader().Start(tid)
	peer := &ckptTaskHarness{k: k, task: tg.Leader(), pctx: peerPctx}

	// Creator unshares CLONE_FILES while peer retains origFDT, then submits
	// SQPOLL OPENAT("/init", O_RDONLY).
	var (
		cqe         linux.IOUringCqe
		creatorFDs  map[int32]struct{}
		peerHasFile bool
	)
	creator.run(t, func(task *kernel.Task) error {
		if _, err := ckptInvokeSyscall(task, ckptSysUnshare, arch.SyscallArguments{{Value: linux.CLONE_FILES}}); err != nil {
			return fmt.Errorf("unshare(CLONE_FILES): %w", err)
		}
		if task.FDTable() == origFDT {
			return fmt.Errorf("unshare(CLONE_FILES) did not replace creator FDTable")
		}
		pathAddr := creator.scratch + 512
		if _, err := task.CopyOutBytes(pathAddr, append([]byte("/init"), 0)); err != nil {
			return err
		}
		sqe := linux.IOUringSqe{
			Opcode:          linux.IORING_OP_OPENAT,
			Fd:              linux.AT_FDCWD,
			AddrOrSpliceOff: uint64(pathAddr),
			UserData:        0x5601,
		}
		if err := ckptPutSQE(task, sqesAddr, 0, sqe, linux.O_RDONLY, 0); err != nil {
			return err
		}
		if err := ckptPutU32(task, ringsAddr+hostarch.Addr(params.SqOff.Tail), 1); err != nil {
			return err
		}
		_, _ = ckptInvokeSyscall(task, 426, arch.SyscallArguments{
			{Value: uintptr(ringFD)}, {Value: 0}, {Value: 0}, {Value: linux.IORING_ENTER_SQ_WAKEUP},
		})
		var err error
		cqe, err = waitRingCQE(task, params, ringsAddr)
		if err != nil {
			return err
		}
		creatorFDs = snapshotOpenFDs(task)
		return nil
	})

	if cqe.UserData != 0x5601 || cqe.Res < 0 {
		t.Fatalf("SQPOLL OPENAT after unshare(CLONE_FILES) with shared peer table CQE = %+v, want Res >= 0", cqe)
	}
	if _, leakedToUnshared := creatorFDs[cqe.Res]; leakedToUnshared {
		t.Fatalf("SQPOLL OPENAT fd %d appeared in creator's unshared FDTable %v", cqe.Res, creatorFDs)
	}
	peer.run(t, func(task *kernel.Task) error {
		f := task.GetFile(cqe.Res)
		if f != nil {
			peerHasFile = true
			f.DecRef(task)
		}
		return nil
	})
	if !peerHasFile {
		t.Fatalf("peer sharing origFDT did not receive fd %d from SQPOLL OPENAT", cqe.Res)
	}
}
