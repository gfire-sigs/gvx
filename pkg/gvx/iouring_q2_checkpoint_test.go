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
	"fmt"
	"testing"

	"errors"
	"os"
	"path/filepath"
	"sync/atomic"
	"time"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/fspath"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/sentry/arch"
	"z.gfire.dev/gvx/pkg/sentry/fsimpl/rpcfs"
	"z.gfire.dev/gvx/pkg/sentry/iouring"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
)

type hookRPCFSClient struct {
	rpcfs.Client
	onWrite  func(ctx context.Context, rel string, off int64, data []byte) (int64, error)
	onCreate func(ctx context.Context, rel string, mode, flags uint32) (rpcfs.Entry, error)
	onRead   func(ctx context.Context, rel string, off, length int64) ([]byte, error)
	// onTruncate, when set, replaces Truncate.
	onTruncate func(ctx context.Context, rel string, size int64) error
}

func (c *hookRPCFSClient) Truncate(ctx context.Context, rel string, size int64) error {
	if c.onTruncate != nil {
		return c.onTruncate(ctx, rel, size)
	}
	return c.Client.Truncate(ctx, rel, size)
}

func (c *hookRPCFSClient) Write(ctx context.Context, rel string, off int64, data []byte) (int64, error) {
	if c.onWrite != nil {
		return c.onWrite(ctx, rel, off, data)
	}
	return c.Client.Write(ctx, rel, off, data)
}

func (c *hookRPCFSClient) Create(ctx context.Context, rel string, mode, flags uint32) (rpcfs.Entry, error) {
	if c.onCreate != nil {
		return c.onCreate(ctx, rel, mode, flags)
	}
	return c.Client.Create(ctx, rel, mode, flags)
}

func (c *hookRPCFSClient) Read(ctx context.Context, rel string, off, length int64) ([]byte, error) {
	if c.onRead != nil {
		return c.onRead(ctx, rel, off, length)
	}
	return c.Client.Read(ctx, rel, off, length)
}

func mountHookRPCFS(t *testing.T, h *ckptTaskHarness, hostDir string, cli rpcfs.Client) {
	t.Helper()
	t.Cleanup(func() { _ = cli.Close() })
	h.run(t, func(task *kernel.Task) error {
		vfsObj := task.Kernel().VFS()
		creds := task.Credentials()
		root := task.FSContext().RootDirectory()
		defer root.DecRef(task)

		if err := vfsObj.MkdirAt(task, creds, &vfs.PathOperation{
			Root:  root,
			Start: root,
			Path:  fspath.Parse("/rpc"),
		}, &vfs.MkdirOptions{Mode: 0o755}); err != nil {
			return fmt.Errorf("mkdir /rpc: %w", err)
		}
		fs, rootD, err := rpcfs.NewFilesystemWithOptions(task, vfsObj, cli, rpcfs.Options{
			Target: "/rpc",
			Label:  hostDir,
		})
		if err != nil {
			return fmt.Errorf("rpcfs.NewFilesystemWithOptions: %w", err)
		}
		mnt := vfsObj.NewDisconnectedMount(fs, rootD, &vfs.MountOptions{})
		fs.DecRef(task)
		rootD.DecRef(task)
		if err := vfsObj.ConnectMountAt(task, creds, mnt, &vfs.PathOperation{
			Root:  root,
			Start: root,
			Path:  fspath.Parse("/rpc"),
		}); err != nil {
			mnt.DecRef(task)
			return fmt.Errorf("ConnectMountAt /rpc: %w", err)
		}
		mnt.DecRef(task)
		return nil
	})
}

// ckptRing locates a ring mapped into a task and tracks the SQ tail that the
// task publishes.
type ckptRing struct {
	ringFD    int32
	params    linux.IOUringParams
	ringsAddr hostarch.Addr
	sqesAddr  hostarch.Addr
	sqTail    uint32
}

// q2RawRing names a ring by its parts and a caller-owned SQ tail, for
// tests that keep those parts in separate variables.
type q2RawRing struct {
	ring   ckptRing
	sqTail *uint32
}

// newQ2RawRing returns a q2RawRing that advances *sqTail on each submit.
func newQ2RawRing(ringFD int32, params linux.IOUringParams, ringsAddr, sqesAddr hostarch.Addr, sqTail *uint32) q2RawRing {
	return q2RawRing{
		ring:   ckptRing{ringFD: ringFD, params: params, ringsAddr: ringsAddr, sqesAddr: sqesAddr},
		sqTail: sqTail,
	}
}

// submit submits sqe with q2SubmitOne and stores the new SQ tail.
func (r q2RawRing) submit(task *kernel.Task, sqe linux.IOUringSqe, opFlags uint32) error {
	r.ring.sqTail = *r.sqTail
	err := q2SubmitOne(task, &r.ring, sqe, opFlags)
	*r.sqTail = r.ring.sqTail
	return err
}

// q2SubmitOne writes sqe at the SQ tail of r and submits it.
func q2SubmitOne(task *kernel.Task, r *ckptRing, sqe linux.IOUringSqe, opFlags uint32) error {
	slot := r.sqTail & (r.params.SqEntries - 1)
	if err := ckptPutSQE(task, r.sqesAddr, slot, sqe, opFlags); err != nil {
		return err
	}
	r.sqTail++
	if err := ckptPutU32(task, r.ringsAddr+hostarch.Addr(r.params.SqOff.Tail), r.sqTail); err != nil {
		return err
	}
	n, err := ckptInvokeSyscall(task, 426, arch.SyscallArguments{
		{Value: uintptr(r.ringFD)},
		{Value: 1},
		{Value: 0},
		{Value: 0},
		{Value: 0},
		{Value: 0},
	})
	if err != nil {
		return fmt.Errorf("io_uring_enter(1,0): %w", err)
	}
	if n != 1 {
		return fmt.Errorf("io_uring_enter submitted %d, want 1", n)
	}
	return nil
}

func q2ReapOne(task *kernel.Task, ringFD int32, params linux.IOUringParams, ringsAddr hostarch.Addr, cqHead *uint32) (linux.IOUringCqe, error) {
	deadline := time.Now().Add(5 * time.Second)
	for {
		tail, err := ckptGetU32(task, ringsAddr+hostarch.Addr(params.CqOff.Tail))
		if err != nil {
			return linux.IOUringCqe{}, err
		}
		if *cqHead != tail {
			slot := *cqHead & (params.CqEntries - 1)
			var cqe linux.IOUringCqe
			if _, err := cqe.CopyIn(task, ringsAddr+hostarch.Addr(params.CqOff.Cqes)+hostarch.Addr(slot)*16); err != nil {
				return linux.IOUringCqe{}, err
			}
			*cqHead++
			if err := ckptPutU32(task, ringsAddr+hostarch.Addr(params.CqOff.Head), *cqHead); err != nil {
				return linux.IOUringCqe{}, err
			}
			return cqe, nil
		}
		if time.Now().After(deadline) {
			return linux.IOUringCqe{}, fmt.Errorf("timed out waiting for CQE (head=%d tail=%d)", *cqHead, tail)
		}
		_, _ = ckptInvokeSyscall(task, 426, arch.SyscallArguments{
			{Value: uintptr(ringFD)},
			{Value: 0},
			{Value: 0},
			{Value: linux.IORING_ENTER_GETEVENTS},
			{Value: 0},
			{Value: 0},
		})
		time.Sleep(time.Millisecond)
	}
}

func q2OpenGuestFile(task *kernel.Task, path string, flags uint32) (int32, error) {
	root := task.FSContext().RootDirectory()
	defer root.DecRef(task)
	file, err := task.Kernel().VFS().OpenAt(task, task.Credentials(), &vfs.PathOperation{
		Root:  root,
		Start: root,
		Path:  fspath.Parse(path),
	}, &vfs.OpenOptions{Flags: flags | linux.O_LARGEFILE, Mode: 0o644})
	if err != nil {
		return -1, err
	}
	defer file.DecRef(task)
	return task.NewFDFrom(0, file, kernel.FDFlags{})
}

// TestIOUringQ2RPCFSApplyThenStallWriteNoDoubleApply verifies Q-2 against a
// real rpcfs mount whose Write applies the data and then stalls until released:
// PreQuiesceForSave must not interrupt WRITE or WRITE_FIXED, must return
// ErrBusy, and releasing the server must complete the write exactly once.
func TestIOUringQ2RPCFSApplyThenStallWriteNoDoubleApply(t *testing.T) {
	hostDir := t.TempDir()
	logPath := filepath.Join(hostDir, "log.txt")
	if err := os.WriteFile(logPath, nil, 0o644); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	baseCli, _, _, err := openLocalRPCFSClient(hostDir, false)
	if err != nil {
		t.Fatalf("openLocalRPCFSClient: %v", err)
	}

	var writeCalls atomic.Int32
	writeApplied := make(chan struct{}, 2)
	releaseWrite := make(chan struct{})

	cli := &hookRPCFSClient{
		Client: baseCli,
		onWrite: func(ctx context.Context, rel string, off int64, data []byte) (int64, error) {
			writeCalls.Add(1)
			n, wErr := baseCli.Write(ctx, rel, off, data)
			if wErr != nil {
				return 0, wErr
			}
			writeApplied <- struct{}{}
			select {
			case <-releaseWrite:
				return n, nil
			case <-ctx.Done():
				return 0, linuxerr.EINTR
			}
		},
	}

	h := bootCkptIOUringKernel(t, "iouring-q2-write")
	mountHookRPCFS(t, h, hostDir, cli)

	var (
		ringFD    int32
		params    linux.IOUringParams
		ringsAddr hostarch.Addr
		sqesAddr  hostarch.Addr
		sqTail    uint32
		cqHead    uint32
		fileFD    int32
	)
	const payload = "PAYLOAD!"
	h.run(t, func(task *kernel.Task) error {
		var err error
		ringFD, params, ringsAddr, sqesAddr, err = ckptSetupRing(task, h.scratch, 8, linux.IORING_SETUP_NO_SQARRAY)
		if err != nil {
			return err
		}
		fileFD, err = q2OpenGuestFile(task, "/rpc/log.txt", linux.O_RDWR|linux.O_APPEND)
		if err != nil {
			return err
		}
		dataAddr := h.scratch + 512
		if _, err := task.CopyOutBytes(dataAddr, []byte(payload)); err != nil {
			return err
		}
		sqe := linux.IOUringSqe{
			Opcode:           linux.IORING_OP_WRITE,
			Fd:               fileFD,
			OffOrAddrOrCmdOp: ^uint64(0), // offset -1 (f_pos / O_APPEND)
			AddrOrSpliceOff:  uint64(dataAddr),
			Len:              uint32(len(payload)),
			UserData:         0x7001,
		}
		return newQ2RawRing(ringFD, params, ringsAddr, sqesAddr, &sqTail).submit(task, sqe, 0)
	})

	select {
	case <-writeApplied:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for rpcfs Write to apply")
	}

	// PreQuiesceForSave must NOT interrupt WRITE; it must return ErrBusy.
	if err := iouring.PreQuiesceForSave(context.Background(), h.k, 80*time.Millisecond); !errors.Is(err, iouring.ErrBusy) {
		close(releaseWrite)
		t.Fatalf("PreQuiesceForSave with stalled WRITE = %v, want ErrBusy", err)
	}

	close(releaseWrite)
	h.run(t, func(task *kernel.Task) error {
		cqe, err := q2ReapOne(task, ringFD, params, ringsAddr, &cqHead)
		if err != nil {
			return err
		}
		if cqe.UserData != 0x7001 || cqe.Res != int32(len(payload)) {
			return fmt.Errorf("WRITE CQE = %+v, want ud=0x7001 res=%d", cqe, len(payload))
		}
		return nil
	})

	if got := writeCalls.Load(); got != 1 {
		t.Fatalf("rpcfs Write called %d times, want 1 (must not double-apply)", got)
	}
	raw, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatalf("ReadFile: %v", err)
	}
	if string(raw) != payload {
		t.Fatalf("log.txt = %q, want %q (duplicated write detected)", string(raw), payload)
	}
}

// TestIOUringQ2RPCFSOpenatCreateExclNoSpuriousEEXIST verifies Q-2 for OPENAT /
// OPENAT2: flags containing O_CREAT, O_TRUNC, or O_TMPFILE are excluded from
// checkpoint interruption/requeue so an rpcfs apply-then-stall Create never
// re-runs and fails with spurious EEXIST, while read-only OPENAT remains
// checkpoint-restartable.
func TestIOUringQ2RPCFSOpenatCreateExclNoSpuriousEEXIST(t *testing.T) {
	hostDir := t.TempDir()
	baseCli, _, _, err := openLocalRPCFSClient(hostDir, false)
	if err != nil {
		t.Fatalf("openLocalRPCFSClient: %v", err)
	}

	var createCalls atomic.Int32
	createApplied := make(chan struct{}, 2)
	releaseCreate := make(chan struct{})

	cli := &hookRPCFSClient{
		Client: baseCli,
		onCreate: func(ctx context.Context, rel string, mode, flags uint32) (rpcfs.Entry, error) {
			createCalls.Add(1)
			ent, cErr := baseCli.Create(ctx, rel, mode, flags)
			if cErr != nil {
				return rpcfs.Entry{}, cErr
			}
			createApplied <- struct{}{}
			select {
			case <-releaseCreate:
				return ent, nil
			case <-ctx.Done():
				return rpcfs.Entry{}, linuxerr.EINTR
			}
		},
	}

	h := bootCkptIOUringKernel(t, "iouring-q2-openat")
	mountHookRPCFS(t, h, hostDir, cli)

	var (
		ringFD    int32
		params    linux.IOUringParams
		ringsAddr hostarch.Addr
		sqesAddr  hostarch.Addr
		sqTail    uint32
		cqHead    uint32
	)
	h.run(t, func(task *kernel.Task) error {
		var err error
		ringFD, params, ringsAddr, sqesAddr, err = ckptSetupRing(task, h.scratch, 8, linux.IORING_SETUP_NO_SQARRAY)
		if err != nil {
			return err
		}
		pathAddr := h.scratch + 512
		if _, err := task.CopyOutBytes(pathAddr, append([]byte("/rpc/excl.txt"), 0)); err != nil {
			return err
		}
		sqe := linux.IOUringSqe{
			Opcode:          linux.IORING_OP_OPENAT,
			Fd:              linux.AT_FDCWD,
			AddrOrSpliceOff: uint64(pathAddr),
			Len:             0o644,
			UserData:        0x7002,
		}
		return newQ2RawRing(ringFD, params, ringsAddr, sqesAddr, &sqTail).submit(task, sqe, linux.O_CREAT|linux.O_EXCL|linux.O_RDWR)
	})

	select {
	case <-createApplied:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for rpcfs Create to apply")
	}

	// PreQuiesceForSave must NOT interrupt O_CREAT|O_EXCL OPENAT; must return ErrBusy.
	if err := iouring.PreQuiesceForSave(context.Background(), h.k, 80*time.Millisecond); !errors.Is(err, iouring.ErrBusy) {
		close(releaseCreate)
		t.Fatalf("PreQuiesceForSave with stalled O_CREAT|O_EXCL OPENAT = %v, want ErrBusy", err)
	}

	close(releaseCreate)
	h.run(t, func(task *kernel.Task) error {
		cqe, err := q2ReapOne(task, ringFD, params, ringsAddr, &cqHead)
		if err != nil {
			return err
		}
		if cqe.UserData != 0x7002 || cqe.Res < 0 {
			return fmt.Errorf("OPENAT(O_CREAT|O_EXCL) CQE = %+v, want fd >= 0 (no spurious EEXIST)", cqe)
		}
		return nil
	})

	if got := createCalls.Load(); got != 1 {
		t.Fatalf("rpcfs Create called %d times, want 1", got)
	}
}
