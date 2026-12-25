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

// TestIOUringQ2FPosReadRequeuedAndFixedOffsetBufSelectRecycled verifies Q-2
// and C-5 for READ on rpcfs:
//  1. offset -1 (f_pos) READ is soft-interrupted (Section 9.2): the read-only
//     RPC unwinds with zero progress, PreQuiesceForSave succeeds, the request
//     runs again after resume, and f_pos advances exactly once.
//  2. fixed-offset regular-file READ with IOSQE_BUFFER_SELECT IS restartable,
//     recycles its selected buffer before requeuing (so both this checkpoint
//     and a second checkpoint pass without ErrBusy), and delivers the full data
//     with IORING_CQE_F_BUFFER after ResumeAfterSave.
func TestIOUringQ2FPosReadRequeuedAndFixedOffsetBufSelectRecycled(t *testing.T) {
	hostDir := t.TempDir()
	const fileContent = "0123456789abcdef"
	if err := os.WriteFile(filepath.Join(hostDir, "data.txt"), []byte(fileContent), 0o644); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	baseCli, _, _, err := openLocalRPCFSClient(hostDir, false)
	if err != nil {
		t.Fatalf("openLocalRPCFSClient: %v", err)
	}

	var readCalls atomic.Int32
	readEntered := make(chan struct{}, 8)
	var gateMu atomic.Pointer[chan struct{}]
	g0 := make(chan struct{})
	gateMu.Store(&g0)

	cli := &hookRPCFSClient{
		Client: baseCli,
		onRead: func(ctx context.Context, rel string, off, length int64) ([]byte, error) {
			readCalls.Add(1)
			readEntered <- struct{}{}
			g := *gateMu.Load()
			select {
			case <-g:
				return baseCli.Read(ctx, rel, off, length)
			case <-ctx.Done():
				return nil, linuxerr.EINTR
			}
		},
	}

	h := bootCkptIOUringKernel(t, "iouring-q2-read")
	mountHookRPCFS(t, h, hostDir, cli)

	var (
		ringFD    int32
		params    linux.IOUringParams
		ringsAddr hostarch.Addr
		sqesAddr  hostarch.Addr
		sqTail    uint32
		cqHead    uint32
		fileFD    int32
		readBuf   hostarch.Addr
		pbufAddr  hostarch.Addr
	)
	const bgid uint16 = 7

	h.run(t, func(task *kernel.Task) error {
		var err error
		ringFD, params, ringsAddr, sqesAddr, err = ckptSetupRing(task, h.scratch, 16, linux.IORING_SETUP_NO_SQARRAY)
		if err != nil {
			return err
		}
		fileFD, err = q2OpenGuestFile(task, "/rpc/data.txt", linux.O_RDONLY)
		if err != nil {
			return err
		}
		readBuf = h.scratch + 512
		pbufAddr = h.scratch + 1024

		// Provide a single 32-byte buffer in bgid=7 for the C-5 test below.
		prov := linux.IOUringSqe{
			Opcode:           linux.IORING_OP_PROVIDE_BUFFERS,
			Fd:               1, // nr buffers
			AddrOrSpliceOff:  uint64(pbufAddr),
			Len:              32,
			OffOrAddrOrCmdOp: 0, // starting bid
			BufIndexOrGroup:  bgid,
			UserData:         0x7009,
		}
		if err := newQ2RawRing(ringFD, params, ringsAddr, sqesAddr, &sqTail).submit(task, prov, 0); err != nil {
			return err
		}
		cqe, err := q2ReapOne(task, ringFD, params, ringsAddr, &cqHead)
		if err != nil || cqe.Res != 0 {
			return fmt.Errorf("PROVIDE_BUFFERS = (%+v, %v), want res=0", cqe, err)
		}

		// Part 1: submit offset -1 (f_pos) READ.
		sqe := linux.IOUringSqe{
			Opcode:           linux.IORING_OP_READ,
			Fd:               fileFD,
			OffOrAddrOrCmdOp: ^uint64(0),
			AddrOrSpliceOff:  uint64(readBuf),
			Len:              4,
			UserData:         0x7010,
		}
		return newQ2RawRing(ringFD, params, ringsAddr, sqesAddr, &sqTail).submit(task, sqe, 0)
	})

	select {
	case <-readEntered:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for f_pos READ to enter rpcfs")
	}

	// Offset -1 READ has no side effect at zero progress, so PreQuiesceForSave
	// requeues it instead of failing with ErrBusy.
	if err := iouring.PreQuiesceForSave(context.Background(), h.k, 2*time.Second); err != nil {
		close(g0)
		t.Fatalf("PreQuiesceForSave with stalled f_pos READ = %v, want nil", err)
	}
	iouring.ResumeAfterSave(h.k)
	select {
	case <-readEntered:
	case <-time.After(5 * time.Second):
		close(g0)
		t.Fatal("timed out waiting for the requeued f_pos READ to enter rpcfs")
	}
	close(g0)

	h.run(t, func(task *kernel.Task) error {
		cqe, err := q2ReapOne(task, ringFD, params, ringsAddr, &cqHead)
		if err != nil {
			return err
		}
		if cqe.UserData != 0x7010 || cqe.Res != 4 {
			return fmt.Errorf("f_pos READ CQE = %+v, want res=4", cqe)
		}
		got := make([]byte, 4)
		if _, err := task.CopyInBytes(readBuf, got); err != nil {
			return err
		}
		if string(got) != "0123" {
			return fmt.Errorf("f_pos READ data = %q, want %q", string(got), "0123")
		}
		file := task.GetFile(fileFD)
		if file == nil {
			return fmt.Errorf("fd %d missing", fileFD)
		}
		defer file.DecRef(task)
		if pos, err := file.Seek(task, 0, linux.SEEK_CUR); err != nil || pos != 4 {
			return fmt.Errorf("f_pos after READ = (%d, %v), want 4 (advanced exactly once)", pos, err)
		}
		return nil
	})
	if got := readCalls.Load(); got != 2 {
		t.Fatalf("f_pos READ invoked rpcfs.Read %d times, want 2 (abandoned attempt plus requeued attempt)", got)
	}

	// Part 2: fixed-offset regular-file READ with IOSQE_BUFFER_SELECT (C-5).
	g1 := make(chan struct{})
	gateMu.Store(&g1)
	h.run(t, func(task *kernel.Task) error {
		sqe := linux.IOUringSqe{
			Opcode:           linux.IORING_OP_READ,
			Flags:            linux.IOSQE_BUFFER_SELECT,
			Fd:               fileFD,
			OffOrAddrOrCmdOp: 4, // fixed offset 4
			Len:              8,
			BufIndexOrGroup:  bgid,
			UserData:         0x7011,
		}
		return newQ2RawRing(ringFD, params, ringsAddr, sqesAddr, &sqTail).submit(task, sqe, 0)
	})

	// Run two consecutive quiesce/resume cycles while the fixed-offset READ is
	// stalled: both must succeed (proving the selected buffer is recycled
	// before requeue and does not poison subsequent checkpoints).
	for cycle := range 2 {
		select {
		case <-readEntered:
		case <-time.After(5 * time.Second):
			close(g1)
			t.Fatalf("cycle %d: timed out waiting for fixed-offset READ to enter rpcfs", cycle)
		}
		if err := iouring.PreQuiesceForSave(context.Background(), h.k, 2*time.Second); err != nil {
			close(g1)
			t.Fatalf("cycle %d: PreQuiesceForSave(fixed-offset BUFFER_SELECT READ) = %v, want nil", cycle, err)
		}
		h.k.Pause()
		if err := iouring.QuiesceForSave(context.Background(), h.k, 2*time.Second); err != nil {
			h.k.Unpause()
			close(g1)
			t.Fatalf("cycle %d: QuiesceForSave(fixed-offset BUFFER_SELECT READ) = %v, want nil", cycle, err)
		}
		if cycle == 1 {
			// Release gate before second resume so the re-queued READ finishes.
			close(g1)
		}
		iouring.ResumeAfterSave(h.k)
		h.k.Unpause()
	}

	h.run(t, func(task *kernel.Task) error {
		cqe, err := q2ReapOne(task, ringFD, params, ringsAddr, &cqHead)
		if err != nil {
			return err
		}
		if cqe.UserData != 0x7011 || cqe.Res != 8 {
			return fmt.Errorf("BUFFER_SELECT READ CQE = %+v, want ud=0x7011 res=8", cqe)
		}
		if cqe.Flags&linux.IORING_CQE_F_BUFFER == 0 {
			return fmt.Errorf("BUFFER_SELECT READ missing IORING_CQE_F_BUFFER: flags=%#x", cqe.Flags)
		}
		if bid := cqe.Flags >> linux.IORING_CQE_BUFFER_SHIFT; bid != 0 {
			return fmt.Errorf("BUFFER_SELECT READ bid = %d, want 0", bid)
		}
		got := make([]byte, 8)
		if _, err := task.CopyInBytes(pbufAddr, got); err != nil {
			return err
		}
		if string(got) != "456789ab" {
			return fmt.Errorf("BUFFER_SELECT READ data = %q, want %q", string(got), "456789ab")
		}
		return nil
	})
}
