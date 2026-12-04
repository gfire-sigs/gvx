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
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/fspath"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/sentry/iouring"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/sentry/memmap"
	"z.gfire.dev/gvx/pkg/sentry/state/stateio"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
)

// vetoWaitRunningWorkers waits until k has want running io_uring workers.
func vetoWaitRunningWorkers(t *testing.T, k *kernel.Kernel, want int) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for iouring.SandboxStats(k).Workers != want {
		if time.Now().After(deadline) {
			t.Fatalf("running workers = %d, want %d", iouring.SandboxStats(k).Workers, want)
		}
		time.Sleep(time.Millisecond)
	}
}

// vetoCheckpointAndRestore runs the Sandbox.Checkpoint io_uring sequence on h
// with LeaveRunning semantics (phase-1 quiesce, Kernel.Pause, phase-2 quiesce,
// SaveTo, resume) and restores the saved image into a new kernel.
func vetoCheckpointAndRestore(t *testing.T, h *ckptTaskHarness, name string) *ckptTaskHarness {
	t.Helper()
	ctx := context.Background()
	if err := iouring.PreQuiesceForSave(ctx, h.k, 2*time.Second); err != nil {
		t.Fatalf("PreQuiesceForSave = %v, want nil (a blocked worker must not veto checkpoint)", err)
	}
	sctx := h.k.SupervisorContext()
	h.k.Pause()
	if err := h.k.ReceiveTaskStatesChecked(); err != nil {
		iouring.ResumeAfterSave(h.k)
		h.k.Unpause()
		t.Fatalf("ReceiveTaskStatesChecked: %v", err)
	}
	if err := iouring.QuiesceForSave(ctx, h.k, time.Second); err != nil {
		h.k.Unpause()
		t.Fatalf("QuiesceForSave: %v", err)
	}
	if st := iouring.SandboxStats(h.k); st.Workers != 0 {
		iouring.ResumeAfterSave(h.k)
		h.k.Unpause()
		t.Fatalf("running workers after quiesce = %d, want 0", st.Workers)
	}
	var stateBuf, pagesMetaBuf, pagesBuf bufWriteCloser
	if err := h.k.SaveTo(
		sctx,
		&stateBuf,
		&pagesMetaBuf,
		stateio.NewIOWriter(&pagesBuf, 256<<10, 64, 4),
		true,
		true,
		nil,
		vfs.PrepareSaveOptions{},
		nil,
	); err != nil {
		iouring.ResumeAfterSave(h.k)
		h.k.Unpause()
		t.Fatalf("SaveTo: %v", err)
	}
	h.k.BeforeResume(sctx)
	iouring.ResumeAfterSave(h.k)
	h.k.Unpause()
	h.k.OnCheckpointAttempt(nil)
	return restoreCkptTestKernel(t, name, stateBuf.Bytes(), pagesMetaBuf.Bytes(), pagesBuf.Bytes())
}

// vetoExpectNoMoreCQEs fails when the CQ holds a CQE beyond head.
func vetoExpectNoMoreCQEs(task *kernel.Task, params linux.IOUringParams, ringsAddr hostarch.Addr, head uint32) error {
	tail, err := ckptGetU32(task, ringsAddr+hostarch.Addr(params.CqOff.Tail))
	if err != nil {
		return err
	}
	if tail != head {
		return fmt.Errorf("CQ tail = %d, want %d (duplicate completion)", tail, head)
	}
	return nil
}

// TestIOUringCheckpointFIFOCreateOpenRequeuedAcrossRestore verifies that a
// guest OPENAT(O_WRONLY|O_CREAT|O_TRUNC) blocked on a FIFO without a reader
// does not veto checkpoint (Section 9.2). Before soft interruption, quiesce
// never interrupted this non-idempotent open, so PreQuiesceForSave returned
// ErrBusy. Now the open unwinds with no side effect, is requeued, and completes
// exactly once on both the resumed and the restored kernel.
func TestIOUringCheckpointFIFOCreateOpenRequeuedAcrossRestore(t *testing.T) {
	h := bootCkptIOUringKernel(t, "iouring-veto-fifo")

	var (
		ringFD    int32
		params    linux.IOUringParams
		ringsAddr hostarch.Addr
		sqesAddr  hostarch.Addr
		sqTail    uint32
	)
	const ud = 0x8001
	h.run(t, func(task *kernel.Task) error {
		root := task.FSContext().RootDirectory()
		defer root.DecRef(task)
		if err := task.Kernel().VFS().MknodAt(task, task.Credentials(), &vfs.PathOperation{
			Root:  root,
			Start: root,
			Path:  fspath.Parse("/fifo"),
		}, &vfs.MknodOptions{Mode: linux.S_IFIFO | 0o600}); err != nil {
			return fmt.Errorf("mknod /fifo: %w", err)
		}
		var err error
		ringFD, params, ringsAddr, sqesAddr, err = ckptSetupRing(task, h.scratch, 8, linux.IORING_SETUP_NO_SQARRAY)
		if err != nil {
			return err
		}
		pathAddr := h.scratch + 512
		if _, err := task.CopyOutBytes(pathAddr, append([]byte("/fifo"), 0)); err != nil {
			return err
		}
		sqe := linux.IOUringSqe{
			Opcode:          linux.IORING_OP_OPENAT,
			Fd:              linux.AT_FDCWD,
			AddrOrSpliceOff: uint64(pathAddr),
			Len:             0o644,
			UserData:        ud,
		}
		return q2SubmitOne(task, ringFD, params, ringsAddr, sqesAddr, &sqTail, sqe, linux.O_WRONLY|linux.O_CREAT|linux.O_TRUNC)
	})
	vetoWaitRunningWorkers(t, h.k, 1)

	restored := vetoCheckpointAndRestore(t, h, "iouring-veto-fifo")

	// Both kernels hold the requeued open. Opening the read end lets it finish
	// with one CQE carrying a descriptor for the unchanged FIFO.
	for _, k := range []*ckptTaskHarness{h, restored} {
		k.run(t, func(task *kernel.Task) error {
			rfd, err := q2OpenGuestFile(task, "/fifo", linux.O_RDONLY|linux.O_NONBLOCK)
			if err != nil {
				return fmt.Errorf("open /fifo for reading: %w", err)
			}
			var cqHead uint32
			cqe, err := q2ReapOne(task, ringFD, params, ringsAddr, &cqHead)
			if err != nil {
				return err
			}
			if cqe.UserData != ud || cqe.Res < 0 {
				return fmt.Errorf("OPENAT(O_CREAT|O_TRUNC) on FIFO CQE = %+v, want fd >= 0", cqe)
			}
			file := task.GetFile(cqe.Res)
			if file == nil {
				return fmt.Errorf("CQE fd %d is not installed", cqe.Res)
			}
			st, err := file.Stat(task, vfs.StatOptions{Mask: linux.STATX_TYPE})
			file.DecRef(task)
			if err != nil {
				return err
			}
			if st.Mode&linux.S_IFMT != linux.S_IFIFO {
				return fmt.Errorf("opened file mode = %#o, want S_IFIFO", st.Mode)
			}
			if f := task.FDTable().Remove(task, rfd); f != nil {
				f.DecRef(task)
			}
			return vetoExpectNoMoreCQEs(task, params, ringsAddr, cqHead)
		})
	}
}

// TestIOUringRPCFSMultiChunkWriteStopsAtChunkBoundary verifies the rpcfs side
// of Section 9.2 with a real rpcfs client and a real ring: a soft-interrupted
// WRITE keeps its in-flight chunk until the peer replies, sends no further
// chunk, and completes with the confirmed count. Before soft interruption the
// worker sent the second chunk to a stalled peer, so checkpoint stayed busy
// and the CQE never arrived.
func TestIOUringRPCFSMultiChunkWriteStopsAtChunkBoundary(t *testing.T) {
	const (
		chunk   = 64 << 10 // rpcfs default chunk for clients without ChunkSizer
		total   = 2 * chunk
		ud      = 0x8101
		dataLen = total
	)
	hostDir := t.TempDir()
	hostPath := filepath.Join(hostDir, "data.bin")
	if err := os.WriteFile(hostPath, nil, 0o644); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	baseCli, _, _, err := openLocalRPCFSClient(hostDir, false)
	if err != nil {
		t.Fatalf("openLocalRPCFSClient: %v", err)
	}

	var writeCalls atomic.Int32
	firstEntered := make(chan struct{})
	releaseFirst := make(chan struct{})
	stallLater := make(chan struct{})
	t.Cleanup(func() { close(stallLater) })
	cli := &hookRPCFSClient{
		Client: baseCli,
		onWrite: func(ctx context.Context, rel string, off int64, data []byte) (int64, error) {
			if writeCalls.Add(1) == 1 {
				close(firstEntered)
				<-releaseFirst
				return baseCli.Write(ctx, rel, off, data)
			}
			// A later chunk meets a stalled peer that never applies it.
			select {
			case <-stallLater:
			case <-ctx.Done():
			}
			return 0, linuxerr.EINTR
		},
	}

	h := bootCkptIOUringKernel(t, "iouring-veto-rpcfs")
	mountHookRPCFS(t, h, hostDir, cli)

	var (
		ringFD    int32
		params    linux.IOUringParams
		ringsAddr hostarch.Addr
		sqesAddr  hostarch.Addr
		sqTail    uint32
	)
	payload := bytes.Repeat([]byte("0123456789abcdef"), dataLen/16)
	h.run(t, func(task *kernel.Task) error {
		var err error
		ringFD, params, ringsAddr, sqesAddr, err = ckptSetupRing(task, h.scratch, 8, linux.IORING_SETUP_NO_SQARRAY)
		if err != nil {
			return err
		}
		fileFD, err := q2OpenGuestFile(task, "/rpc/data.bin", linux.O_WRONLY)
		if err != nil {
			return err
		}
		buf, err := task.MemoryManager().MMap(task, memmap.MMapOpts{
			Length:   uint64(dataLen),
			Private:  true,
			Perms:    hostarch.ReadWrite,
			MaxPerms: hostarch.ReadWrite,
		})
		if err != nil {
			return err
		}
		if _, err := task.CopyOutBytes(buf, payload); err != nil {
			return err
		}
		sqe := linux.IOUringSqe{
			Opcode:           linux.IORING_OP_WRITE,
			Fd:               fileFD,
			OffOrAddrOrCmdOp: 0,
			AddrOrSpliceOff:  uint64(buf),
			Len:              uint32(dataLen),
			UserData:         ud,
		}
		return q2SubmitOne(task, ringFD, params, ringsAddr, sqesAddr, &sqTail, sqe, 0)
	})

	select {
	case <-firstEntered:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for the first rpcfs Write chunk")
	}

	// The first chunk is in flight at the peer: its outcome is unknown, so the
	// first attempt must stay busy instead of reporting -EINTR.
	if err := iouring.PreQuiesceForSave(context.Background(), h.k, 100*time.Millisecond); !errors.Is(err, iouring.ErrBusy) {
		close(releaseFirst)
		t.Fatalf("PreQuiesceForSave with an in-flight mutating RPC = %v, want ErrBusy", err)
	}
	close(releaseFirst)

	restored := vetoCheckpointAndRestore(t, h, "iouring-veto-rpcfs")

	for _, k := range []*ckptTaskHarness{h, restored} {
		k.run(t, func(task *kernel.Task) error {
			var cqHead uint32
			cqe, err := q2ReapOne(task, ringFD, params, ringsAddr, &cqHead)
			if err != nil {
				return err
			}
			if cqe.UserData != ud || cqe.Res != chunk {
				return fmt.Errorf("WRITE CQE = %+v, want ud=%#x res=%d (confirmed first chunk)", cqe, ud, chunk)
			}
			return vetoExpectNoMoreCQEs(task, params, ringsAddr, cqHead)
		})
	}

	if got := writeCalls.Load(); got != 1 {
		t.Fatalf("rpcfs Write called %d times, want 1 (no chunk after the soft interruption)", got)
	}
	raw, err := os.ReadFile(hostPath)
	if err != nil {
		t.Fatalf("ReadFile: %v", err)
	}
	if !bytes.Equal(raw, payload[:chunk]) {
		t.Fatalf("host file holds %d bytes, want exactly the first %d-byte chunk", len(raw), chunk)
	}
}
