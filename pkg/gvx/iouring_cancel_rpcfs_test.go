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
	"os"
	"path/filepath"
	"testing"
	"time"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
)

// TestIOUringCancelStalledRPCFSWorker cancels a worker that waits for a
// stalled rpcfs peer with ASYNC_CANCEL on a real ring. A READ sent nothing
// that changes state, so the cancellation made zero progress and the request
// must post -ECANCELED. Before the fix, rpcfs returned ERESTARTSYS on
// Abandoned and the engine posted -EINTR. A WRITE reached the peer and marked
// a side effect, so its outcome is unknown and it posts -EINTR.
func TestIOUringCancelStalledRPCFSWorker(t *testing.T) {
	for _, tc := range []struct {
		name   string
		opcode uint8
		flags  uint32
		want   int32
	}{
		{name: "read", opcode: linux.IORING_OP_READ, flags: linux.O_RDONLY, want: -int32(linuxerr.ECANCELED.Errno())},
		{name: "write", opcode: linux.IORING_OP_WRITE, flags: linux.O_WRONLY, want: -int32(linuxerr.EINTR.Errno())},
	} {
		t.Run(tc.name, func(t *testing.T) {
			testIOUringCancelStalledRPCFSWorker(t, tc.opcode, tc.flags, tc.want)
		})
	}
}

func testIOUringCancelStalledRPCFSWorker(t *testing.T, opcode uint8, openFlags uint32, want int32) {
	const (
		udTarget = 0x9101
		udCancel = 0x9102
		payload  = "0123456789abcdef"
	)
	hostDir := t.TempDir()
	hostPath := filepath.Join(hostDir, "data.txt")
	if err := os.WriteFile(hostPath, []byte(payload), 0o644); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	baseCli, _, _, err := openLocalRPCFSClient(hostDir, false)
	if err != nil {
		t.Fatalf("openLocalRPCFSClient: %v", err)
	}

	// The peer receives the call and never replies until the caller gives
	// up on it. It applies nothing.
	entered := make(chan struct{}, 4)
	stall := func(ctx context.Context) error {
		entered <- struct{}{}
		<-ctx.Done()
		return linuxerr.EINTR
	}
	cli := &hookRPCFSClient{
		Client: baseCli,
		onRead: func(ctx context.Context, rel string, off, length int64) ([]byte, error) {
			return nil, stall(ctx)
		},
		onWrite: func(ctx context.Context, rel string, off int64, data []byte) (int64, error) {
			return 0, stall(ctx)
		},
	}

	h := bootCkptIOUringKernel(t, "iouring-cancel-rpcfs")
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
		fileFD, err := q2OpenGuestFile(task, "/rpc/data.txt", openFlags)
		if err != nil {
			return err
		}
		bufAddr := h.scratch + 512
		if _, err := task.CopyOutBytes(bufAddr, []byte(payload)); err != nil {
			return err
		}
		return newQ2RawRing(ringFD, params, ringsAddr, sqesAddr, &sqTail).submit(task, linux.IOUringSqe{
			Opcode:           opcode,
			Fd:               fileFD,
			OffOrAddrOrCmdOp: 0,
			AddrOrSpliceOff:  uint64(bufAddr),
			Len:              uint32(len(payload)),
			UserData:         udTarget,
		}, 0)
	})

	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for the rpcfs peer to receive the call")
	}

	h.run(t, func(task *kernel.Task) error {
		if err := newQ2RawRing(ringFD, params, ringsAddr, sqesAddr, &sqTail).submit(task, linux.IOUringSqe{
			Opcode:          linux.IORING_OP_ASYNC_CANCEL,
			Fd:              -1,
			AddrOrSpliceOff: udTarget,
			UserData:        udCancel,
		}, 0); err != nil {
			return err
		}
		got := map[uint64]int32{}
		for len(got) < 2 {
			cqe, err := q2ReapOne(task, ringFD, params, ringsAddr, &cqHead)
			if err != nil {
				return err
			}
			if _, dup := got[cqe.UserData]; dup {
				return fmt.Errorf("second CQE for ud=%#x: %+v", cqe.UserData, cqe)
			}
			got[cqe.UserData] = cqe.Res
		}
		if res, ok := got[udCancel]; !ok || res != -int32(linuxerr.EALREADY.Errno()) {
			return fmt.Errorf("ASYNC_CANCEL CQEs = %v, want ud=%#x res=-EALREADY for a running worker", got, udCancel)
		}
		if res, ok := got[udTarget]; !ok || res != want {
			return fmt.Errorf("cancelled request CQEs = %v, want ud=%#x res=%d", got, udTarget, want)
		}
		return vetoExpectNoMoreCQEs(task, params, ringsAddr, cqHead)
	})

	if raw, err := os.ReadFile(hostPath); err != nil || string(raw) != payload {
		t.Fatalf("host file = (%q, %v), want %q", raw, err, payload)
	}
}
