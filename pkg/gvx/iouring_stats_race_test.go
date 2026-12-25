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
	"sync"
	"testing"
	"time"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/sentry/arch"
	"z.gfire.dev/gvx/pkg/sentry/iouring"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
)

// sysClose returns the close(2) number of the host architecture.
func sysClose() uintptr {
	if arch.Host == arch.ARM64 {
		return 57
	}
	return 3
}

// TestIOUringQuiesceProbeRacesNoCompletion runs SandboxStats and
// PreQuiesceForSave while worker OPENAT, WRITE, and READ requests on a tmpfs
// file complete. Under -race it verifies that quiesce reads only the
// eligibility that each worker attempt publishes. Before the fix, the pool
// evaluated the opcode predicates, which read Request.Args and Request.File,
// while finalizeCollect cleared them on the worker goroutine.
func TestIOUringQuiesceProbeRacesNoCompletion(t *testing.T) {
	const (
		rounds   = 200
		fileData = "0123456789abcdef"
	)
	h := bootCkptIOUringKernel(t, "iouring-quiesce-probe-race")

	var (
		ringFD    int32
		params    linux.IOUringParams
		ringsAddr hostarch.Addr
		sqesAddr  hostarch.Addr
		fileFD    int32
	)
	h.run(t, func(task *kernel.Task) error {
		if err := vetoWriteGuestFile(task, "/data", fileData); err != nil {
			return err
		}
		var err error
		fileFD, err = q2OpenGuestFile(task, "/data", linux.O_RDWR)
		if err != nil {
			return err
		}
		ringFD, params, ringsAddr, sqesAddr, err = ckptSetupRing(task, h.scratch, 8, linux.IORING_SETUP_NO_SQARRAY)
		return err
	})

	stop := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		for {
			select {
			case <-stop:
				return
			default:
				_ = iouring.SandboxStats(h.k)
			}
		}
	}()
	go func() {
		defer wg.Done()
		for {
			select {
			case <-stop:
				return
			default:
				if err := iouring.PreQuiesceForSave(context.Background(), h.k, time.Second); err == nil {
					iouring.ResumeAfterSave(h.k)
				}
			}
		}
	}()

	var sqTail, cqHead uint32
	h.run(t, func(task *kernel.Task) error {
		pathAddr := h.scratch + 1024
		if _, err := task.CopyOutBytes(pathAddr, append([]byte("/data"), 0)); err != nil {
			return err
		}
		bufAddr := h.scratch + 2048
		if _, err := task.CopyOutBytes(bufAddr, []byte(fileData)); err != nil {
			return err
		}
		for i := 0; i < rounds; i++ {
			var (
				sqe     linux.IOUringSqe
				opFlags uint32
			)
			switch i % 3 {
			case 0:
				sqe = linux.IOUringSqe{Opcode: linux.IORING_OP_OPENAT, Fd: linux.AT_FDCWD, AddrOrSpliceOff: uint64(pathAddr)}
				opFlags = linux.O_RDONLY
			case 1:
				sqe = linux.IOUringSqe{Opcode: linux.IORING_OP_WRITE, Fd: fileFD, AddrOrSpliceOff: uint64(bufAddr), Len: uint32(len(fileData))}
			default:
				sqe = linux.IOUringSqe{Opcode: linux.IORING_OP_READ, Fd: fileFD, AddrOrSpliceOff: uint64(bufAddr), Len: uint32(len(fileData))}
			}
			sqe.Flags = linux.IOSQE_ASYNC
			sqe.UserData = uint64(i)
			if err := newQ2RawRing(ringFD, params, ringsAddr, sqesAddr, &sqTail).submit(task, sqe, opFlags); err != nil {
				return err
			}
			cqe, err := q2ReapOne(task, ringFD, params, ringsAddr, &cqHead)
			if err != nil {
				return err
			}
			if cqe.UserData != uint64(i) || cqe.Res < 0 {
				return fmt.Errorf("opcode %d round %d CQE = %+v, want success", sqe.Opcode, i, cqe)
			}
			if sqe.Opcode == linux.IORING_OP_OPENAT {
				if _, err := ckptInvokeSyscall(task, sysClose(), arch.SyscallArguments{{Value: uintptr(cqe.Res)}}); err != nil {
					return fmt.Errorf("close opened fd %d: %w", cqe.Res, err)
				}
			}
		}
		return nil
	})
	close(stop)
	wg.Wait()
}
