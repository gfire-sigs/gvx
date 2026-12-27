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

	stopProbes := startQuiesceProbes(h.k)
	defer stopProbes()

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
		for i := range rounds {
			sqe, opFlags := quiesceProbeRequest(i, fileFD, uint64(pathAddr), uint64(bufAddr), uint32(len(fileData)))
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
}

// startQuiesceProbes calls SandboxStats and PreQuiesceForSave in loops until the
// caller runs the returned function.
func startQuiesceProbes(k *kernel.Kernel) func() {
	stop := make(chan struct{})
	var wg sync.WaitGroup
	loop := func(probe func()) {
		wg.Go(func() {
			for {
				select {
				case <-stop:
					return
				default:
					probe()
				}
			}
		})
	}
	loop(func() { _ = iouring.SandboxStats(k) })
	loop(func() {
		if err := iouring.PreQuiesceForSave(context.Background(), k, time.Second); err == nil {
			iouring.ResumeAfterSave(k)
		}
	})
	return func() {
		close(stop)
		wg.Wait()
	}
}

// quiesceProbeRequest returns the worker request of round i and its open flags.
func quiesceProbeRequest(i int, fileFD int32, pathAddr, bufAddr uint64, n uint32) (linux.IOUringSqe, uint32) {
	sqe := linux.IOUringSqe{Flags: linux.IOSQE_ASYNC, UserData: uint64(i), Fd: fileFD, AddrOrSpliceOff: bufAddr, Len: n}
	switch i % 3 {
	case 0:
		sqe.Opcode, sqe.Fd, sqe.AddrOrSpliceOff, sqe.Len = linux.IORING_OP_OPENAT, linux.AT_FDCWD, pathAddr, 0
	case 1:
		sqe.Opcode = linux.IORING_OP_WRITE
	default:
		sqe.Opcode = linux.IORING_OP_READ
	}
	return sqe, linux.O_RDONLY
}
