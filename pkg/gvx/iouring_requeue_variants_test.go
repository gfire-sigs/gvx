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
	"encoding/binary"
	"fmt"
	"testing"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/sentry/arch"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
)

// requeueVariant describes how TestIOUringCheckpointRequeueVariants submits a
// blocked OPENAT(O_RDONLY) on a FIFO without a writer, and which CQEs follow
// it once a writer opens the FIFO.
type requeueVariant struct {
	name string
	// setupFlags are the io_uring_setup flags.
	setupFlags uint32
	// sqes returns the SQEs to submit in order. The first is the OPENAT.
	sqes func(pathAddr, tsAddr hostarch.Addr) []linux.IOUringSqe
	// want lists the expected CQEs. A want of 0 for the OPENAT accepts any
	// descriptor.
	want []requeueCQE
	// ordered requires the CQEs in the order of want.
	ordered bool
}

type requeueCQE struct {
	ud  uint64
	res int32
}

const (
	requeueUDOpen  = 0xa001
	requeueUDOther = 0xa002
)

func requeueOpenSQE(pathAddr hostarch.Addr, flags uint8) linux.IOUringSqe {
	return linux.IOUringSqe{
		Opcode:          linux.IORING_OP_OPENAT,
		Flags:           flags,
		Fd:              linux.AT_FDCWD,
		AddrOrSpliceOff: uint64(pathAddr),
		UserData:        requeueUDOpen,
	}
}

// TestIOUringCheckpointRequeueVariants verifies that checkpoint requeues an
// idempotent blocked worker with its chain, drain, and SQPOLL state intact.
// The OPENAT(O_RDONLY) waits for a FIFO writer, so quiesce soft-interrupts it
// and requeues it with zero progress. In the resumed and in the restored
// kernel it runs again and completes when a writer opens the FIFO:
//
//   - link-timeout: the linked timeout stays armed across the requeue and
//     posts -ECANCELED after the OPENAT completes;
//   - drain: a NOP behind an IOSQE_IO_DRAIN OPENAT stays held until the
//     requeued OPENAT completes;
//   - sqpoll: the SQPOLL poller issued the OPENAT to a worker.
func TestIOUringCheckpointRequeueVariants(t *testing.T) {
	ecanceled := -int32(linuxerr.ECANCELED.Errno())
	for _, v := range []requeueVariant{
		{
			name: "link-timeout",
			sqes: func(pathAddr, tsAddr hostarch.Addr) []linux.IOUringSqe {
				return []linux.IOUringSqe{
					requeueOpenSQE(pathAddr, linux.IOSQE_IO_LINK),
					{
						Opcode:          linux.IORING_OP_LINK_TIMEOUT,
						Fd:              -1,
						AddrOrSpliceOff: uint64(tsAddr),
						Len:             1,
						UserData:        requeueUDOther,
					},
				}
			},
			want: []requeueCQE{{requeueUDOpen, 0}, {requeueUDOther, ecanceled}},
		},
		{
			name: "drain",
			sqes: func(pathAddr, _ hostarch.Addr) []linux.IOUringSqe {
				return []linux.IOUringSqe{
					requeueOpenSQE(pathAddr, linux.IOSQE_IO_DRAIN),
					{Opcode: linux.IORING_OP_NOP, UserData: requeueUDOther},
				}
			},
			want:    []requeueCQE{{requeueUDOpen, 0}, {requeueUDOther, 0}},
			ordered: true,
		},
		{
			name:       "sqpoll",
			setupFlags: linux.IORING_SETUP_SQPOLL,
			sqes: func(pathAddr, _ hostarch.Addr) []linux.IOUringSqe {
				return []linux.IOUringSqe{requeueOpenSQE(pathAddr, 0)}
			},
			want: []requeueCQE{{requeueUDOpen, 0}},
		},
	} {
		t.Run(v.name, func(t *testing.T) {
			testIOUringCheckpointRequeueVariant(t, v)
		})
	}
}

func testIOUringCheckpointRequeueVariant(t *testing.T, v requeueVariant) {
	const fifoPath = "/fifo"
	h := bootCkptIOUringKernel(t, "iouring-requeue-"+v.name)

	var (
		ringFD    int32
		params    linux.IOUringParams
		ringsAddr hostarch.Addr
		sqesAddr  hostarch.Addr
	)
	h.run(t, func(task *kernel.Task) error {
		root, pop := vetoGuestPop(task, fifoPath)
		defer root.DecRef(task)
		if err := task.Kernel().VFS().MknodAt(task, task.Credentials(), pop, &vfs.MknodOptions{Mode: linux.S_IFIFO | 0o600}); err != nil {
			return fmt.Errorf("mknod %s: %w", fifoPath, err)
		}
		var err error
		ringFD, params, ringsAddr, sqesAddr, err = ckptSetupRing(task, h.scratch, 8, linux.IORING_SETUP_NO_SQARRAY|v.setupFlags)
		if err != nil {
			return err
		}
		pathAddr := h.scratch + 512
		if _, err := task.CopyOutBytes(pathAddr, append([]byte(fifoPath), 0)); err != nil {
			return err
		}
		// A 60 s linked timeout never expires during the test.
		tsAddr := h.scratch + 1536
		var ts [16]byte
		binary.LittleEndian.PutUint64(ts[0:], 60)
		if _, err := task.CopyOutBytes(tsAddr, ts[:]); err != nil {
			return err
		}
		sqes := v.sqes(pathAddr, tsAddr)
		for i, sqe := range sqes {
			if err := ckptPutSQE(task, sqesAddr, uint32(i), sqe, linux.O_RDONLY); err != nil {
				return err
			}
		}
		if err := ckptPutU32(task, ringsAddr+hostarch.Addr(params.SqOff.Tail), uint32(len(sqes))); err != nil {
			return err
		}
		enterFlags := uintptr(0)
		toSubmit := uintptr(len(sqes))
		if v.setupFlags&linux.IORING_SETUP_SQPOLL != 0 {
			// The poller consumes the SQ; enter only wakes it.
			enterFlags, toSubmit = linux.IORING_ENTER_SQ_WAKEUP, 0
		}
		n, err := ckptInvokeSyscall(task, 426, arch.SyscallArguments{
			{Value: uintptr(ringFD)},
			{Value: toSubmit},
			{Value: 0},
			{Value: enterFlags},
		})
		if err != nil {
			return fmt.Errorf("io_uring_enter: %w", err)
		}
		if n != toSubmit {
			return fmt.Errorf("io_uring_enter = %d, want %d", n, toSubmit)
		}
		return nil
	})
	vetoWaitInterruptibleWorkers(t, h.k, 1)
	h.run(t, func(task *kernel.Task) error {
		// The NOP behind the drain and the linked timeout stay pending.
		return vetoExpectNoMoreCQEs(task, params, ringsAddr, 0)
	})

	restored := vetoCheckpointAndRestore(t, h, "iouring-requeue-"+v.name)

	for _, k := range []*ckptTaskHarness{h, restored} {
		k.run(t, func(task *kernel.Task) error {
			if err := vetoExpectNoMoreCQEs(task, params, ringsAddr, 0); err != nil {
				return fmt.Errorf("before a writer opens the FIFO: %w", err)
			}
			// The requeued OPENAT runs again and waits for this writer.
			root, pop := vetoGuestPop(task, fifoPath)
			defer root.DecRef(task)
			w, err := task.Kernel().VFS().OpenAt(task, task.Credentials(), pop, &vfs.OpenOptions{Flags: linux.O_WRONLY})
			if err != nil {
				return fmt.Errorf("open %s for writing: %w", fifoPath, err)
			}
			defer w.DecRef(task)

			var (
				cqHead uint32
				got    []linux.IOUringCqe
			)
			for range v.want {
				cqe, err := q2ReapOne(task, ringFD, params, ringsAddr, &cqHead)
				if err != nil {
					return err
				}
				got = append(got, cqe)
			}
			if err := requeueMatchCQEs(got, v.want, v.ordered); err != nil {
				return err
			}
			return vetoExpectNoMoreCQEs(task, params, ringsAddr, cqHead)
		})
	}
}

// requeueMatchCQEs reports whether got holds exactly the CQEs of want, in the
// order of want when ordered is set.
func requeueMatchCQEs(got []linux.IOUringCqe, want []requeueCQE, ordered bool) error {
	matches := func(cqe linux.IOUringCqe, w requeueCQE) bool {
		if w.ud == requeueUDOpen {
			return cqe.UserData == w.ud && cqe.Res >= 0
		}
		return cqe.UserData == w.ud && cqe.Res == w.res
	}
	used := make([]bool, len(got))
	for i, w := range want {
		found := false
		for j, cqe := range got {
			if used[j] || !matches(cqe, w) || (ordered && j != i) {
				continue
			}
			used[j], found = true, true
			break
		}
		if !found {
			return fmt.Errorf("CQEs = %+v, want %+v (ordered=%v; res 0 for the OPENAT means any descriptor)", got, want, ordered)
		}
	}
	return nil
}
