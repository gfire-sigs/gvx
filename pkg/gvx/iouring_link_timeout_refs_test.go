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
	"testing"
	"time"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
)

// TestIOUringCancelledMasterChainReleasesLinkTimeoutRefs cancels the
// master of POLL_ADD, LINK_TIMEOUT, NOP chains. The master completes with
// -ECANCELED, which disarms its LINK_TIMEOUT and cancels the NOP. The
// LINK_TIMEOUT captured the UTS and IPC namespaces of the submitter, and
// those references must drop once the chain completes. (The network
// namespace count also moves with unrelated task activity.)
func TestIOUringCancelledMasterChainReleasesLinkTimeoutRefs(t *testing.T) {
	h := bootCkptIOUringKernel(t, "iouring-link-timeout-chain-refs")

	const (
		chains     = 8
		masterData = 0x8901
		ltData     = 0x8902
		nopData    = 0x8903
		cancelData = 0x8904
	)
	g := &graphRaceRing{}
	var quietFD int32
	var base [2]int64
	readRefs := func(task *kernel.Task) [2]int64 {
		return [2]int64{
			task.UTSNamespace().GetInode().ReadRefs(),
			task.IPCNamespace().GetInode().ReadRefs(),
		}
	}
	tsAddr := h.scratch + 3*hostarch.Addr(hostarch.PageSize)
	h.run(t, func(task *kernel.Task) error {
		var err error
		g.fd, g.params, g.ringsAddr, g.sqesAddr, err = ckptSetupRing(task, h.scratch, 32, linux.IORING_SETUP_NO_SQARRAY)
		if err != nil {
			return err
		}
		quietFD, err = installLingeringFD(task, quietLingeringFD(), "[test-quiet-file]")
		if err != nil {
			return err
		}
		var ts [16]byte
		hostarch.ByteOrder.PutUint64(ts[0:8], 3600)
		if _, err := task.CopyOutBytes(tsAddr, ts[:]); err != nil {
			return err
		}
		base = readRefs(task)
		return nil
	})

	h.run(t, func(task *kernel.Task) error {
		for range chains {
			if err := g.put(task, linux.IOUringSqe{
				Opcode:   linux.IORING_OP_POLL_ADD,
				Flags:    linux.IOSQE_IO_LINK,
				Fd:       quietFD,
				UserData: masterData,
			}, linux.POLLIN); err != nil {
				return err
			}
			if err := g.put(task, linux.IOUringSqe{
				Opcode:          linux.IORING_OP_LINK_TIMEOUT,
				Flags:           linux.IOSQE_IO_LINK,
				Fd:              -1,
				AddrOrSpliceOff: uint64(tsAddr),
				Len:             1,
				UserData:        ltData,
			}, 0); err != nil {
				return err
			}
			if err := g.put(task, linux.IOUringSqe{
				Opcode:   linux.IORING_OP_NOP,
				UserData: nopData,
			}, 0); err != nil {
				return err
			}
		}
		if err := g.enter(task, 3*chains, 0); err != nil {
			return err
		}
		if err := g.put(task, linux.IOUringSqe{
			Opcode:          linux.IORING_OP_ASYNC_CANCEL,
			Fd:              -1,
			AddrOrSpliceOff: masterData,
			UserData:        cancelData,
		}, linux.IORING_ASYNC_CANCEL_ALL); err != nil {
			return err
		}
		const want = 3*chains + 1
		if err := g.enter(task, 1, want); err != nil {
			return err
		}
		cqes, err := g.reap(task, want)
		if err != nil {
			return err
		}
		ecanceled := -int32(linuxerr.ECANCELED.Errno())
		for _, c := range cqes {
			if (c.UserData == cancelData && c.Res != chains) || (c.UserData != cancelData && c.Res != ecanceled) {
				return fmt.Errorf("CQE %+v, want %d cancelled masters and -ECANCELED for the chains", c, chains)
			}
		}
		return nil
	})

	// Reference drops run as follow-ups after the CQEs post.
	deadline := time.Now().Add(5 * time.Second)
	for {
		var got [2]int64
		h.run(t, func(task *kernel.Task) error {
			got = readRefs(task)
			return nil
		})
		if got == base {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("UTS and IPC namespace refs = %v after the chains completed, want %v: the LINK_TIMEOUT references leaked", got, base)
		}
		time.Sleep(10 * time.Millisecond)
	}
}
