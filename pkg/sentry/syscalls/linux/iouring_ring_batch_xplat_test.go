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

package linux

import (
	"fmt"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/fspath"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/sentry/arch"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
)

func getUserStatx(task *kernel.Task, addr hostarch.Addr) (linux.Statx, error) {
	var st linux.Statx
	if _, err := st.CopyIn(task, addr); err != nil {
		return linux.Statx{}, err
	}
	return st, nil
}

func submitBatchAndWait(r *taskRingHelper, sqes []rawIOUringSQE, wantCQEs int) ([]linux.IOUringCqe, error) {
	for _, sqe := range sqes {
		slot := r.sqTail & (r.params.SqEntries - 1)
		raw := sqe.marshal()
		if _, err := r.task.CopyOutBytes(r.sqesAddr+hostarch.Addr(slot)*64, raw[:]); err != nil {
			return nil, err
		}
		r.sqTail++
	}
	if err := putUserU32(r.task, r.ringsAddr+hostarch.Addr(r.params.SqOff.Tail), r.sqTail); err != nil {
		return nil, err
	}
	n, err := ioUringEnterBounded(r.task, r.ringFD, uint32(len(sqes)), uint32(wantCQEs), 0)
	if err != nil {
		return nil, fmt.Errorf("io_uring_enter(%d,%d): %w", len(sqes), wantCQEs, err)
	}
	if int(n) != len(sqes) {
		return nil, fmt.Errorf("submitted = %d, want %d", n, len(sqes))
	}
	cqes := make([]linux.IOUringCqe, wantCQEs)
	for i := range wantCQEs {
		cqe, err := getUserCQE(r.task, r.ringsAddr, r.params, r.cqHead)
		if err != nil {
			return nil, err
		}
		r.cqHead++
		cqes[i] = cqe
	}
	if err := putUserU32(r.task, r.ringsAddr+hostarch.Addr(r.params.CqOff.Head), r.cqHead); err != nil {
		return nil, err
	}
	return cqes, nil
}

func makeTmpfsFIFO(task *kernel.Task, path string) error {
	root := task.FSContext().RootDirectory()
	defer root.DecRef(task)
	pop := &vfs.PathOperation{Root: root, Start: root, Path: fspath.Parse(path)}
	return task.Kernel().VFS().MknodAt(task, task.Credentials(), pop, &vfs.MknodOptions{
		Mode: linux.ModeNamedPipe | 0o666,
	})
}

// registerIOUringOpN is registerIOUringOp that also returns the result.
func registerIOUringOpN(task *kernel.Task, ringFD int32, op uint32, arg hostarch.Addr, nrArgs uint32) (int, error) {
	ret, _, err := ioUringRegisterXplat(task, ioUringRegisterNo, arch.SyscallArguments{
		{Value: uintptr(ringFD)},
		{Value: uintptr(op)},
		{Value: uintptr(arg)},
		{Value: uintptr(nrArgs)},
	})
	return int(ret), err
}
