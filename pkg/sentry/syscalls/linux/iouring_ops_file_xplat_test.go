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

type rawIOUringSQE struct {
	opcode      uint8
	flags       uint8
	ioPrio      uint16
	fd          int32
	off         uint64
	addr        uint64
	length      uint32
	opFlags     uint32
	userData    uint64
	bufIndex    uint16
	personality uint16
	spliceFD    int32
	addr3       uint64
	pad2        uint64
}

func (s rawIOUringSQE) marshal() [64]byte {
	var b [64]byte
	b[0] = s.opcode
	b[1] = s.flags
	hostarch.ByteOrder.PutUint16(b[2:4], s.ioPrio)
	hostarch.ByteOrder.PutUint32(b[4:8], uint32(s.fd))
	hostarch.ByteOrder.PutUint64(b[8:16], s.off)
	hostarch.ByteOrder.PutUint64(b[16:24], s.addr)
	hostarch.ByteOrder.PutUint32(b[24:28], s.length)
	hostarch.ByteOrder.PutUint32(b[28:32], s.opFlags)
	hostarch.ByteOrder.PutUint64(b[32:40], s.userData)
	hostarch.ByteOrder.PutUint16(b[40:42], s.bufIndex)
	hostarch.ByteOrder.PutUint16(b[42:44], s.personality)
	hostarch.ByteOrder.PutUint32(b[44:48], uint32(s.spliceFD))
	hostarch.ByteOrder.PutUint64(b[48:56], s.addr3)
	hostarch.ByteOrder.PutUint64(b[56:64], s.pad2)
	return b
}

type taskRingHelper struct {
	task      *kernel.Task
	ringFD    int32
	params    linux.IOUringParams
	ringsAddr hostarch.Addr
	sqesAddr  hostarch.Addr
	sqTail    uint32
	cqHead    uint32
}

func newTaskRingHelper(task *kernel.Task, scratch hostarch.Addr, entries uint32, flags uint32) (*taskRingHelper, error) {
	ringFD, params, ringsAddr, sqesAddr, err := setupRingForTask(task, scratch, entries, flags|linux.IORING_SETUP_NO_SQARRAY, 0)
	if err != nil {
		return nil, err
	}
	return &taskRingHelper{
		task:      task,
		ringFD:    ringFD,
		params:    params,
		ringsAddr: ringsAddr,
		sqesAddr:  sqesAddr,
	}, nil
}

func (r *taskRingHelper) submitAndWait(sqe rawIOUringSQE) (linux.IOUringCqe, error) {
	if err := r.submitOnly(sqe); err != nil {
		return linux.IOUringCqe{}, err
	}
	return r.waitOne()
}

func (r *taskRingHelper) submitOnly(sqe rawIOUringSQE) error {
	slot := r.sqTail & (r.params.SqEntries - 1)
	raw := sqe.marshal()
	if _, err := r.task.CopyOutBytes(r.sqesAddr+hostarch.Addr(slot)*64, raw[:]); err != nil {
		return err
	}
	r.sqTail++
	if err := putUserU32(r.task, r.ringsAddr+hostarch.Addr(r.params.SqOff.Tail), r.sqTail); err != nil {
		return err
	}
	var flags uintptr
	if r.params.Flags&linux.IORING_SETUP_SQPOLL != 0 {
		// The poller can be idle.
		flags = linux.IORING_ENTER_SQ_WAKEUP
	}
	n, _, err := ioUringEnterXplat(r.task, ioUringEnterNo, arch.SyscallArguments{
		{Value: uintptr(r.ringFD)}, {Value: 1}, {}, {Value: flags},
	})
	if err != nil || n != 1 {
		return fmt.Errorf("io_uring_enter(1,0,0) = (%d, %w), want (1, nil)", n, err)
	}
	return nil
}

func (r *taskRingHelper) waitOne() (linux.IOUringCqe, error) {
	if _, err := ioUringEnterBounded(r.task, r.ringFD, 0, 1, 0); err != nil {
		return linux.IOUringCqe{}, fmt.Errorf("io_uring_enter(GETEVENTS): %w", err)
	}
	cqe, err := getUserCQE(r.task, r.ringsAddr, r.params, r.cqHead)
	if err != nil {
		return linux.IOUringCqe{}, err
	}
	r.cqHead++
	if err := putUserU32(r.task, r.ringsAddr+hostarch.Addr(r.params.CqOff.Head), r.cqHead); err != nil {
		return linux.IOUringCqe{}, err
	}
	return cqe, nil
}

func (r *taskRingHelper) cqTail() (uint32, error) {
	var buf [4]byte
	if _, err := r.task.CopyInBytes(r.ringsAddr+hostarch.Addr(r.params.CqOff.Tail), buf[:]); err != nil {
		return 0, err
	}
	return hostarch.ByteOrder.Uint32(buf[:]), nil
}

func openTmpfsFileFD(task *kernel.Task, name string, openFlags uint32) (int32, error) {
	root := task.FSContext().RootDirectory()
	defer root.DecRef(task)
	pop := &vfs.PathOperation{Root: root, Start: root, Path: fspath.Parse(name)}
	file, err := task.Kernel().VFS().OpenAt(task, task.Credentials(), pop, &vfs.OpenOptions{
		Flags: openFlags,
		Mode:  0o644,
	})
	if err != nil {
		return -1, err
	}
	defer file.DecRef(task)
	return task.NewFDFrom(0, file, kernel.FDFlags{})
}

func makeFileOpsPipeFDs(task *kernel.Task, scratch hostarch.Addr) (int32, int32, error) {
	return makeTaskPipeFDs(task, scratch, 0)
}
