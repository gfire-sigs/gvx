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
	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
)

func putUserSQERaw(task *kernel.Task, sqesAddr hostarch.Addr, idx uint32, sqe rawIOUringSQE) error {
	raw := sqe.marshal()
	_, err := task.CopyOutBytes(sqesAddr+hostarch.Addr(idx)*64, raw[:])
	return err
}

// taskRingCursor locates a ring mapped into a task and tracks the SQ tail and
// CQ head that the task publishes.
type taskRingCursor struct {
	ringFD    int32
	params    linux.IOUringParams
	ringsAddr hostarch.Addr
	sqesAddr  hostarch.Addr
	sqTail    uint32
	cqHead    uint32
}

// queue writes sqe with opFlags at the SQ tail of r and advances the tail
// without publishing it.
func (r *taskRingCursor) queue(task *kernel.Task, sqe linux.IOUringSqe, opFlags uint32) error {
	if err := putUserSQEWithOpFlags(task, r.sqesAddr, r.sqTail&(r.params.SqEntries-1), sqe, opFlags); err != nil {
		return err
	}
	r.sqTail++
	return nil
}

// publish stores the SQ tail of r in the ring.
func (r *taskRingCursor) publish(task *kernel.Task) error {
	return putUserU32(task, r.ringsAddr+hostarch.Addr(r.params.SqOff.Tail), r.sqTail)
}

// popCQE reads the CQE at the CQ head of r, then advances and publishes the
// head.
func (r *taskRingCursor) popCQE(task *kernel.Task) (linux.IOUringCqe, error) {
	cqe, err := getUserCQE(task, r.ringsAddr, r.params, r.cqHead)
	if err != nil {
		return linux.IOUringCqe{}, err
	}
	r.cqHead++
	return cqe, putUserU32(task, r.ringsAddr+hostarch.Addr(r.params.CqOff.Head), r.cqHead)
}

// submitRawOne submits sqe, waits for one CQE, and consumes it.
func submitRawOne(task *kernel.Task, c *taskRingCursor, sqe rawIOUringSQE) (linux.IOUringCqe, error) {
	idx := c.sqTail & (c.params.SqEntries - 1)
	if err := putUserSQERaw(task, c.sqesAddr, idx, sqe); err != nil {
		return linux.IOUringCqe{}, err
	}
	c.sqTail++
	if err := putUserU32(task, c.ringsAddr+hostarch.Addr(c.params.SqOff.Tail), c.sqTail); err != nil {
		return linux.IOUringCqe{}, err
	}
	if _, err := ioUringEnterBounded(task, c.ringFD, 1, 1, 0); err != nil {
		return linux.IOUringCqe{}, err
	}
	cqe, err := readTaskCQE(task, c.ringsAddr, c.params, c.cqHead)
	if err != nil {
		return linux.IOUringCqe{}, err
	}
	c.cqHead++
	if err := putUserU32(task, c.ringsAddr+hostarch.Addr(c.params.CqOff.Head), c.cqHead); err != nil {
		return linux.IOUringCqe{}, err
	}
	return cqe, nil
}
