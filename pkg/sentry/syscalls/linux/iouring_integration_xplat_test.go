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
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/sentry/arch"
)

func (r *taskRingHelper) submitBatch(sqes []rawIOUringSQE) error {
	for _, sqe := range sqes {
		slot := r.sqTail & (r.params.SqEntries - 1)
		raw := sqe.marshal()
		if _, err := r.task.CopyOutBytes(r.sqesAddr+hostarch.Addr(slot)*64, raw[:]); err != nil {
			return err
		}
		r.sqTail++
	}
	if err := putUserU32(r.task, r.ringsAddr+hostarch.Addr(r.params.SqOff.Tail), r.sqTail); err != nil {
		return err
	}
	n, _, err := ioUringEnterXplat(r.task, ioUringEnterNo, arch.SyscallArguments{
		{Value: uintptr(r.ringFD)}, {Value: uintptr(len(sqes))},
	})
	if err != nil || int(n) != len(sqes) {
		return fmt.Errorf("io_uring_enter(%d,0,0) = (%d, %w)", len(sqes), n, err)
	}
	return nil
}

func (r *taskRingHelper) waitN(n int) ([]linux.IOUringCqe, error) {
	out := make([]linux.IOUringCqe, 0, n)
	for len(out) < n {
		cqe, err := r.waitOne()
		if err != nil {
			return out, err
		}
		out = append(out, cqe)
	}
	return out, nil
}
