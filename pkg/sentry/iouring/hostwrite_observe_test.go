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

//go:build windows || linux

package iouring

import (
	"testing"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/sentry/memmap"
)

func TestHostWritesObservedOnMemoryFile(t *testing.T) {
	ctx, _, mf, _ := newTestEnv(t, "iouring-hostwrite-mf")

	params := linux.IOUringParams{
		Flags:     linux.IORING_SETUP_CQSIZE | linux.IORING_SETUP_NO_SQARRAY,
		CqEntries: 4,
	}
	fd, err := New(ctx, 4, &params)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer fd.DecRef(ctx)

	ring, _ := FromFile(fd)
	view := mapGuestRingView(t, ctx, fd, params)

	var recorded []memmap.FileRange
	stop := mf.ObserveHostWrites(func(fr memmap.FileRange) {
		recorded = append(recorded, fr)
	})
	defer stop()

	view.writeSQE(0, linux.IOUringSqe{Opcode: linux.IORING_OP_NOP, UserData: 1})
	view.storeWord(params.SqOff.Tail, 1)
	if n, err := ring.submitWithContext(ctx, nil, 1); err != nil || n != 1 {
		t.Fatalf("submit = (%d, %v), want (1, nil)", n, err)
	}

	base := ring.mem.ringsMappable.fr.Start
	wantRanges := []memmap.FileRange{
		{Start: base + uint64(params.SqOff.Head), End: base + uint64(params.SqOff.Head) + 4},
		{Start: base + uint64(params.CqOff.Cqes), End: base + uint64(params.CqOff.Cqes) + cqeByteSize},
		{Start: base + uint64(params.CqOff.Tail), End: base + uint64(params.CqOff.Tail) + 4},
	}
	for _, want := range wantRanges {
		found := false
		for _, got := range recorded {
			if got.Start <= want.Start && got.End >= want.End {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("MemoryFile observer missed write range %v; got %v", want, recorded)
		}
	}
}
