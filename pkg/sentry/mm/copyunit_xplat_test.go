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

package mm

import (
	"bytes"
	"testing"

	"z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/sentry/arch"
	"z.gfire.dev/gvx/pkg/sentry/limits"
	"z.gfire.dev/gvx/pkg/sentry/memmap"
	"z.gfire.dev/gvx/pkg/sentry/pgalloc"
	"z.gfire.dev/gvx/pkg/sentry/platform"
	"z.gfire.dev/gvx/pkg/usermem"
)

const (
	copyTestPage = 4 << 10
	copyTestUnit = 16 << 10
	copyTestAddr = hostarch.Addr(0x4000_0000)
	copyTestLen  = 4 << 20
	copyTestByte = 0xA5
)

// smallCopyPlatform is a faultPlatform that asks for small copies.
type smallCopyPlatform struct{ faultPlatform }

func (smallCopyPlatform) CopyUnit() uint64 { return copyTestUnit }

// newForkedPair returns a memory manager with copyTestLen bytes of written
// anonymous memory at copyTestAddr, and a fork of it.
func newForkedPair(t *testing.T, p platform.Platform, perms hostarch.AccessType) (ctx context.Context, parent, child *MemoryManager, content []byte) {
	t.Helper()
	mf, err := newCOWTestMemoryFile()
	if err != nil {
		t.Fatalf("newCOWTestMemoryFile: %v", err)
	}
	t.Cleanup(mf.Destroy)
	ls := linuxLimits(t)
	ctx = context.WithValues(context.Background(), map[any]any{
		pgalloc.CtxMemoryFile: mf,
		limits.CtxLimits:      ls,
	})
	if parent, err = NewMemoryManager(p, mf); err != nil {
		t.Fatal(err)
	}
	if _, err := parent.SetMmapLayout(arch.New(arch.Host), ls); err != nil {
		t.Fatalf("SetMmapLayout: %v", err)
	}
	if _, err := parent.MMap(ctx, memmap.MMapOpts{
		Addr:     copyTestAddr,
		Fixed:    true,
		Length:   copyTestLen,
		Private:  true,
		Perms:    perms,
		MaxPerms: hostarch.AnyAccess,
	}); err != nil {
		t.Fatalf("MMap: %v", err)
	}
	content = make([]byte, copyTestLen)
	for i := range content {
		content[i] = byte(i/copyTestPage%251 + 1)
	}
	if _, err := parent.CopyOut(ctx, copyTestAddr, content, usermem.IOOpts{}); err != nil {
		t.Fatalf("CopyOut: %v", err)
	}
	if child, err = parent.Fork(ctx); err != nil {
		t.Fatalf("Fork: %v", err)
	}
	return ctx, parent, child, content
}

// ownedBytes returns the bytes that m does not share with another memory
// manager.
func ownedBytes(m *MemoryManager) uint64 {
	m.activeMu.RLock()
	defer m.activeMu.RUnlock()
	var n uint64
	for pseg := m.pmas.FirstSegment(); pseg.Ok(); pseg = pseg.NextSegment() {
		if !pseg.ValuePtr().needCOW {
			n += uint64(pseg.Range().Length())
		}
	}
	return n
}

// writeByte makes the write fault of one byte and then writes copyTestByte. It
// reports whether the fault copied memory.
func writeByte(ctx context.Context, t *testing.T, m *MemoryManager, addr hostarch.Addr) bool {
	t.Helper()
	before := ownedBytes(m)
	if _, err := m.HandleUserFault(ctx, addr, hostarch.Write, 0); err != nil {
		t.Fatalf("HandleUserFault(write at %#x) = %v", uint64(addr), err)
	}
	copied := ownedBytes(m) != before
	if _, err := m.CopyOut(ctx, addr, []byte{copyTestByte}, usermem.IOOpts{}); err != nil {
		t.Fatalf("CopyOut at %#x: %v", uint64(addr), err)
	}
	return copied
}

func checkContent(ctx context.Context, t *testing.T, name string, m *MemoryManager, want []byte) {
	t.Helper()
	got := make([]byte, len(want))
	if _, err := m.CopyIn(ctx, copyTestAddr, got, usermem.IOOpts{}); err != nil {
		t.Fatalf("CopyIn from the %s: %v", name, err)
	}
	if !bytes.Equal(got, want) {
		t.Errorf("the memory of the %s has wrong content", name)
	}
}

// A process that writes one page after a fork must not take a copy of the 2 MiB
// around the page when the platform maps a small range at a low cost. Such
// copies fill the host with memory that the processes can share.
func TestWriteAfterForkCopiesTheUnitOfThePlatform(t *testing.T) {
	for _, tc := range []struct {
		name  string
		p     platform.Platform
		perms hostarch.AccessType
		want  uint64
	}{
		{"small unit", smallCopyPlatform{}, hostarch.ReadWrite, max(copyTestUnit, uint64(hostarch.PageSize))},
		{"small unit, executable", smallCopyPlatform{}, hostarch.AnyAccess, uint64(hostarch.PageSize)},
		{"no unit", faultPlatform{}, hostarch.ReadWrite, min(uint64(hostarch.HugePageSize), copyTestLen)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, parent, child, content := newForkedPair(t, tc.p, tc.perms)
			const off = 1<<20 + 5*copyTestPage
			writeByte(ctx, t, child, copyTestAddr+off)
			if got := ownedBytes(child); got != tc.want {
				t.Errorf("one write copied %d bytes, want %d", got, tc.want)
			}
			checkContent(ctx, t, "parent", parent, content)
			content[off] = copyTestByte
			checkContent(ctx, t, "child", child, content)
		})
	}
}

// A process that writes its memory in order after a fork must not fault once
// for each unit, also when it does not write every page.
func TestWritesInOrderAfterForkGrowTheCopy(t *testing.T) {
	const pages = copyTestLen / copyTestPage
	for _, tc := range []struct {
		name        string
		first, step int
	}{
		{"forward", 0, 1},
		{"backward", pages - 1, -1},
		{"forward, second page of each unit", 1, 4},
		{"forward, last page of each unit", 3, 4},
		{"backward, first page of each unit", pages - 4, -4},
		{"backward, third page of each unit", pages - 2, -4},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, parent, child, content := newForkedPair(t, smallCopyPlatform{}, hostarch.ReadWrite)
			want := bytes.Clone(content)
			copies := 0
			for page := tc.first; page >= 0 && page < pages; page += tc.step {
				off := page * copyTestPage
				if writeByte(ctx, t, child, copyTestAddr+hostarch.Addr(off)) {
					copies++
				}
				want[off] = copyTestByte
			}
			// Copies of a fixed unit need copyTestLen/copyTestUnit = 256 faults.
			if copies > 24 {
				t.Errorf("%d faults copied memory, want at most 24", copies)
			}
			checkContent(ctx, t, "parent", parent, content)
			checkContent(ctx, t, "child", child, want)
		})
	}
}

// A copy grows only beside private memory. Memory that another process shares,
// and memory behind a hole, must not make it longer.
func TestCopyGrowsOnlyBesidePrivateMemory(t *testing.T) {
	const unit = hostarch.Addr(copyTestUnit)
	if hostarch.PageSize > copyTestUnit {
		t.Skipf("the page size %d is larger than the copy unit", hostarch.PageSize)
	}
	t.Run("shared neighbor", func(t *testing.T) {
		ctx, _, child, _ := newForkedPair(t, smallCopyPlatform{}, hostarch.ReadWrite)
		writeByte(ctx, t, child, copyTestAddr)
		grandchild, err := child.Fork(ctx)
		if err != nil {
			t.Fatalf("Fork: %v", err)
		}
		t.Cleanup(func() { grandchild.DecUsers(ctx) })
		writeByte(ctx, t, child, copyTestAddr+unit)
		if got := ownedBytes(child); got != copyTestUnit {
			t.Errorf("the write beside shared memory copied %d bytes, want %d", got, copyTestUnit)
		}
	})
	t.Run("neighbor behind a hole", func(t *testing.T) {
		ctx, _, child, _ := newForkedPair(t, smallCopyPlatform{}, hostarch.ReadWrite)
		writeByte(ctx, t, child, copyTestAddr)
		if err := child.MUnmap(ctx, copyTestAddr+unit, copyTestUnit); err != nil {
			t.Fatalf("MUnmap: %v", err)
		}
		writeByte(ctx, t, child, copyTestAddr+2*unit)
		if got := ownedBytes(child); got != 2*copyTestUnit {
			t.Errorf("the child owns %d bytes after two writes, want %d", got, 2*copyTestUnit)
		}
	})
}
