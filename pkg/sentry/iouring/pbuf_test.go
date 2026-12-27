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

package iouring

import (
	"math"
	"sync"
	"sync/atomic"
	"testing"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/safemem"
	"z.gfire.dev/gvx/pkg/sentry/memmap"
	"z.gfire.dev/gvx/pkg/sentry/pgalloc"
	"z.gfire.dev/gvx/pkg/sentry/usage"
)

func TestPbufLimitsAreScopedToKernel(t *testing.T) {
	ctxA, kA, mfA, _ := newTestEnv(t, "iouring-pbuflim-a")
	ctxB, _, mfB, _ := newTestEnv(t, "iouring-pbuflim-b")

	for _, bad := range []Limits{
		{MaxPbufGroups: -1},
		{MaxPbufLegacyBuffers: -1},
		{MaxPbufRingEntries: -1},
	} {
		if err := SetLimits(kA, bad); !linuxerr.Equals(linuxerr.EINVAL, err) {
			t.Fatalf("SetLimits(%+v) err = %v, want EINVAL", bad, err)
		}
	}

	pageBytes := uint64(hostarch.PageSize)
	if err := SetLimits(kA, Limits{
		MaxPbufGroups:            2,
		MaxPbufLegacyBuffers:     4,
		MaxPbufRingEntries:       16,
		MaxRegisteredBufferBytes: pageBytes,
	}); err != nil {
		t.Fatalf("SetLimits(kA): %v", err)
	}

	var pA, pB linux.IOUringParams
	fdA, err := New(ctxA, 4, &pA)
	if err != nil {
		t.Fatalf("New(kA): %v", err)
	}
	rA, _ := FromFile(fdA)

	fdB, err := New(ctxB, 4, &pB)
	if err != nil {
		fdA.DecRef(ctxA)
		t.Fatalf("New(kB): %v", err)
	}
	defer fdB.DecRef(ctxB)
	rB, _ := FromFile(fdB)

	// Legacy buffer count limit on kA rejects 5, accepts 4, then rejects 1 more.
	if err := rA.ProvideBuffers(1, 0x10000, 64, 5, 0); !linuxerr.Equals(linuxerr.ENOMEM, err) {
		t.Fatalf("kA ProvideBuffers(5) err = %v, want ENOMEM", err)
	}
	if err := rA.ProvideBuffers(1, 0x10000, 64, 4, 0); err != nil {
		t.Fatalf("kA ProvideBuffers(4): %v", err)
	}
	if err := rA.ProvideBuffers(1, 0x20000, 64, 1, 10); !linuxerr.Equals(linuxerr.ENOMEM, err) {
		t.Fatalf("kA ProvideBuffers(+1 over legacy cap) err = %v, want ENOMEM", err)
	}

	// Register one mmap pbuf ring on kA consuming the second group, 16 entries,
	// and the full 1-page byte budget.
	frA, err := mfA.Allocate(pageBytes, pgalloc.AllocOpts{Kind: usage.Anonymous})
	if err != nil {
		t.Fatalf("mfA.Allocate: %v", err)
	}
	if err := rA.registry.tryReservePbufGroup(); err != nil {
		mfA.DecRef(frA)
		t.Fatalf("kA tryReservePbufGroup: %v", err)
	}
	if err := rA.registry.tryReservePbufRingEntries(16); err != nil {
		mfA.DecRef(frA)
		t.Fatalf("kA tryReservePbufRingEntries: %v", err)
	}
	if err := rA.registry.tryReserveRegisteredBufferBytes(pageBytes); err != nil {
		mfA.DecRef(frA)
		t.Fatalf("kA tryReserveRegisteredBufferBytes: %v", err)
	}
	mA := newPbufMappable(mfA, frA, rA.registry, frA.Length())
	rA.tableMu.Lock()
	rA.pbufs.nextGen++
	rA.pbufs.groups[2] = &pbufGroup{
		gen:      rA.pbufs.nextGen,
		isRing:   true,
		isMmap:   true,
		entries:  16,
		mask:     15,
		mappable: mA,
	}
	rA.tableMu.Unlock()

	// kA is now at group, legacy, ring-entry, and mapped-byte caps.
	if err := rA.registry.tryReservePbufGroup(); !linuxerr.Equals(linuxerr.ENOMEM, err) {
		t.Errorf("kA group cap err = %v, want ENOMEM", err)
	}
	if err := rA.registry.tryReservePbufRingEntries(1); !linuxerr.Equals(linuxerr.ENOMEM, err) {
		t.Errorf("kA ring-entry cap err = %v, want ENOMEM", err)
	}
	if err := rA.registry.tryReserveRegisteredBufferBytes(1); !linuxerr.Equals(linuxerr.ENOMEM, err) {
		t.Errorf("kA mapped-byte cap err = %v, want ENOMEM", err)
	}

	// kB maintains independent limits and accepts larger allocations.
	if err := rB.ProvideBuffers(1, 0x10000, 64, 16, 0); err != nil {
		t.Fatalf("kB ProvideBuffers(16) failed while kA is at cap: %v", err)
	}
	frB, err := mfB.Allocate(2*pageBytes, pgalloc.AllocOpts{Kind: usage.Anonymous})
	if err != nil {
		t.Fatalf("mfB.Allocate: %v", err)
	}
	if err := rB.registry.tryReservePbufGroup(); err != nil {
		mfB.DecRef(frB)
		t.Fatalf("kB tryReservePbufGroup: %v", err)
	}
	if err := rB.registry.tryReservePbufRingEntries(64); err != nil {
		mfB.DecRef(frB)
		t.Fatalf("kB tryReservePbufRingEntries: %v", err)
	}
	if err := rB.registry.tryReserveRegisteredBufferBytes(2 * pageBytes); err != nil {
		mfB.DecRef(frB)
		t.Fatalf("kB tryReserveRegisteredBufferBytes: %v", err)
	}
	mB := newPbufMappable(mfB, frB, rB.registry, frB.Length())
	rB.tableMu.Lock()
	rB.pbufs.nextGen++
	rB.pbufs.groups[2] = &pbufGroup{
		gen:      rB.pbufs.nextGen,
		isRing:   true,
		isMmap:   true,
		entries:  64,
		mask:     63,
		mappable: mB,
	}
	rB.tableMu.Unlock()

	gA, legA, entA, bytesA := rA.registry.pbufCounts()
	if gA != 2 || legA != 4 || entA != 16 || bytesA != pageBytes {
		t.Fatalf("kA counts = (%d,%d,%d,%d), want (2,4,16,%d)", gA, legA, entA, bytesA, pageBytes)
	}

	// Releasing ring A zeroes all kA counters without touching kB.
	fdA.DecRef(ctxA)
	gA, legA, entA, bytesA = rA.registry.pbufCounts()
	if gA != 0 || legA != 0 || entA != 0 || bytesA != 0 {
		t.Errorf("kA counts after Release = (%d,%d,%d,%d), want (0,0,0,0)", gA, legA, entA, bytesA)
	}
	gB, legB, entB, bytesB := rB.registry.pbufCounts()
	if gB != 2 || legB != 16 || entB != 64 || bytesB != 2*pageBytes {
		t.Errorf("kB counts after kA Release = (%d,%d,%d,%d), want (2,16,64,%d)", gB, legB, entB, bytesB, 2*pageBytes)
	}
}

func TestPbufLegacyProvideRemoveSelectRecycleAndCommit(t *testing.T) {
	ctx, _, _, _ := newTestEnv(t, "iouring-pbuf-legacy")
	var params linux.IOUringParams
	fd, err := New(ctx, 4, &params)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer fd.DecRef(ctx)
	r, _ := FromFile(fd)

	// Missing group returns ENOENT on remove and ENOBUFS on select.
	if _, err := r.RemoveBuffers(7, 1); !linuxerr.Equals(linuxerr.ENOENT, err) {
		t.Fatalf("RemoveBuffers(missing) err = %v, want ENOENT", err)
	}
	req := &Request{SQE: linux.IOUringSqe{BufIndexOrGroup: 7}, ring: r}
	if _, err := r.SelectBuffer(&IssueContext{Ctx: ctx, Ring: r}, req, 0); !linuxerr.Equals(linuxerr.ENOBUFS, err) {
		t.Fatalf("SelectBuffer(missing) err = %v, want ENOBUFS", err)
	}

	// Provide 3 buffers starting at bid=10, addr=0x20000, len=128.
	if err := r.ProvideBuffers(7, 0x20000, 128, 3, 10); err != nil {
		t.Fatalf("ProvideBuffers: %v", err)
	}

	// Multishot ring-only selection rejects legacy groups with EINVAL.
	if _, err := r.SelectRingBuffer(&IssueContext{Ctx: ctx, Ring: r}, req, 0); !linuxerr.Equals(linuxerr.EINVAL, err) {
		t.Fatalf("SelectRingBuffer(legacy) err = %v, want EINVAL", err)
	}

	// Select first buffer with truncation to 40 bytes, then recycle it.
	ar, err := r.SelectBuffer(&IssueContext{Ctx: ctx, Ring: r}, req, 40)
	if err != nil {
		t.Fatalf("SelectBuffer(1st): %v", err)
	}
	if ar.Start != 0x20000 || ar.Length() != 40 {
		t.Fatalf("SelectBuffer(1st) range = %v, want [0x20000, +40)", ar)
	}
	r.RecycleBuffer(req)

	// Selecting again returns the recycled bid=10 with its full 128-byte length.
	ar, err = r.SelectBuffer(&IssueContext{Ctx: ctx, Ring: r}, req, 0)
	if err != nil {
		t.Fatalf("SelectBuffer(after recycle): %v", err)
	}
	if ar.Start != 0x20000 || ar.Length() != 128 {
		t.Fatalf("SelectBuffer(after recycle) range = %v, want [0x20000, +128)", ar)
	}
	flags := r.CommitBuffer(req)
	wantFlags := uint32(linux.IORING_CQE_F_BUFFER | (10 << linux.IORING_CQE_BUFFER_SHIFT))
	if flags != wantFlags {
		t.Fatalf("CommitBuffer flags = %#x, want %#x", flags, wantFlags)
	}
	_, legacyCount, _, _ := r.registry.pbufCounts()
	if legacyCount != 2 {
		t.Fatalf("legacyCount after commit = %d, want 2", legacyCount)
	}

	// Remove remaining buffers (requesting 10 removes only the 2 left).
	removed, err := r.RemoveBuffers(7, 10)
	if err != nil || removed != 2 {
		t.Fatalf("RemoveBuffers = (%d, %v), want (2, nil)", removed, err)
	}
	// Removing again from the now-empty existing legacy group returns 0.
	removed, err = r.RemoveBuffers(7, 1)
	if err != nil || removed != 0 {
		t.Fatalf("RemoveBuffers(empty existing) = (%d, %v), want (0, nil)", removed, err)
	}
	_, legacyCount, _, _ = r.registry.pbufCounts()
	if legacyCount != 0 {
		t.Fatalf("legacyCount after remove = %d, want 0", legacyCount)
	}
}

func writeMmapRingEntry(t *testing.T, m *pbufMappable, slot uint16, entry linux.IOUringBuf) {
	t.Helper()
	if err := m.mapInternal(); err != nil {
		t.Fatalf("mapInternal: %v", err)
	}
	var raw [pbufEntrySize]byte
	entry.MarshalBytes(raw[:])
	off := uint64(slot) * pbufEntrySize
	dst := m.seq.DropFirst64(off).TakeFirst64(pbufEntrySize)
	src := safemem.BlockSeqOf(safemem.BlockFromSafeSlice(raw[:]))
	if n, err := safemem.CopySeq(dst, src); err != nil || n != pbufEntrySize {
		t.Fatalf("CopySeq entry: n=%d err=%v", n, err)
	}
}

func storeMmapRingTail(t *testing.T, m *pbufMappable, tail uint16) {
	t.Helper()
	if err := m.mapInternal(); err != nil {
		t.Fatalf("mapInternal: %v", err)
	}
	blk := m.seq.Head().DropFirst(pbufRingTailWordOffset).TakeFirst(4)
	old, err := safemem.LoadUint32(blk)
	if err != nil {
		t.Fatalf("LoadUint32: %v", err)
	}
	word := (old & 0xffff) | (uint32(tail) << 16)
	if _, err := safemem.SwapUint32(blk, word); err != nil {
		t.Fatalf("SwapUint32: %v", err)
	}
}

func attachTestMmapPbufRing(t *testing.T, r *Ring, mf *pgalloc.MemoryFile, bgid uint16, entries uint32) (*pbufGroup, *pbufMappable) {
	t.Helper()
	allocSize, ok := hostarch.Addr(uint64(entries) * pbufEntrySize).RoundUp()
	if !ok {
		t.Fatal("allocSize overflow")
	}
	fr, err := mf.Allocate(uint64(allocSize), pgalloc.AllocOpts{Kind: usage.Anonymous})
	if err != nil {
		t.Fatalf("mf.Allocate: %v", err)
	}
	m := newPbufMappable(mf, fr, r.registry, fr.Length())
	if err := m.initHeader(); err != nil {
		m.releaseOwner()
		t.Fatalf("initHeader: %v", err)
	}
	if err := r.registry.tryReservePbufGroup(); err != nil {
		m.releaseOwner()
		t.Fatalf("tryReservePbufGroup: %v", err)
	}
	if err := r.registry.tryReservePbufRingEntries(int(entries)); err != nil {
		r.registry.releasePbufGroup()
		m.releaseOwner()
		t.Fatalf("tryReservePbufRingEntries: %v", err)
	}
	if err := r.registry.tryReserveRegisteredBufferBytes(uint64(allocSize)); err != nil {
		r.registry.releasePbufRingEntries(int(entries))
		r.registry.releasePbufGroup()
		m.releaseOwner()
		t.Fatalf("tryReserveRegisteredBufferBytes: %v", err)
	}
	r.tableMu.Lock()
	if r.pbufs.groups == nil {
		r.pbufs.groups = make(map[uint16]*pbufGroup)
	}
	r.pbufs.nextGen++
	g := &pbufGroup{
		gen:      r.pbufs.nextGen,
		isRing:   true,
		isMmap:   true,
		entries:  entries,
		mask:     uint16(entries - 1),
		mappable: m,
	}
	r.pbufs.groups[bgid] = g
	r.tableMu.Unlock()
	return g, m
}

func TestPbufRingWrapMaskRecycleAndHostWrite(t *testing.T) {
	ctx, _, mf, _ := newTestEnv(t, "iouring-pbuf-wrap")
	var params linux.IOUringParams
	fd, err := New(ctx, 4, &params)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer fd.DecRef(ctx)
	r, _ := FromFile(fd)

	// Record MemoryFile host-write observations while initializing the mmap ring.
	var observed []memmap.FileRange
	if obs, ok := any(mf).(interface {
		ObserveHostWrites(func(memmap.FileRange)) func()
	}); ok {
		stop := obs.ObserveHostWrites(func(fr memmap.FileRange) {
			observed = append(observed, fr)
		})
		defer stop()
	}

	g, m := attachTestMmapPbufRing(t, r, mf, 3, 4)
	if len(observed) > 0 {
		want := memmap.FileRange{Start: m.fr.Start, End: m.fr.Start + pbufEntrySize}
		found := false
		for _, got := range observed {
			if got.Start <= want.Start && got.End >= want.End {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("host write observer missed pbuf ring header %v; got %v", want, observed)
		}
	}

	// Start near uint16 wrap-around (0xfffe) to verify 16-bit head/tail masking.
	r.tableMu.Lock()
	g.head = 0xfffe
	r.tableMu.Unlock()
	writeMmapRingEntry(t, m, 2, linux.IOUringBuf{Addr: 0x30000, Len: 64, Bid: 20})
	writeMmapRingEntry(t, m, 3, linux.IOUringBuf{Addr: 0x31000, Len: 64, Bid: 21})
	writeMmapRingEntry(t, m, 0, linux.IOUringBuf{Addr: 0x32000, Len: 64, Bid: 22})
	storeMmapRingTail(t, m, 1) // 3 entries available across wrap: fffe, ffff, 0000.

	ic := &IssueContext{Ctx: ctx, Ring: r}
	reqA := &Request{SQE: linux.IOUringSqe{BufIndexOrGroup: 3}, ring: r}
	reqB := &Request{SQE: linux.IOUringSqe{BufIndexOrGroup: 3}, ring: r}
	reqC := &Request{SQE: linux.IOUringSqe{BufIndexOrGroup: 3}, ring: r}

	// Select A (slot 0xfffe, bid 20), then B (slot 0xffff, bid 21).
	arA, err := r.SelectBuffer(ic, reqA, 0)
	if err != nil || arA.Start != 0x30000 {
		t.Fatalf("SelectBuffer(A) = (%v, %v), want 0x30000", arA, err)
	}
	arB, err := r.SelectBuffer(ic, reqB, 0)
	if err != nil || arB.Start != 0x31000 {
		t.Fatalf("SelectBuffer(B) = (%v, %v), want 0x31000", arB, err)
	}

	// Out-of-order recycle of A must NOT overwrite B's slot or double-allocate B.
	r.RecycleBuffer(reqA)
	flagsB := r.CommitBuffer(reqB)
	if bid := flagsB >> linux.IORING_CQE_BUFFER_SHIFT; bid != 21 {
		t.Fatalf("CommitBuffer(B) bid = %d, want 21", bid)
	}

	// Next selection gets recycled A (bid 20), followed by wrapped slot 0 (bid 22).
	arC, err := r.SelectBuffer(ic, reqC, 0)
	if err != nil || arC.Start != 0x30000 {
		t.Fatalf("SelectBuffer(recycled A) = (%v, %v), want 0x30000", arC, err)
	}
	flagsC := r.CommitBuffer(reqC)
	if bid := flagsC >> linux.IORING_CQE_BUFFER_SHIFT; bid != 20 {
		t.Fatalf("CommitBuffer(recycled A) bid = %d, want 20", bid)
	}

	// Select wrapped slot 0, recycle in-order (reverts head from 1 back to 0),
	// then re-select and commit.
	reqD := &Request{SQE: linux.IOUringSqe{BufIndexOrGroup: 3}, ring: r}
	arD, err := r.SelectBuffer(ic, reqD, 16)
	if err != nil || arD.Start != 0x32000 || arD.Length() != 16 {
		t.Fatalf("SelectBuffer(wrap 0) = (%v, %v), want [0x32000, +16)", arD, err)
	}
	r.RecycleBuffer(reqD)
	r.tableMu.RLock()
	headAfterInOrderRecycle := g.head
	r.tableMu.RUnlock()
	if headAfterInOrderRecycle != 0 {
		t.Fatalf("head after in-order recycle = %d, want 0", headAfterInOrderRecycle)
	}

	arD, err = r.SelectBuffer(ic, reqD, 0)
	if err != nil || arD.Start != 0x32000 || arD.Length() != 64 {
		t.Fatalf("SelectBuffer(re-select wrap 0) = (%v, %v), want [0x32000, +64)", arD, err)
	}
	if bid := r.CommitBuffer(reqD) >> linux.IORING_CQE_BUFFER_SHIFT; bid != 22 {
		t.Fatalf("CommitBuffer(wrap 0) bid = %d, want 22", bid)
	}

	// Ring is now empty (head == tail == 1), so selection returns ENOBUFS.
	reqE := &Request{SQE: linux.IOUringSqe{BufIndexOrGroup: 3}, ring: r}
	if _, err := r.SelectBuffer(ic, reqE, 0); !linuxerr.Equals(linuxerr.ENOBUFS, err) {
		t.Fatalf("SelectBuffer(empty) err = %v, want ENOBUFS", err)
	}
}

func TestPbufMappableDefersReleaseUntilUnmap(t *testing.T) {
	ctx, _, mf, _ := newTestEnv(t, "iouring-pbuf-mappable")
	var params linux.IOUringParams
	fd, err := New(ctx, 4, &params)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer fd.DecRef(ctx)
	r, _ := FromFile(fd)

	_, m := attachTestMmapPbufRing(t, r, mf, 4, 8)
	pageSize := uint64(hostarch.PageSize)
	ar := hostarch.AddrRange{Start: 0x40000, End: hostarch.Addr(0x40000 + pageSize)}

	if err := m.AddMapping(ctx, nil, ar, 0, true); err != nil {
		t.Fatalf("AddMapping: %v", err)
	}
	// Expanding CopyMapping fails with EFAULT.
	bigger := hostarch.AddrRange{Start: 0x50000, End: hostarch.Addr(0x50000 + 2*pageSize)}
	if err := m.CopyMapping(ctx, nil, ar, bigger, 0, true); !linuxerr.Equals(linuxerr.EFAULT, err) {
		t.Fatalf("CopyMapping(expand) err = %v, want EFAULT", err)
	}

	// Simulate unregister while VMA stays mapped: backing and byte budget remain alive.
	r.tableMu.Lock()
	delete(r.pbufs.groups, 4)
	r.tableMu.Unlock()
	r.registry.releasePbufRingEntries(8)
	r.registry.releasePbufGroup()
	m.releaseOwner()

	_, _, _, mappedBytes := r.registry.pbufCounts()
	if mappedBytes != pageSize {
		t.Fatalf("mappedBytes while VMA mapped = %d, want %d", mappedBytes, pageSize)
	}
	// Translate still works while VMA is active.
	ts, err := m.Translate(ctx, memmap.MappableRange{Start: 0, End: pageSize}, memmap.MappableRange{Start: 0, End: pageSize}, hostarch.ReadWrite)
	if err != nil || len(ts) != 1 {
		t.Fatalf("Translate while mapped = (%v, %v), want 1 translation", ts, err)
	}

	// Unmapping the VMA frees backing pages and releases byte budget.
	m.RemoveMapping(ctx, nil, ar, 0, true)
	_, _, _, mappedBytes = r.registry.pbufCounts()
	if mappedBytes != 0 {
		t.Fatalf("mappedBytes after RemoveMapping = %d, want 0", mappedBytes)
	}
	// New AddMapping after full release fails with EINVAL.
	if err := m.AddMapping(ctx, nil, ar, 0, true); !linuxerr.Equals(linuxerr.EINVAL, err) {
		t.Fatalf("AddMapping(after release) err = %v, want EINVAL", err)
	}
}

func TestPbufConcurrentSelectRecycleAndMutation(t *testing.T) {
	ctx, _, mf, _ := newTestEnv(t, "iouring-pbuf-race")
	var params linux.IOUringParams
	fd, err := New(ctx, 4, &params)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer fd.DecRef(ctx)
	r, _ := FromFile(fd)

	const entries = 64
	_, m := attachTestMmapPbufRing(t, r, mf, 9, entries)
	for i := range uint16(entries) {
		writeMmapRingEntry(t, m, i, linux.IOUringBuf{
			Addr: 0x100000 + uint64(i)*64,
			Len:  64,
			Bid:  i,
		})
	}
	storeMmapRingTail(t, m, entries)

	// Concurrently select, recycle half, commit the rest; verify zero double commits.
	var seen [entries]atomic.Int32
	var wg sync.WaitGroup
	const workers = 8
	for w := range workers {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			ic := &IssueContext{Ctx: ctx, Ring: r}
			for step := range 32 {
				req := &Request{SQE: linux.IOUringSqe{BufIndexOrGroup: 9}, ring: r}
				_, err := r.SelectBuffer(ic, req, 64)
				if err != nil {
					if !linuxerr.Equals(linuxerr.ENOBUFS, err) {
						t.Errorf("worker %d select err = %v, want ENOBUFS", id, err)
					}
					continue
				}
				if (step+id)%2 == 0 {
					r.RecycleBuffer(req)
					continue
				}
				flags := r.CommitBuffer(req)
				bid := flags >> linux.IORING_CQE_BUFFER_SHIFT
				if bid >= entries {
					t.Errorf("worker %d committed invalid bid %d", id, bid)
					continue
				}
				if c := seen[bid].Add(1); c != 1 {
					t.Errorf("bid %d committed %d times, want 1", bid, c)
				}
			}
		}(w)
	}
	wg.Wait()

	// Drain any remaining unconsumed entries and confirm total committed == entries.
	ic := &IssueContext{Ctx: ctx, Ring: r}
	for {
		req := &Request{SQE: linux.IOUringSqe{BufIndexOrGroup: 9}, ring: r}
		if _, err := r.SelectBuffer(ic, req, 64); err != nil {
			break
		}
		bid := r.CommitBuffer(req) >> linux.IORING_CQE_BUFFER_SHIFT
		if c := seen[bid].Add(1); c != 1 {
			t.Fatalf("drain bid %d committed %d times, want 1", bid, c)
		}
	}
	for i := range entries {
		if got := seen[i].Load(); got != 1 {
			t.Fatalf("bid %d total commits = %d, want 1", i, got)
		}
	}

	// Adversarial concurrent mutation of guest-writable tail and entries must not panic.
	done := make(chan struct{})
	wg.Go(func() {
		var v uint16
		for {
			select {
			case <-done:
				return
			default:
				v += 7
				writeMmapRingEntry(t, m, v&(entries-1), linux.IOUringBuf{
					Addr: ^uint64(0) - uint64(v&31), // triggers address overflow on some reads
					Len:  0xffffffff,
					Bid:  v,
				})
				storeMmapRingTail(t, m, v)
			}
		}
	})
	for range 200 {
		req := &Request{SQE: linux.IOUringSqe{BufIndexOrGroup: 9}, ring: r}
		if _, err := r.SelectBuffer(ic, req, 64); err == nil {
			r.CommitBuffer(req)
		}
	}
	close(done)
	wg.Wait()
}

func TestPbufLegacyProvideOverflowAfterRecycle(t *testing.T) {
	ctx, k, _, _ := newTestEnv(t, "iouring-pbuf-overflow")
	// Raise MaxPbufLegacyBuffers above math.MaxUint16 so the group cap
	// (EOVERFLOW) is tested directly rather than masked by ENOMEM.
	if err := SetLimits(k, Limits{MaxPbufLegacyBuffers: math.MaxUint16 + 16}); err != nil {
		t.Fatalf("SetLimits: %v", err)
	}

	var params linux.IOUringParams
	fd, err := New(ctx, 4, &params)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer fd.DecRef(ctx)
	r, _ := FromFile(fd)

	const bgid = 3
	if err := r.ProvideBuffers(bgid, 0x10000, 64, math.MaxUint16, 0); err != nil {
		t.Fatalf("ProvideBuffers(MaxUint16): %v", err)
	}
	req := &Request{SQE: linux.IOUringSqe{BufIndexOrGroup: bgid}, ring: r}
	if _, err := r.SelectBuffer(&IssueContext{Ctx: ctx, Ring: r}, req, 0); err != nil {
		t.Fatalf("SelectBuffer: %v", err)
	}
	if err := r.ProvideBuffers(bgid, 0x2000000, 64, 1, 0); err != nil {
		t.Fatalf("ProvideBuffers(+1 while selected): %v", err)
	}
	r.RecycleBuffer(req)

	r.tableMu.RLock()
	gotLen := r.pbufs.groups[bgid].legacyLen()
	r.tableMu.RUnlock()
	if gotLen != math.MaxUint16+1 {
		t.Fatalf("legacyLen after RecycleBuffer = %d, want %d", gotLen, math.MaxUint16+1)
	}

	if err := r.ProvideBuffers(bgid, 0x3000000, 64, 1, 0); !linuxerr.Equals(linuxerr.EOVERFLOW, err) {
		t.Fatalf("ProvideBuffers(when legacyLen > MaxUint16) err = %v, want EOVERFLOW", err)
	}

	r.tableMu.RLock()
	gotLen = r.pbufs.groups[bgid].legacyLen()
	r.tableMu.RUnlock()
	if gotLen != math.MaxUint16+1 {
		t.Fatalf("legacyLen after rejected ProvideBuffers = %d, want %d", gotLen, math.MaxUint16+1)
	}
}
