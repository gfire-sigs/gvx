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
	"os"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/memutil"
	"z.gfire.dev/gvx/pkg/safemem"
	"z.gfire.dev/gvx/pkg/sentry/fsimpl/eventfd"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/sentry/kernel/auth"
	"z.gfire.dev/gvx/pkg/sentry/memmap"
	"z.gfire.dev/gvx/pkg/sentry/pgalloc"
	"z.gfire.dev/gvx/pkg/sentry/usage"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
	"z.gfire.dev/gvx/pkg/usermem"
	"z.gfire.dev/gvx/pkg/waiter"
)

type testContext struct {
	context.Context
	k     *kernel.Kernel
	mf    *pgalloc.MemoryFile
	creds *auth.Credentials
}

func (c *testContext) Value(key any) any {
	switch key {
	case kernel.CtxKernel:
		return c.k
	case pgalloc.CtxMemoryFile:
		return c.mf
	case auth.CtxCredentials:
		return c.creds
	default:
		return c.Context.Value(key)
	}
}

func newTestEnv(t *testing.T, name string) (*testContext, *kernel.Kernel, *pgalloc.MemoryFile, *usage.MemoryLocked) {
	t.Helper()
	fd, err := memutil.CreateMemFD(name, 0)
	if err != nil {
		t.Fatalf("CreateMemFD(%q): %v", name, err)
	}
	f := os.NewFile(uintptr(fd), name)
	acct := &usage.MemoryLocked{}
	mf, err := pgalloc.NewMemoryFile(f, pgalloc.MemoryFileOpts{
		DisableIMAWorkAround: true,
		Accounting:           acct,
	})
	if err != nil {
		_ = f.Close()
		t.Fatalf("NewMemoryFile(%q): %v", name, err)
	}
	t.Cleanup(mf.Destroy)

	k := &kernel.Kernel{}
	k.SetMemoryFile(mf)
	// Runs before mf.Destroy (cleanups run last-in first-out).
	t.Cleanup(func() { drainTestEngine(k) })
	userNS := auth.NewRootUserNamespace()
	creds := auth.NewRootCredentials(userNS)
	ctx := &testContext{
		Context: context.Background(),
		k:       k,
		mf:      mf,
		creds:   creds,
	}
	if err := k.VFS().Init(ctx); err != nil {
		t.Fatalf("VFS.Init: %v", err)
	}
	return ctx, k, mf, acct
}

// guestRingView accesses the ring exclusively through translated MemoryFile
// mappings, matching the exact shared bytes visible to guest user space.
type guestRingView struct {
	t      *testing.T
	params linux.IOUringParams
	rings  safemem.BlockSeq
	sqes   safemem.BlockSeq
}

func mapGuestRingView(t *testing.T, ctx context.Context, fd *vfs.FileDescription, params linux.IOUringParams) *guestRingView {
	t.Helper()
	ringsRange := translateRegion(t, ctx, fd, linux.IORING_OFF_SQ_RING)
	sqesRange := translateRegion(t, ctx, fd, linux.IORING_OFF_SQES)

	mf := pgalloc.MemoryFileFromContext(ctx)
	ringsSeq, err := mf.MapInternal(ringsRange, hostarch.ReadWrite)
	if err != nil {
		t.Fatalf("MapInternal(rings): %v", err)
	}
	sqesSeq, err := mf.MapInternal(sqesRange, hostarch.ReadWrite)
	if err != nil {
		t.Fatalf("MapInternal(sqes): %v", err)
	}
	return &guestRingView{
		t:      t,
		params: params,
		rings:  ringsSeq,
		sqes:   sqesSeq,
	}
}

func translateRegion(t *testing.T, ctx context.Context, fd *vfs.FileDescription, offset uint64) memmap.FileRange {
	t.Helper()
	opts := memmap.MMapOpts{
		Length: uint64(hostarch.PageSize),
		Offset: offset,
	}
	if err := fd.ConfigureMMap(ctx, &opts); err != nil {
		t.Fatalf("ConfigureMMap(offset=%#x): %v", offset, err)
	}
	if opts.MappingIdentity != nil {
		defer opts.MappingIdentity.DecRef(ctx)
	}
	ts, err := opts.Mappable.Translate(ctx,
		memmap.MappableRange{Start: 0, End: uint64(hostarch.PageSize)},
		memmap.MappableRange{Start: 0, End: 1 << 30},
		hostarch.ReadWrite,
	)
	if err != nil {
		t.Fatalf("Translate(offset=%#x): %v", offset, err)
	}
	if len(ts) != 1 {
		t.Fatalf("Translate(offset=%#x) returned %d translations, want 1", offset, len(ts))
	}
	return ts[0].FileRange()
}

func (g *guestRingView) loadWord(off uint32) uint32 {
	g.t.Helper()
	v, err := safemem.LoadUint32(g.rings.Head().DropFirst(int(off)).TakeFirst(4))
	if err != nil {
		g.t.Fatalf("LoadUint32(off=%d): %v", off, err)
	}
	return v
}

func (g *guestRingView) storeWord(off uint32, val uint32) {
	g.t.Helper()
	if _, err := safemem.SwapUint32(g.rings.Head().DropFirst(int(off)).TakeFirst(4), val); err != nil {
		g.t.Fatalf("SwapUint32(off=%d): %v", off, err)
	}
}

func (g *guestRingView) writeSQArray(slot uint32, sqeIdx uint32) {
	g.t.Helper()
	var buf [4]byte
	hostarch.ByteOrder.PutUint32(buf[:], sqeIdx)
	off := uint64(g.params.SqOff.Array) + uint64(slot)*4
	dst := g.rings.DropFirst64(off).TakeFirst64(4)
	src := safemem.BlockSeqOf(safemem.BlockFromSafeSlice(buf[:]))
	if n, err := safemem.CopySeq(dst, src); err != nil || n != 4 {
		g.t.Fatalf("writeSQArray(slot=%d): n=%d err=%v", slot, n, err)
	}
}

func (g *guestRingView) writeSQE(idx uint32, sqe linux.IOUringSqe) {
	g.t.Helper()
	var buf [sqeByteSize]byte
	sqe.MarshalBytes(buf[:])
	off := uint64(idx) * sqeByteSize
	dst := g.sqes.DropFirst64(off).TakeFirst64(sqeByteSize)
	src := safemem.BlockSeqOf(safemem.BlockFromSafeSlice(buf[:]))
	if n, err := safemem.CopySeq(dst, src); err != nil || n != sqeByteSize {
		g.t.Fatalf("writeSQE(idx=%d): n=%d err=%v", idx, n, err)
	}
}

func (g *guestRingView) readCQE(slot uint32) linux.IOUringCqe {
	g.t.Helper()
	var buf [cqeByteSize]byte
	off := uint64(g.params.CqOff.Cqes) + uint64(slot)*cqeByteSize
	src := g.rings.DropFirst64(off).TakeFirst64(cqeByteSize)
	dst := safemem.BlockSeqOf(safemem.BlockFromSafeSlice(buf[:]))
	if n, err := safemem.CopySeq(dst, src); err != nil || n != cqeByteSize {
		g.t.Fatalf("readCQE(slot=%d): n=%d err=%v", slot, n, err)
	}
	var cqe linux.IOUringCqe
	cqe.UnmarshalBytes(buf[:])
	return cqe
}

func TestNewRejectsUnsupportedSetupFlags(t *testing.T) {
	ctx, _, _, _ := newTestEnv(t, "iouring-flags")

	unsupported := []struct {
		name string
		flag uint32
	}{
		{"IOPOLL", linux.IORING_SETUP_IOPOLL},
		{"SQPOLL with COOP_TASKRUN", linux.IORING_SETUP_SQPOLL | linux.IORING_SETUP_COOP_TASKRUN},
		{"SQPOLL with TASKRUN_FLAG", linux.IORING_SETUP_SQPOLL | linux.IORING_SETUP_TASKRUN_FLAG},
		{"SQPOLL with DEFER_TASKRUN", linux.IORING_SETUP_SQPOLL | linux.IORING_SETUP_SINGLE_ISSUER | linux.IORING_SETUP_DEFER_TASKRUN},
		{"TASKRUN_FLAG without COOP or DEFER", linux.IORING_SETUP_TASKRUN_FLAG},
		{"SQE128", linux.IORING_SETUP_SQE128},
		{"CQE32", linux.IORING_SETUP_CQE32},
		{"DEFER_TASKRUN without SINGLE_ISSUER", linux.IORING_SETUP_DEFER_TASKRUN},
		{"NO_MMAP", linux.IORING_SETUP_NO_MMAP},
		{"REGISTERED_FD_ONLY", linux.IORING_SETUP_REGISTERED_FD_ONLY},
		{"HYBRID_IOPOLL", linux.IORING_SETUP_HYBRID_IOPOLL},
		{"unknown high bit", 1 << 30},
	}

	for _, tc := range unsupported {
		t.Run(tc.name, func(t *testing.T) {
			params := linux.IOUringParams{Flags: tc.flag}
			fd, err := New(ctx, 4, &params)
			if fd != nil {
				fd.DecRef(ctx)
			}
			if !linuxerr.Equals(linuxerr.EINVAL, err) {
				t.Fatalf("New(flag=%#x) err = %v, want EINVAL", tc.flag, err)
			}
		})
	}

	t.Run("zero entries", func(t *testing.T) {
		var params linux.IOUringParams
		fd, err := New(ctx, 0, &params)
		if fd != nil {
			fd.DecRef(ctx)
		}
		if !linuxerr.Equals(linuxerr.EINVAL, err) {
			t.Fatalf("New(entries=0) err = %v, want EINVAL", err)
		}
	})

	t.Run("nonzero resv", func(t *testing.T) {
		params := linux.IOUringParams{Resv: [3]uint32{0, 1, 0}}
		fd, err := New(ctx, 4, &params)
		if fd != nil {
			fd.DecRef(ctx)
		}
		if !linuxerr.Equals(linuxerr.EINVAL, err) {
			t.Fatalf("New(resv!=0) err = %v, want EINVAL", err)
		}
	})
}

func TestNewClampsEntriesOnlyWithClamp(t *testing.T) {
	ctx, _, _, _ := newTestEnv(t, "iouring-clamp")

	t.Run("oversized SQ fails without CLAMP", func(t *testing.T) {
		var params linux.IOUringParams
		fd, err := New(ctx, linux.IORING_MAX_ENTRIES+1, &params)
		if fd != nil {
			fd.DecRef(ctx)
		}
		if !linuxerr.Equals(linuxerr.EINVAL, err) {
			t.Fatalf("New(oversized SQ) err = %v, want EINVAL", err)
		}
	})

	t.Run("oversized SQ clamps with CLAMP", func(t *testing.T) {
		params := linux.IOUringParams{Flags: linux.IORING_SETUP_CLAMP}
		fd, err := New(ctx, linux.IORING_MAX_ENTRIES+17, &params)
		if err != nil {
			t.Fatalf("New(CLAMP): %v", err)
		}
		defer fd.DecRef(ctx)
		if params.SqEntries != linux.IORING_MAX_ENTRIES {
			t.Errorf("SqEntries = %d, want %d", params.SqEntries, linux.IORING_MAX_ENTRIES)
		}
		if params.CqEntries != linux.IORING_MAX_CQ_ENTRIES {
			t.Errorf("CqEntries = %d, want %d", params.CqEntries, linux.IORING_MAX_CQ_ENTRIES)
		}
	})

	t.Run("oversized CQ fails without CLAMP", func(t *testing.T) {
		params := linux.IOUringParams{
			Flags:     linux.IORING_SETUP_CQSIZE,
			CqEntries: linux.IORING_MAX_CQ_ENTRIES + 1,
		}
		fd, err := New(ctx, 4, &params)
		if fd != nil {
			fd.DecRef(ctx)
		}
		if !linuxerr.Equals(linuxerr.EINVAL, err) {
			t.Fatalf("New(oversized CQ) err = %v, want EINVAL", err)
		}
	})

	t.Run("oversized CQ clamps with CLAMP", func(t *testing.T) {
		params := linux.IOUringParams{
			Flags:     linux.IORING_SETUP_CQSIZE | linux.IORING_SETUP_CLAMP,
			CqEntries: linux.IORING_MAX_CQ_ENTRIES + 99,
		}
		fd, err := New(ctx, 4, &params)
		if err != nil {
			t.Fatalf("New(CQSIZE|CLAMP): %v", err)
		}
		defer fd.DecRef(ctx)
		if params.SqEntries != 4 {
			t.Errorf("SqEntries = %d, want 4", params.SqEntries)
		}
		if params.CqEntries != linux.IORING_MAX_CQ_ENTRIES {
			t.Errorf("CqEntries = %d, want %d", params.CqEntries, linux.IORING_MAX_CQ_ENTRIES)
		}
	})

	t.Run("CQSIZE smaller than SqEntries fails", func(t *testing.T) {
		params := linux.IOUringParams{
			Flags:     linux.IORING_SETUP_CQSIZE,
			CqEntries: 2,
		}
		fd, err := New(ctx, 8, &params)
		if fd != nil {
			fd.DecRef(ctx)
		}
		if !linuxerr.Equals(linuxerr.EINVAL, err) {
			t.Fatalf("New(CQSIZE < SQ) err = %v, want EINVAL", err)
		}
	})
}

func TestNewParamsDescribeMappableRegions(t *testing.T) {
	ctx, k, _, acct := newTestEnv(t, "iouring-mmap")
	reg := registryFor(k)

	for _, tc := range []struct {
		name      string
		flags     uint32
		noSQArray bool
	}{
		{"default", 0, false},
		{"NO_SQARRAY", linux.IORING_SETUP_NO_SQARRAY, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			beforeBytes, _ := acct.Copy()
			params := linux.IOUringParams{Flags: tc.flags}
			fd, err := New(ctx, 6, &params)
			if err != nil {
				t.Fatalf("New: %v", err)
			}

			if params.SqEntries != 8 || params.CqEntries != 16 {
				fd.DecRef(ctx)
				t.Fatalf("entries = (%d, %d), want (8, 16)", params.SqEntries, params.CqEntries)
			}
			wantFeats := uint32(linux.IORING_FEAT_SINGLE_MMAP |
				linux.IORING_FEAT_NODROP |
				linux.IORING_FEAT_SUBMIT_STABLE |
				linux.IORING_FEAT_RW_CUR_POS |
				linux.IORING_FEAT_CUR_PERSONALITY |
				linux.IORING_FEAT_FAST_POLL |
				linux.IORING_FEAT_POLL_32BITS |
				linux.IORING_FEAT_SQPOLL_NONFIXED |
				linux.IORING_FEAT_EXT_ARG |
				linux.IORING_FEAT_NATIVE_WORKERS |
				linux.IORING_FEAT_RSRC_TAGS |
				linux.IORING_FEAT_CQE_SKIP |
				linux.IORING_FEAT_LINKED_FILE |
				linux.IORING_FEAT_REG_REG_RING)
			if params.Features != wantFeats {
				t.Errorf("Features = %#x, want %#x", params.Features, wantFeats)
			}

			sqFR := translateRegion(t, ctx, fd, linux.IORING_OFF_SQ_RING)
			cqFR := translateRegion(t, ctx, fd, linux.IORING_OFF_CQ_RING)
			sqesFR := translateRegion(t, ctx, fd, linux.IORING_OFF_SQES)
			if sqFR != cqFR {
				t.Errorf("SQ_RING %v != CQ_RING %v (violates SINGLE_MMAP)", sqFR, cqFR)
			}

			ringsLen := sqFR.Length()
			for _, off := range []uint32{
				params.SqOff.Head, params.SqOff.Tail, params.SqOff.RingMask,
				params.SqOff.RingEntries, params.SqOff.Flags, params.SqOff.Dropped,
				params.CqOff.Head, params.CqOff.Tail, params.CqOff.RingMask,
				params.CqOff.RingEntries, params.CqOff.Overflow, params.CqOff.Flags,
			} {
				if uint64(off)+4 > ringsLen {
					t.Errorf("header offset %d exceeds mapped rings length %d", off, ringsLen)
				}
			}
			if uint64(params.CqOff.Cqes)+uint64(params.CqEntries)*cqeByteSize > ringsLen {
				t.Errorf("CQE array [%d, %d) exceeds mapped rings length %d",
					params.CqOff.Cqes, uint64(params.CqOff.Cqes)+uint64(params.CqEntries)*cqeByteSize, ringsLen)
			}
			if tc.noSQArray {
				if params.SqOff.Array != 0 {
					t.Errorf("NO_SQARRAY SqOff.Array = %d, want 0", params.SqOff.Array)
				}
			} else if uint64(params.SqOff.Array)+uint64(params.SqEntries)*sqIdxByteSize > ringsLen {
				t.Errorf("SQ array exceeds mapped rings length %d", ringsLen)
			}
			if uint64(params.SqEntries)*sqeByteSize > sqesFR.Length() {
				t.Errorf("SQE array exceeds mapped sqes length %d", sqesFR.Length())
			}

			// Verify initial ring header words directly from translated memory.
			view := mapGuestRingView(t, ctx, fd, params)
			if got := view.loadWord(params.SqOff.RingMask); got != params.SqEntries-1 {
				t.Errorf("mapped sq_ring_mask = %d, want %d", got, params.SqEntries-1)
			}
			if got := view.loadWord(params.SqOff.RingEntries); got != params.SqEntries {
				t.Errorf("mapped sq_ring_entries = %d, want %d", got, params.SqEntries)
			}
			if got := view.loadWord(params.CqOff.RingMask); got != params.CqEntries-1 {
				t.Errorf("mapped cq_ring_mask = %d, want %d", got, params.CqEntries-1)
			}
			if got := view.loadWord(params.CqOff.RingEntries); got != params.CqEntries {
				t.Errorf("mapped cq_ring_entries = %d, want %d", got, params.CqEntries)
			}

			// Reject unknown offsets and out-of-bounds translations.
			for _, badOff := range []uint64{0x4000, linux.IORING_OFF_PBUF_RING, 0x20000000} {
				opts := memmap.MMapOpts{Length: uint64(hostarch.PageSize), Offset: badOff}
				if err := fd.ConfigureMMap(ctx, &opts); !linuxerr.Equals(linuxerr.EINVAL, err) {
					t.Errorf("ConfigureMMap(offset=%#x) err = %v, want EINVAL", badOff, err)
				}
			}
			opts := memmap.MMapOpts{Length: uint64(hostarch.PageSize), Offset: linux.IORING_OFF_SQES}
			if err := fd.ConfigureMMap(ctx, &opts); err != nil {
				fd.DecRef(ctx)
				t.Fatalf("ConfigureMMap(SQES): %v", err)
			}
			if opts.MappingIdentity != nil {
				opts.MappingIdentity.DecRef(ctx)
			}
			_, err = opts.Mappable.Translate(ctx,
				memmap.MappableRange{Start: sqesFR.Length(), End: sqesFR.Length() + uint64(hostarch.PageSize)},
				memmap.MappableRange{Start: sqesFR.Length(), End: sqesFR.Length() + uint64(hostarch.PageSize)},
				hostarch.Read,
			)
			if err == nil {
				t.Errorf("Translate past SQES end succeeded, want BusError")
			}

			// Verify AddMapping and CopyMapping forbid expansion beyond region.
			growAR := hostarch.AddrRange{Start: 0x10000, End: 0x10000 + hostarch.Addr(sqesFR.Length()+uint64(hostarch.PageSize))}
			sameAR := hostarch.AddrRange{Start: 0x10000, End: 0x10000 + hostarch.Addr(sqesFR.Length())}
			if err := opts.Mappable.AddMapping(ctx, nil, hostarch.AddrRange{Start: 0x20000, End: 0x20000 + hostarch.Addr(hostarch.PageSize)}, sqesFR.Length(), true); !linuxerr.Equals(linuxerr.EFAULT, err) {
				t.Errorf("AddMapping past region end err = %v, want EFAULT", err)
			}
			if err := opts.Mappable.CopyMapping(ctx, nil, sameAR, growAR, 0, true); !linuxerr.Equals(linuxerr.EFAULT, err) {
				t.Errorf("CopyMapping growth err = %v, want EFAULT", err)
			}

			// Drop the final reference and confirm ring release frees ranges and limits.
			fd.DecRef(ctx)
			if got := reg.ringCount(); got != 0 {
				t.Errorf("ringCount after final DecRef = %d, want 0 (ConfigureMMap ref leak?)", got)
			}
			if got := reg.inflightCount(); got != 0 {
				t.Errorf("inflightCount after final DecRef = %d, want 0", got)
			}
			afterBytes, _ := acct.Copy()
			if afterBytes.Anonymous != beforeBytes.Anonymous {
				t.Errorf("Anonymous memory after Release = %d, want %d", afterBytes.Anonymous, beforeBytes.Anonymous)
			}
		})
	}
}

func TestSQPendingCapsGuestTail(t *testing.T) {
	ctx, _, _, _ := newTestEnv(t, "iouring-sq-cap")

	var params linux.IOUringParams
	fd, err := New(ctx, 4, &params)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer fd.DecRef(ctx)

	ring, ok := FromFile(fd)
	if !ok {
		t.Fatal("FromFile returned false")
	}
	view := mapGuestRingView(t, ctx, fd, params)

	for i := range params.SqEntries {
		view.writeSQE(i, linux.IOUringSqe{
			Opcode:   linux.IORING_OP_NOP,
			UserData: 0x1000 + uint64(i),
		})
		view.writeSQArray(i, i)
	}
	// Publish a malicious guest sq.tail far ahead of sq.head.
	view.storeWord(params.SqOff.Tail, params.SqEntries+1000)

	n, err := ring.submitWithContext(ctx, nil, params.SqEntries+500)
	if err != nil {
		t.Fatalf("submitWithContext: %v", err)
	}
	if uint32(n) != params.SqEntries {
		t.Fatalf("submitted = %d, want capped sq_entries %d", n, params.SqEntries)
	}
	if got := view.loadWord(params.SqOff.Head); got != params.SqEntries {
		t.Errorf("mapped sq.head = %d, want %d", got, params.SqEntries)
	}
	if got := view.loadWord(params.CqOff.Tail); got != params.SqEntries {
		t.Errorf("mapped cq.tail = %d, want %d", got, params.SqEntries)
	}
	for i := range params.SqEntries {
		cqe := view.readCQE(i)
		if cqe.UserData != 0x1000+uint64(i) || cqe.Res != 0 {
			t.Errorf("cqe[%d] = {UserData:%#x Res:%d}, want {%#x 0}", i, cqe.UserData, cqe.Res, 0x1000+uint64(i))
		}
	}
}

func TestSQHeadPublishedAfterSQECopy(t *testing.T) {
	ctx, _, _, _ := newTestEnv(t, "iouring-sq-order")

	params := linux.IOUringParams{
		Flags:     linux.IORING_SETUP_CQSIZE | linux.IORING_SETUP_NO_SQARRAY,
		CqEntries: 256,
	}
	fd, err := New(ctx, 4, &params)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer fd.DecRef(ctx)

	ring, _ := FromFile(fd)
	view := mapGuestRingView(t, ctx, fd, params)

	const total = 128
	// Producer goroutine watches mapped sq.head and overwrites each released
	// SQE slot with a poison opcode immediately after sq.head advances, then
	// advances poisoned so the main loop never races on slot refill.
	var poisoned atomic.Uint32
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := uint32(0); i < total; i++ {
			for view.loadWord(params.SqOff.Head) <= i {
			}
			// Immediately clobber the slot the engine just published as free.
			view.writeSQE(i&(params.SqEntries-1), linux.IOUringSqe{
				Opcode:   linux.IORING_OP_URING_CMD,
				UserData: 0xdeadbeef,
			})
			poisoned.Store(i + 1)
		}
	}()

	for i := uint32(0); i < total; i++ {
		// Wait until the poisoner finished overwriting every prior slot so
		// our own writeSQE never collides with a delayed poison write.
		for poisoned.Load() < i {
			runtime.Gosched()
		}
		slot := i & (params.SqEntries - 1)
		view.writeSQE(slot, linux.IOUringSqe{
			Opcode:   linux.IORING_OP_NOP,
			UserData: uint64(i + 1),
		})
		view.storeWord(params.SqOff.Tail, i+1)
		n, err := ring.submitWithContext(ctx, nil, 1)
		if err != nil || n != 1 {
			t.Fatalf("iter %d: submit = (%d, %v), want (1, nil)", i, n, err)
		}
	}
	wg.Wait()

	for i := uint32(0); i < total; i++ {
		cqe := view.readCQE(i)
		if cqe.UserData != uint64(i+1) || cqe.Res != 0 {
			t.Fatalf("cqe[%d] = {UserData:%#x Res:%d}, want {%#x 0}", i, cqe.UserData, cqe.Res, i+1)
		}
	}
}

func TestSQIndexOutOfRangeCountsDropped(t *testing.T) {
	ctx, _, _, _ := newTestEnv(t, "iouring-sq-dropped")

	var params linux.IOUringParams
	fd, err := New(ctx, 4, &params)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer fd.DecRef(ctx)

	ring, ok := FromFile(fd)
	if !ok {
		t.Fatal("FromFile returned false")
	}
	view := mapGuestRingView(t, ctx, fd, params)

	// Write an out-of-range index into slot 0 and a valid NOP into slot 1.
	view.writeSQArray(0, params.SqEntries)
	view.writeSQE(1, linux.IOUringSqe{Opcode: linux.IORING_OP_NOP, UserData: 0xbeef})
	view.writeSQArray(1, 1)
	view.storeWord(params.SqOff.Tail, 2)

	n, err := ring.submitWithContext(ctx, nil, 1)
	if err != nil {
		t.Fatalf("first submit: %v", err)
	}
	if n != 0 {
		t.Fatalf("first submit = %d, want 0 for dropped slot", n)
	}
	if got := view.loadWord(params.SqOff.Dropped); got != 1 {
		t.Fatalf("mapped sq_dropped = %d, want 1", got)
	}
	if got := view.loadWord(params.SqOff.Head); got != 1 {
		t.Errorf("mapped sq.head = %d, want 1", got)
	}
	if got := view.loadWord(params.CqOff.Tail); got != 0 {
		t.Errorf("mapped cq.tail = %d, want 0", got)
	}

	// Next submission consumes slot 1 normally.
	n, err = ring.submitWithContext(ctx, nil, 1)
	if err != nil {
		t.Fatalf("second submit: %v", err)
	}
	if n != 1 {
		t.Fatalf("second submit = %d, want 1", n)
	}
	cqe := view.readCQE(0)
	if cqe.UserData != 0xbeef || cqe.Res != 0 {
		t.Errorf("cqe[0] = {UserData:%#x Res:%d}, want {0xbeef 0}", cqe.UserData, cqe.Res)
	}
}

func TestOverflowQueueKeepsOrder(t *testing.T) {
	ctx, _, _, _ := newTestEnv(t, "iouring-overflow")

	params := linux.IOUringParams{
		Flags:     linux.IORING_SETUP_CQSIZE | linux.IORING_SETUP_NO_SQARRAY,
		CqEntries: 4,
	}
	fd, err := New(ctx, 4, &params)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer fd.DecRef(ctx)

	ring, ok := FromFile(fd)
	if !ok {
		t.Fatal("FromFile returned false")
	}
	view := mapGuestRingView(t, ctx, fd, params)

	submitBatch := func(base uint64, count uint32, tailStart uint32) uint32 {
		for i := range count {
			slot := (tailStart + i) & (params.SqEntries - 1)
			view.writeSQE(slot, linux.IOUringSqe{
				Opcode:   linux.IORING_OP_NOP,
				UserData: base + uint64(i),
			})
		}
		nextTail := tailStart + count
		view.storeWord(params.SqOff.Tail, nextTail)
		n, err := ring.submitWithContext(ctx, nil, count)
		if err != nil {
			t.Fatalf("submitBatch(base=%d): %v", base, err)
		}
		if uint32(n) != count {
			t.Fatalf("submitBatch(base=%d) = %d, want %d", base, n, count)
		}
		return nextTail
	}

	// Fill all 4 CQ slots without consuming cq.head.
	sqTail := submitBatch(100, 4, 0)
	if flags := view.loadWord(params.SqOff.Flags); flags&linux.IORING_SQ_CQ_OVERFLOW != 0 {
		t.Fatalf("sq_flags = %#x before overflow, want IORING_SQ_CQ_OVERFLOW clear", flags)
	}

	// Submit 6 more completions into overflow across two batches.
	sqTail = submitBatch(104, 4, sqTail)
	_ = submitBatch(108, 2, sqTail)

	if flags := view.loadWord(params.SqOff.Flags); flags&linux.IORING_SQ_CQ_OVERFLOW == 0 {
		t.Fatalf("sq_flags = %#x during overflow, want IORING_SQ_CQ_OVERFLOW set", flags)
	}
	if dropped := view.loadWord(params.CqOff.Overflow); dropped != 0 {
		t.Errorf("cq_overflow = %d, want 0 under NODROP", dropped)
	}
	if ready := ring.Readiness(waiter.ReadableEvents); ready != waiter.ReadableEvents {
		t.Errorf("Readiness = %v, want ReadableEvents", ready)
	}

	// Drain all 10 CQEs in increments of 2 and confirm exact FIFO order.
	var got []uint64
	cqHead := uint32(0)
	for len(got) < 10 {
		cqTail := view.loadWord(params.CqOff.Tail)
		for cqHead != cqTail {
			cqe := view.readCQE(cqHead & (params.CqEntries - 1))
			if cqe.Res != 0 {
				t.Fatalf("cqe[%d].Res = %d, want 0", len(got), cqe.Res)
			}
			got = append(got, cqe.UserData)
			cqHead++
			view.storeWord(params.CqOff.Head, cqHead)
			if len(got)%2 == 0 {
				break
			}
		}
		if err := ring.Wait(nil, WaitSpec{MinComplete: 0}); err != nil {
			t.Fatalf("Wait(minComplete=0): %v", err)
		}
	}

	for i, ud := range got {
		want := uint64(100 + i)
		if ud != want {
			t.Fatalf("cqe[%d].UserData = %d, want %d (full sequence: %v)", i, ud, want, got)
		}
	}
	if flags := view.loadWord(params.SqOff.Flags); flags&linux.IORING_SQ_CQ_OVERFLOW != 0 {
		t.Errorf("sq_flags = %#x after drain, want IORING_SQ_CQ_OVERFLOW clear", flags)
	}
	if dropped := view.loadWord(params.CqOff.Overflow); dropped != 0 {
		t.Errorf("cq_overflow = %d, want 0", dropped)
	}
}

func TestOverflowBacklogBoundedByMaxInflight(t *testing.T) {
	ctx, k, _, _ := newTestEnv(t, "iouring-overflow-bound")
	if err := SetLimits(k, Limits{MaxInflight: 3}); err != nil {
		t.Fatalf("SetLimits: %v", err)
	}
	reg := registryFor(k)

	params := linux.IOUringParams{
		Flags:     linux.IORING_SETUP_CQSIZE | linux.IORING_SETUP_NO_SQARRAY,
		CqEntries: 4,
	}
	fd, err := New(ctx, 4, &params)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	ring, _ := FromFile(fd)
	view := mapGuestRingView(t, ctx, fd, params)

	// Fill all 4 CQ slots; each releases its inflight reservation on CQ write.
	for i := range uint32(4) {
		view.writeSQE(i, linux.IOUringSqe{Opcode: linux.IORING_OP_NOP, UserData: uint64(i)})
	}
	view.storeWord(params.SqOff.Tail, 4)
	if n, err := ring.submitWithContext(ctx, nil, 4); err != nil || n != 4 {
		fd.DecRef(ctx)
		t.Fatalf("initial submit = (%d, %v), want (4, nil)", n, err)
	}
	if got := reg.inflightCount(); got != 0 {
		t.Fatalf("inflightCount after CQ fill = %d, want 0", got)
	}

	// Queue 4 more while CQ is full and MaxInflight=3: only 3 fit in overflow,
	// returning a short count of 3 without consuming the 4th SQE.
	for i := range uint32(4) {
		view.writeSQE(i, linux.IOUringSqe{Opcode: linux.IORING_OP_NOP, UserData: uint64(10 + i)})
	}
	view.storeWord(params.SqOff.Tail, 8)
	n, err := ring.submitWithContext(ctx, nil, 4)
	if err != nil || n != 3 {
		fd.DecRef(ctx)
		t.Fatalf("overflow submit = (%d, %v), want short count (3, nil)", n, err)
	}
	if got := view.loadWord(params.SqOff.Head); got != 7 {
		t.Errorf("sq.head after short submit = %d, want 7", got)
	}
	if got := reg.inflightCount(); got != 3 {
		t.Errorf("inflightCount = %d, want 3", got)
	}

	// Attempting to submit the remaining SQE while at capacity returns EBUSY
	// and leaves sq.head unchanged.
	n, err = ring.submitWithContext(ctx, nil, 1)
	if n != 0 || !linuxerr.Equals(linuxerr.EBUSY, err) {
		fd.DecRef(ctx)
		t.Fatalf("submit at capacity = (%d, %v), want (0, EBUSY)", n, err)
	}
	if got := view.loadWord(params.SqOff.Head); got != 7 {
		t.Errorf("sq.head after EBUSY = %d, want 7", got)
	}

	// Releasing the ring while overflow CQEs remain queued returns all
	// reserved slots to zero.
	fd.DecRef(ctx)
	if got := reg.inflightCount(); got != 0 {
		t.Fatalf("inflightCount after Release = %d, want 0", got)
	}
	if got := reg.ringCount(); got != 0 {
		t.Fatalf("ringCount after Release = %d, want 0", got)
	}
}

func TestEnterWithZeroSubmitFlushesOverflow(t *testing.T) {
	ctx, k, _, _ := newTestEnv(t, "iouring-zero-flush")
	reg := registryFor(k)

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

	// Fill 4 CQ slots plus 2 overflow entries.
	for i := range uint32(4) {
		view.writeSQE(i, linux.IOUringSqe{Opcode: linux.IORING_OP_NOP, UserData: uint64(i)})
	}
	view.storeWord(params.SqOff.Tail, 4)
	if n, err := ring.submitWithContext(ctx, nil, 4); err != nil || n != 4 {
		t.Fatalf("first submit = (%d, %v), want (4, nil)", n, err)
	}
	for i := range uint32(2) {
		view.writeSQE(i, linux.IOUringSqe{Opcode: linux.IORING_OP_NOP, UserData: uint64(100 + i)})
	}
	view.storeWord(params.SqOff.Tail, 6)
	if n, err := ring.submitWithContext(ctx, nil, 2); err != nil || n != 2 {
		t.Fatalf("second submit = (%d, %v), want (2, nil)", n, err)
	}
	if flags := view.loadWord(params.SqOff.Flags); flags&linux.IORING_SQ_CQ_OVERFLOW == 0 {
		t.Fatalf("sq_flags = %#x, want IORING_SQ_CQ_OVERFLOW set", flags)
	}

	// Consume 4 CQEs and call Submit with n=0 (to_submit=0 without GETEVENTS).
	view.storeWord(params.CqOff.Head, 4)
	if n, err := ring.submitWithContext(ctx, nil, 0); err != nil || n != 0 {
		t.Fatalf("submit(0) = (%d, %v), want (0, nil)", n, err)
	}
	if got := view.loadWord(params.CqOff.Tail); got != 6 {
		t.Fatalf("cq.tail after submit(0) = %d, want 6", got)
	}
	if flags := view.loadWord(params.SqOff.Flags); flags&linux.IORING_SQ_CQ_OVERFLOW != 0 {
		t.Fatalf("sq_flags after submit(0) = %#x, want IORING_SQ_CQ_OVERFLOW clear", flags)
	}
	if got := reg.inflightCount(); got != 0 {
		t.Errorf("inflightCount after flush = %d, want 0", got)
	}
	for i := uint32(0); i < 2; i++ {
		cqe := view.readCQE((4 + i) & (params.CqEntries - 1))
		if cqe.UserData != uint64(100+i) {
			t.Errorf("flushed cqe[%d].UserData = %d, want %d", i, cqe.UserData, 100+i)
		}
	}
}

func TestHostWritesReportedForRingMemory(t *testing.T) {
	ctx, _, _, _ := newTestEnv(t, "iouring-hostwrite")

	params := linux.IOUringParams{
		Flags:     linux.IORING_SETUP_CQSIZE,
		CqEntries: 4,
	}
	fd, err := New(ctx, 4, &params)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer fd.DecRef(ctx)

	ring, _ := FromFile(fd)
	view := mapGuestRingView(t, ctx, fd, params)

	var writes []memmap.FileRange
	ring.mem.hostWritten = func(fr memmap.FileRange) {
		writes = append(writes, fr)
	}

	// Fill 4 CQEs, push 1 into overflow (sets sq_flags), drain CQ, flush
	// (clears sq_flags), and drop 1 out-of-range index (writes sq_dropped).
	for i := range uint32(4) {
		view.writeSQE(i, linux.IOUringSqe{Opcode: linux.IORING_OP_NOP, UserData: uint64(i)})
		view.writeSQArray(i, i)
	}
	view.storeWord(params.SqOff.Tail, 4)
	if _, err := ring.submitWithContext(ctx, nil, 4); err != nil {
		t.Fatalf("submit 4: %v", err)
	}
	view.writeSQE(0, linux.IOUringSqe{Opcode: linux.IORING_OP_NOP, UserData: 5})
	view.writeSQArray(0, 0)
	view.storeWord(params.SqOff.Tail, 5)
	if _, err := ring.submitWithContext(ctx, nil, 1); err != nil {
		t.Fatalf("submit overflow: %v", err)
	}
	view.storeWord(params.CqOff.Head, 4)
	ring.FlushOverflow(ctx)

	view.writeSQArray(1, params.SqEntries)
	view.storeWord(params.SqOff.Tail, 6)
	if _, err := ring.submitWithContext(ctx, nil, 1); err != nil {
		t.Fatalf("submit dropped: %v", err)
	}

	base := ring.mem.ringsMappable.fr.Start
	wantExact := []struct {
		name string
		fr   memmap.FileRange
	}{
		{"sq.head", memmap.FileRange{Start: base + uint64(params.SqOff.Head), End: base + uint64(params.SqOff.Head) + 4}},
		{"sq.flags", memmap.FileRange{Start: base + uint64(params.SqOff.Flags), End: base + uint64(params.SqOff.Flags) + 4}},
		{"sq.dropped", memmap.FileRange{Start: base + uint64(params.SqOff.Dropped), End: base + uint64(params.SqOff.Dropped) + 4}},
		{"cq.tail", memmap.FileRange{Start: base + uint64(params.CqOff.Tail), End: base + uint64(params.CqOff.Tail) + 4}},
		{"cqe[0]", memmap.FileRange{Start: base + uint64(params.CqOff.Cqes), End: base + uint64(params.CqOff.Cqes) + cqeByteSize}},
	}
	for _, want := range wantExact {
		found := false
		for _, got := range writes {
			if got == want.fr {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("host write for %s (%v) was not reported", want.name, want.fr)
		}
	}
}

func TestReadinessReportsWritableAndNotifiesOnConsume(t *testing.T) {
	ctx, _, _, _ := newTestEnv(t, "iouring-writable")

	params := linux.IOUringParams{Flags: linux.IORING_SETUP_NO_SQARRAY}
	fd, err := New(ctx, 4, &params)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer fd.DecRef(ctx)

	ring, _ := FromFile(fd)
	view := mapGuestRingView(t, ctx, fd, params)

	if got := ring.Readiness(waiter.WritableEvents); got != waiter.WritableEvents {
		t.Fatalf("initial Readiness(WritableEvents) = %v, want %v", got, waiter.WritableEvents)
	}

	// Fill all 4 SQ slots so the submission ring is full.
	for i := range uint32(4) {
		view.writeSQE(i, linux.IOUringSqe{Opcode: linux.IORING_OP_NOP, UserData: uint64(i)})
	}
	view.storeWord(params.SqOff.Tail, 4)
	if got := ring.Readiness(waiter.WritableEvents); got != 0 {
		t.Fatalf("Readiness(WritableEvents) when SQ full = %v, want 0", got)
	}

	entry, ch := waiter.NewChannelEntry(waiter.WritableEvents)
	if err := ring.EventRegister(&entry); err != nil {
		t.Fatalf("EventRegister: %v", err)
	}
	defer ring.EventUnregister(&entry)

	if n, err := ring.submitWithContext(ctx, nil, 1); err != nil || n != 1 {
		t.Fatalf("submit(1) = (%d, %v), want (1, nil)", n, err)
	}

	select {
	case <-ch:
	default:
		t.Fatal("writable waiter was not notified after SQ slot consumption")
	}
	if got := ring.Readiness(waiter.WritableEvents); got != waiter.WritableEvents {
		t.Errorf("Readiness(WritableEvents) after consume = %v, want %v", got, waiter.WritableEvents)
	}
}

func TestProbeReportsRegisteredOpsOnly(t *testing.T) {
	hdr, ops, err := buildProbe(256)
	if err != nil {
		t.Fatalf("buildProbe(256): %v", err)
	}
	if hdr.LastOp != linux.IORING_OP_PIPE {
		t.Errorf("LastOp = %d, want %d", hdr.LastOp, linux.IORING_OP_PIPE)
	}
	if hdr.OpsLen != linux.IORING_OP_LAST {
		t.Fatalf("OpsLen = %d, want %d", hdr.OpsLen, linux.IORING_OP_LAST)
	}
	for i, op := range ops {
		if op.Op != uint8(i) {
			t.Errorf("ops[%d].Op = %d, want %d", i, op.Op, i)
		}
		wantSupported := hasOp(uint8(i))
		gotSupported := op.Flags&linux.IO_URING_OP_SUPPORTED != 0
		if gotSupported != wantSupported {
			t.Errorf("ops[%d] supported = %v, want %v", i, gotSupported, wantSupported)
		}
	}
	if ops[linux.IORING_OP_NOP].Flags&linux.IO_URING_OP_SUPPORTED == 0 {
		t.Error("IORING_OP_NOP missing IO_URING_OP_SUPPORTED")
	}

	smallHdr, smallOps, err := buildProbe(5)
	if err != nil {
		t.Fatalf("buildProbe(5): %v", err)
	}
	if smallHdr.OpsLen != 5 || len(smallOps) != 5 {
		t.Errorf("buildProbe(5) len = (%d, %d), want (5, 5)", smallHdr.OpsLen, len(smallOps))
	}

	if _, _, err := buildProbe(maxProbeOps + 1); !linuxerr.Equals(linuxerr.EINVAL, err) {
		t.Errorf("buildProbe(257) err = %v, want EINVAL", err)
	}
}

func TestLimitsAreScopedToKernel(t *testing.T) {
	ctxA, kA, _, _ := newTestEnv(t, "iouring-kernel-a")
	ctxB, kB, _, _ := newTestEnv(t, "iouring-kernel-b")

	if err := SetLimits(kA, Limits{MaxRings: -1}); !linuxerr.Equals(linuxerr.EINVAL, err) {
		t.Fatalf("SetLimits(negative) err = %v, want EINVAL", err)
	}
	if err := SetLimits(kA, Limits{MaxRings: 1}); err != nil {
		t.Fatalf("SetLimits(kA): %v", err)
	}
	if got := LimitsOf(kB); got != DefaultLimits() {
		t.Fatalf("LimitsOf(kB) = %+v, want DefaultLimits %+v", got, DefaultLimits())
	}

	var pA1, pA2, pB1, pB2 linux.IOUringParams
	fdA1, err := New(ctxA, 4, &pA1)
	if err != nil {
		t.Fatalf("New(kA, 1st): %v", err)
	}
	fdA2, err := New(ctxA, 4, &pA2)
	if fdA2 != nil {
		fdA2.DecRef(ctxA)
	}
	if !linuxerr.Equals(linuxerr.ENOMEM, err) {
		fdA1.DecRef(ctxA)
		t.Fatalf("New(kA, 2nd) err = %v, want ENOMEM", err)
	}

	// kB uses independent default limits and opens two rings concurrently.
	fdB1, err := New(ctxB, 4, &pB1)
	if err != nil {
		fdA1.DecRef(ctxA)
		t.Fatalf("New(kB, 1st): %v", err)
	}
	defer fdB1.DecRef(ctxB)
	fdB2, err := New(ctxB, 4, &pB2)
	if err != nil {
		fdA1.DecRef(ctxA)
		t.Fatalf("New(kB, 2nd): %v", err)
	}
	defer fdB2.DecRef(ctxB)

	// Releasing fdA1 returns its ring slot to kA.
	fdA1.DecRef(ctxA)
	var pA3 linux.IOUringParams
	fdA3, err := New(ctxA, 4, &pA3)
	if err != nil {
		t.Fatalf("New(kA, after release): %v", err)
	}
	fdA3.DecRef(ctxA)
}

func TestDisabledRingRejectsSubmitUntilEnabled(t *testing.T) {
	ctx, _, _, _ := newTestEnv(t, "iouring-r-disabled")

	params := linux.IOUringParams{Flags: linux.IORING_SETUP_R_DISABLED | linux.IORING_SETUP_NO_SQARRAY}
	fd, err := New(ctx, 4, &params)
	if err != nil {
		t.Fatalf("New(R_DISABLED): %v", err)
	}
	defer fd.DecRef(ctx)

	ring, ok := FromFile(fd)
	if !ok {
		t.Fatal("FromFile returned false")
	}

	if _, err := ring.submitWithContext(ctx, nil, 0); !linuxerr.Equals(linuxerr.EBADFD, err) {
		t.Fatalf("Submit while disabled err = %v, want EBADFD", err)
	}
	if err := ring.Wait(nil, WaitSpec{MinComplete: 0}); !linuxerr.Equals(linuxerr.EBADFD, err) {
		t.Fatalf("Wait while disabled err = %v, want EBADFD", err)
	}

	if _, err := ring.Register(nil, linux.IORING_REGISTER_ENABLE_RINGS, 0, 0); err != nil {
		t.Fatalf("REGISTER_ENABLE_RINGS: %v", err)
	}
	// Enabling an already-enabled ring returns EBADFD, matching Linux.
	if _, err := ring.Register(nil, linux.IORING_REGISTER_ENABLE_RINGS, 0, 0); !linuxerr.Equals(linuxerr.EBADFD, err) {
		t.Fatalf("second REGISTER_ENABLE_RINGS err = %v, want EBADFD", err)
	}

	view := mapGuestRingView(t, ctx, fd, params)
	view.writeSQE(0, linux.IOUringSqe{Opcode: linux.IORING_OP_NOP, UserData: 77})
	view.storeWord(params.SqOff.Tail, 1)
	n, err := ring.submitWithContext(ctx, nil, 1)
	if err != nil || n != 1 {
		t.Fatalf("Submit after enable = (%d, %v), want (1, nil)", n, err)
	}
	if cqe := view.readCQE(0); cqe.UserData != 77 || cqe.Res != 0 {
		t.Errorf("cqe[0] = %+v, want UserData=77 Res=0", cqe)
	}
}

func TestSubmitAllControlsErrorContinuation(t *testing.T) {
	ctx, _, _, _ := newTestEnv(t, "iouring-submit-all")

	for _, submitAll := range []bool{false, true} {
		name := "stop_on_error"
		flags := uint32(linux.IORING_SETUP_NO_SQARRAY)
		if submitAll {
			name = "continue_on_error"
			flags |= linux.IORING_SETUP_SUBMIT_ALL
		}
		t.Run(name, func(t *testing.T) {
			params := linux.IOUringParams{Flags: flags}
			fd, err := New(ctx, 4, &params)
			if err != nil {
				t.Fatalf("New: %v", err)
			}
			defer fd.DecRef(ctx)
			ring, _ := FromFile(fd)
			view := mapGuestRingView(t, ctx, fd, params)

			// Slot 0: unsupported opcode; Slot 1: valid NOP.
			view.writeSQE(0, linux.IOUringSqe{Opcode: linux.IORING_OP_URING_CMD, UserData: 1})
			view.writeSQE(1, linux.IOUringSqe{Opcode: linux.IORING_OP_NOP, UserData: 2})
			view.storeWord(params.SqOff.Tail, 2)

			n, err := ring.submitWithContext(ctx, nil, 2)
			if err != nil {
				t.Fatalf("submit: %v", err)
			}
			wantN := 1
			if submitAll {
				wantN = 2
			}
			if n != wantN {
				t.Fatalf("submitted = %d, want %d", n, wantN)
			}
			cqe0 := view.readCQE(0)
			if cqe0.UserData != 1 || cqe0.Res != -int32(linuxerr.EINVAL.Errno()) {
				t.Errorf("cqe[0] = %+v, want UserData=1 Res=-EINVAL", cqe0)
			}
			if submitAll {
				cqe1 := view.readCQE(1)
				if cqe1.UserData != 2 || cqe1.Res != 0 {
					t.Errorf("cqe[1] = %+v, want UserData=2 Res=0", cqe1)
				}
			}
		})
	}
}

func TestSQERejectsUnsupportedIOPrioAndPersonality(t *testing.T) {
	ctx, _, _, _ := newTestEnv(t, "iouring-sqe-fields")

	params := linux.IOUringParams{Flags: linux.IORING_SETUP_NO_SQARRAY | linux.IORING_SETUP_SUBMIT_ALL}
	fd, err := New(ctx, 4, &params)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer fd.DecRef(ctx)
	ring, _ := FromFile(fd)
	view := mapGuestRingView(t, ctx, fd, params)

	// Slot 0: NOP with nonzero IoPrio fails with EINVAL.
	view.writeSQE(0, linux.IOUringSqe{
		Opcode:   linux.IORING_OP_NOP,
		IoPrio:   1,
		UserData: 10,
	})

	// Slot 1: NOP with nonzero personality (byte offset 42) fails with EINVAL.
	var raw [64]byte
	sqe1 := linux.IOUringSqe{Opcode: linux.IORING_OP_NOP, UserData: 20}
	sqe1.MarshalBytes(raw[:])
	hostarch.ByteOrder.PutUint16(raw[42:44], 1)
	dst := view.sqes.DropFirst64(1 * sqeByteSize).TakeFirst64(sqeByteSize)
	src := safemem.BlockSeqOf(safemem.BlockFromSafeSlice(raw[:]))
	if n, err := safemem.CopySeq(dst, src); err != nil || n != sqeByteSize {
		t.Fatalf("CopySeq raw SQE = (%d, %v)", n, err)
	}

	// Slot 2: valid NOP with zero IoPrio and zero personality succeeds.
	view.writeSQE(2, linux.IOUringSqe{
		Opcode:   linux.IORING_OP_NOP,
		UserData: 30,
	})
	view.storeWord(params.SqOff.Tail, 3)

	n, err := ring.submitWithContext(ctx, nil, 3)
	if err != nil || n != 3 {
		t.Fatalf("submit = (%d, %v), want (3, nil)", n, err)
	}

	wantErr := -int32(linuxerr.EINVAL.Errno())
	if cqe := view.readCQE(0); cqe.UserData != 10 || cqe.Res != wantErr {
		t.Errorf("cqe[0] (nonzero IoPrio) = %+v, want UserData=10 Res=%d", cqe, wantErr)
	}
	if cqe := view.readCQE(1); cqe.UserData != 20 || cqe.Res != wantErr {
		t.Errorf("cqe[1] (nonzero personality) = %+v, want UserData=20 Res=%d", cqe, wantErr)
	}
	if cqe := view.readCQE(2); cqe.UserData != 30 || cqe.Res != 0 {
		t.Errorf("cqe[2] (valid NOP) = %+v, want UserData=30 Res=0", cqe)
	}
}

func TestEventFDAsyncNotSwallowedByInlineFlush(t *testing.T) {
	ctx, k, _, _ := newTestEnv(t, "iouring-evfd-async-tail")

	var params linux.IOUringParams
	fd, err := New(ctx, 4, &params)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer fd.DecRef(ctx)
	ring, _ := FromFile(fd)

	efdFile, err := eventfd.New(ctx, k.VFS(), 0, false, linux.EFD_NONBLOCK)
	if err != nil {
		t.Fatalf("eventfd.New: %v", err)
	}
	efd := efdFile.Impl().(*eventfd.EventFileDescription)

	ring.tableMu.Lock()
	ring.eventFDFile = efdFile
	ring.eventFD = efd
	ring.eventFDAsync = true
	ring.tableMu.Unlock()

	// Advance cqTail by posting an async completion.
	if !ring.postCQE(linux.IOUringCqe{UserData: 1}) {
		t.Fatal("postCQE returned false, want true")
	}

	// An inline flush must neither signal the async eventfd nor advance
	// evfdLastCQTail.
	ring.flushEventFDSignal(ctx, false)
	var buf [8]byte
	if _, err := efdFile.Read(ctx, usermem.BytesIOSequence(buf[:]), vfs.ReadOptions{}); !linuxerr.Equals(linuxerr.ErrWouldBlock, err) {
		t.Fatalf("eventfd read after inline flush err = %v, want ErrWouldBlock", err)
	}

	// The subsequent async flush must still see the unnotified cqTail advance
	// and signal the eventfd once.
	ring.flushEventFDSignal(ctx, true)
	if _, err := efdFile.Read(ctx, usermem.BytesIOSequence(buf[:]), vfs.ReadOptions{}); err != nil {
		t.Fatalf("eventfd read after async flush failed: %v", err)
	}
	if got := hostarch.ByteOrder.Uint64(buf[:]); got != 1 {
		t.Fatalf("eventfd value = %d, want 1", got)
	}
}
