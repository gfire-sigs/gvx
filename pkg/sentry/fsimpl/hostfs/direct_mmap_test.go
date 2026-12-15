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

package hostfs

import (
	"math"
	"os"
	"path/filepath"
	"testing"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/sentry/memmap"
)

func TestWorkspaceSetDirectMmap(t *testing.T) {
	e := newEnv(t)
	wantDefault := directMmapHostSupported() && !e.ws.Caps().NoExec
	if got := e.ws.DirectMmap(); got != wantDefault {
		t.Fatalf("initial DirectMmap() = %v, want %v", got, wantDefault)
	}
	e.ws.SetDirectMmap(false)
	if e.ws.DirectMmap() {
		t.Fatal("DirectMmap() = true after SetDirectMmap(false)")
	}
	e.ws.SetDirectMmap(true)
	if got := e.ws.DirectMmap(); got != wantDefault {
		t.Fatalf("DirectMmap() after SetDirectMmap(true) = %v, want %v", got, wantDefault)
	}
}

func TestBoundDirectRangeCapsOptionalReadahead(t *testing.T) {
	page := uint64(hostarch.PageSize)
	req := memmap.MappableRange{Start: 100 * page, End: 101 * page}
	opt := memmap.MappableRange{Start: 0, End: 1 << 40}
	got := boundDirectRange(req, opt, maxDirectTranslate)
	if got.Start != req.Start || got.End != req.Start+maxDirectTranslate {
		t.Fatalf("boundDirectRange(%v, %v) = %v, want [%#x, %#x)", req, opt, got, req.Start, req.Start+maxDirectTranslate)
	}
	bigReq := memmap.MappableRange{Start: 0, End: 2 * maxDirectTranslate}
	if got := boundDirectRange(bigReq, opt, maxDirectTranslate); got != bigReq {
		t.Fatalf("boundDirectRange(bigReq) = %v, want %v", got, bigReq)
	}
}

func TestFileSizePageEndBounds(t *testing.T) {
	if pgend, ok := fileSizePageEnd(-1); !ok || pgend != 0 {
		t.Fatalf("fileSizePageEnd(-1) = (%d, %v), want (0, true)", pgend, ok)
	}
	if pgend, ok := fileSizePageEnd(0); !ok || pgend != 0 {
		t.Fatalf("fileSizePageEnd(0) = (%d, %v), want (0, true)", pgend, ok)
	}
	if _, ok := fileSizePageEnd(math.MaxInt64); !ok {
		// MaxInt64 rounds up to 1<<63 without overflowing uint64.
		t.Fatal("fileSizePageEnd(MaxInt64) unexpectedly overflowed")
	}
}

func TestConfigureMMapValidation(t *testing.T) {
	e := newEnv(t)
	if err := os.WriteFile(filepath.Join(e.dir, "f"), []byte("hello world"), 0o644); err != nil {
		t.Fatal(err)
	}
	fd, err := e.open("f", linux.O_RDWR, 0)
	if err != nil {
		t.Fatalf("open O_RDWR: %v", err)
	}
	defer fd.DecRef(e.ctx)
	data := &fd.Impl().(*regularFD).dentry.inode.data

	// Zero-length ConfigureMMap (used by overlay copy-up) must succeed without
	// reserving c.pending.
	zeroOpts := memmap.MMapOpts{Length: 0, Offset: 0, Perms: hostarch.ReadWrite, MaxPerms: hostarch.ReadWrite}
	if err := fd.ConfigureMMap(e.ctx, &zeroOpts); err != nil {
		t.Fatalf("ConfigureMMap(Length: 0) = %v, want nil", err)
	}
	zeroOpts.MappingIdentity.DecRef(e.ctx)
	data.DataMu.Lock()
	zeroHasPending := data.pending != nil
	data.DataMu.Unlock()
	if zeroHasPending {
		t.Fatal("ConfigureMMap(Length: 0) pinned c.pending handle")
	}

	// Invalid mmap arguments must fail before reserving c.pending.
	for _, opts := range []memmap.MMapOpts{
		{Length: uint64(hostarch.PageSize), Offset: 1, Perms: hostarch.Read, MaxPerms: hostarch.AnyAccess},
		{Length: uint64(hostarch.PageSize), Offset: 0, GrowsDown: true, Perms: hostarch.Read, MaxPerms: hostarch.AnyAccess},
	} {
		o := opts
		if err := fd.ConfigureMMap(e.ctx, &o); !linuxerr.Equals(linuxerr.EINVAL, err) {
			t.Fatalf("ConfigureMMap(%+v) = %v, want EINVAL", opts, err)
		}
		data.DataMu.Lock()
		hasPending := data.pending != nil
		data.DataMu.Unlock()
		if hasPending {
			t.Fatalf("ConfigureMMap(%+v) leaked c.pending handle", opts)
		}
	}
}

func TestConfigureMMapPendingCleanup(t *testing.T) {
	e := newEnv(t)
	if err := os.WriteFile(filepath.Join(e.dir, "f"), []byte("hello world"), 0o644); err != nil {
		t.Fatal(err)
	}
	fd, err := e.open("f", linux.O_RDWR, 0)
	if err != nil {
		t.Fatalf("open O_RDWR: %v", err)
	}
	data := &fd.Impl().(*regularFD).dentry.inode.data

	// Simulate an aborted writable shared mmap: ConfigureMMap reserves a
	// writable handle, then AddMapping is never called and the FD closes.
	opts := memmap.MMapOpts{
		Length:   uint64(hostarch.PageSize),
		Offset:   0,
		Private:  false,
		Perms:    hostarch.ReadWrite,
		MaxPerms: hostarch.AnyAccess,
	}
	if err := fd.ConfigureMMap(e.ctx, &opts); err != nil {
		t.Fatalf("ConfigureMMap writable: %v", err)
	}
	opts.MappingIdentity.DecRef(e.ctx)
	fd.DecRef(e.ctx)

	data.DataMu.Lock()
	leakedPending := data.pending != nil
	data.DataMu.Unlock()
	if leakedPending {
		t.Fatal("closing regularFD after aborted mmap left c.pending pinned")
	}

	// An aborted writable reservation must never make a subsequent read-only
	// AddMapping attach mhWritable=true or attach direct mmap on an O_RDWR FD.
	fdRW, err := e.open("f", linux.O_RDWR, 0)
	if err != nil {
		t.Fatalf("open O_RDWR #2: %v", err)
	}
	defer fdRW.DecRef(e.ctx)
	opts2 := memmap.MMapOpts{
		Length:   uint64(hostarch.PageSize),
		Offset:   0,
		Private:  false,
		Perms:    hostarch.ReadWrite,
		MaxPerms: hostarch.AnyAccess,
	}
	if err := fdRW.ConfigureMMap(e.ctx, &opts2); err != nil {
		t.Fatalf("ConfigureMMap writable #2: %v", err)
	}
	opts2.MappingIdentity.DecRef(e.ctx)

	data.MapsMu.Lock()
	data.DataMu.Lock()
	if err := data.restorePendingLocked(false); err != nil {
		data.DataMu.Unlock()
		data.MapsMu.Unlock()
		t.Fatalf("restorePendingLocked(false): %v", err)
	}
	mhWritable := data.mhWritable
	hasDirect := data.direct != nil
	mhFlags := -1
	if data.mh != nil {
		mhFlags = data.mh.flags
	}
	data.DropLocked()
	data.DataMu.Unlock()
	data.MapsMu.Unlock()

	if mhWritable {
		t.Fatal("read-only restorePendingLocked upgraded mhWritable to true")
	}
	if mhFlags == os.O_RDWR && hasDirect {
		t.Fatal("attachDirectLocked attached direct mmap using an O_RDWR host handle")
	}
}
