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

//go:build linux

package hostfs

import (
	"bytes"
	"errors"
	"os"
	"sync"
	"sync/atomic"
	"testing"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/safemem"
	"z.gfire.dev/gvx/pkg/sentry/fsutil"
	"z.gfire.dev/gvx/pkg/sentry/memmap"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
	"z.gfire.dev/gvx/pkg/usermem"
)

func requireDirectMmapHost(t *testing.T) {
	t.Helper()
	if !directMmapHostSupported() {
		t.Skipf("direct mmap requires matching host and guest page size (host=%d guest=%d)", os.Getpagesize(), hostarch.PageSize)
	}
}

func patterned(n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(i*7 + i/chunkSize)
	}
	return b
}

// translatedBytes reads [start, end) of the mappable through ts while obeying
// memmap.File's IncRef/DecRef lifecycle so internal mappings are unmapped.
func translatedBytes(t *testing.T, ts []memmap.Translation, start, end uint64) []byte {
	t.Helper()
	out := make([]byte, 0, end-start)
	for _, tr := range ts {
		lo, hi := max(start, tr.Source.Start), min(end, tr.Source.End)
		if lo >= hi {
			continue
		}
		refFR := memmap.FileRange{Start: tr.Offset, End: tr.Offset + tr.Source.Length()}
		tr.File.IncRef(refFR, 0)
		bs, err := tr.File.MapInternal(refFR, hostarch.Read)
		if err != nil {
			tr.File.DecRef(refFR)
			t.Fatalf("MapInternal(%v): %v", refFR, err)
		}
		subOff := lo - tr.Source.Start
		subLen := hi - lo
		sub := bs.DropFirst64(subOff).TakeFirst64(subLen)
		buf := make([]byte, subLen)
		_, copyErr := safemem.CopySeq(safemem.BlockSeqOf(safemem.BlockFromSafeSlice(buf)), sub)
		tr.File.DecRef(refFR)
		if copyErr != nil {
			t.Fatalf("copy: %v", copyErr)
		}
		out = append(out, buf...)
	}
	return out
}

func translateRead(t *testing.T, e *env, m memmap.Mappable, req, opt memmap.MappableRange) []memmap.Translation {
	t.Helper()
	ts, err := m.Translate(e.ctx, req, opt, hostarch.Read)
	if err != nil {
		t.Fatalf("Translate(%v, %v): %v", req, opt, err)
	}
	return ts
}

func isDirect(ts []memmap.Translation) bool {
	if len(ts) != 1 {
		return false
	}
	_, ok := ts[0].File.(*fsutil.MmapPreciseFile)
	return ok
}

// A read-only mapping maps the host file: one translation covers the whole
// optional range, across chunk boundaries, with the host bytes.
func TestDirectMmapMapsTheHostFile(t *testing.T) {
	requireDirectMmapHost(t)
	forEachChunkMode(t, func(t *testing.T, e *env) {
		content := patterned(3 * chunkSize)
		e.writeFile("lib.so", content)
		fd := e.mustOpen("lib.so", linux.O_RDONLY)
		defer fd.DecRef(e.ctx)
		m, ms, ar := e.mapFile(fd, uint64(len(content)), false)
		defer m.RemoveMapping(e.ctx, ms, ar, 0, false)

		all := memmap.MappableRange{Start: 0, End: uint64(len(content))}
		ts := translateRead(t, e, m, memmap.MappableRange{Start: chunkSize - 4096, End: chunkSize + 4096}, all)
		if !isDirect(ts) {
			t.Fatalf("translations = %+v, want one of the host file", ts)
		}
		if ts[0].Source != all || ts[0].Offset != 0 {
			t.Fatalf("translation covers %v at %d, want %v at 0", ts[0].Source, ts[0].Offset, all)
		}
		if ts[0].Perms.Write {
			t.Fatalf("translation perms = %v, want read-only", ts[0].Perms)
		}
		if got := translatedBytes(t, ts, 0, all.End); !bytes.Equal(got, content) {
			t.Fatal("mapped bytes differ from the host file")
		}
	})
}

// Writes by a host process and by the guest show in mapped pages at once,
// without an inotify watch, because both reach the host page cache.
func TestDirectMmapSeesHostAndGuestWrites(t *testing.T) {
	requireDirectMmapHost(t)
	e := newEnv(t)
	e.writeFile("f", bytes.Repeat([]byte("a"), 8192))
	fd := e.mustOpen("f", linux.O_RDONLY)
	defer fd.DecRef(e.ctx)
	m, ms, ar := e.mapFile(fd, 8192, false)
	defer m.RemoveMapping(e.ctx, ms, ar, 0, false)
	all := memmap.MappableRange{Start: 0, End: 8192}
	ts := translateRead(t, e, m, all, all)
	if !isDirect(ts) {
		t.Fatalf("translations = %+v, want one of the host file", ts)
	}

	hf, err := os.OpenFile(e.host("f"), os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := hf.WriteAt([]byte("HOST"), 100); err != nil {
		hf.Close()
		t.Fatal(err)
	}
	hf.Close()
	if got := translatedBytes(t, ts, 100, 104); string(got) != "HOST" {
		t.Fatalf("mapped bytes after a host write = %q, want HOST", got)
	}

	wfd := e.mustOpen("f", linux.O_WRONLY)
	defer wfd.DecRef(e.ctx)
	if _, err := wfd.PWrite(e.ctx, usermem.BytesIOSequence([]byte("GUEST")), 5000, vfs.WriteOptions{}); err != nil {
		t.Fatal(err)
	}
	if got := translatedBytes(t, ts, 5000, 5005); string(got) != "GUEST" {
		t.Fatalf("mapped bytes after a guest write = %q, want GUEST", got)
	}
}

// Translations stop at the page that holds end of file, refresh when a host
// process grows the file, and return a bus error past EOF.
func TestDirectMmapEndOfFile(t *testing.T) {
	requireDirectMmapHost(t)
	e := newEnv(t)
	e.writeFile("short", []byte("one hundred bytes or so"))
	fd := e.mustOpen("short", linux.O_RDONLY)
	defer fd.DecRef(e.ctx)
	page := uint64(hostarch.PageSize)
	m, ms, ar := e.mapFile(fd, 4*page, false)
	defer m.RemoveMapping(e.ctx, ms, ar, 0, false)

	ts := translateRead(t, e, m, memmap.MappableRange{Start: 0, End: page}, memmap.MappableRange{Start: 0, End: 4 * page})
	if !isDirect(ts) || ts[0].Source.End != page {
		t.Fatalf("translations = %+v, want one of the host file ending at %d", ts, page)
	}
	_, err := m.Translate(e.ctx, memmap.MappableRange{Start: page, End: 2 * page}, memmap.MappableRange{Start: page, End: 2 * page}, hostarch.Read)
	if _, ok := errors.AsType[*memmap.BusError](err); !ok {
		t.Fatalf("Translate past end of file: err = %v, want a bus error", err)
	}

	// Host-side growth without an inotify watch must refresh cached size.
	hf, err := os.OpenFile(e.host("short"), os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := hf.WriteAt([]byte("EXTENDED"), int64(page)); err != nil {
		hf.Close()
		t.Fatal(err)
	}
	hf.Close()
	ts = translateRead(t, e, m, memmap.MappableRange{Start: page, End: 2 * page}, memmap.MappableRange{Start: 0, End: 4 * page})
	if !isDirect(ts) || ts[0].Source.End != 2*page {
		t.Fatalf("translations after host growth = %+v, want one ending at %d", ts, 2*page)
	}
	if got := translatedBytes(t, ts, page, page+8); string(got) != "EXTENDED" {
		t.Fatalf("mapped bytes after host growth = %q, want EXTENDED", got)
	}

	if err := e.setStat("short", linux.Statx{Mask: linux.STATX_SIZE, Size: 3 * page}); err != nil {
		t.Fatal(err)
	}
	ts = translateRead(t, e, m, memmap.MappableRange{Start: 2 * page, End: 3 * page}, memmap.MappableRange{Start: 0, End: 4 * page})
	if !isDirect(ts) || ts[0].Source.End != 3*page {
		t.Fatalf("translations after guest growth = %+v, want one ending at %d", ts, 3*page)
	}
}

// A writable shared mapping moves the file to the chunk cache, and the
// read-only translations of the host file are invalidated first.
func TestDirectMmapWritableMappingUsesTheChunkCache(t *testing.T) {
	requireDirectMmapHost(t)
	forEachChunkMode(t, func(t *testing.T, e *env) {
		content := patterned(2 * chunkSize)
		e.writeFile("rw", content)
		ro := e.mustOpen("rw", linux.O_RDONLY)
		defer ro.DecRef(e.ctx)
		m, msRO, arRO := e.mapFile(ro, uint64(len(content)), false)
		all := memmap.MappableRange{Start: 0, End: uint64(len(content))}
		if ts := translateRead(t, e, m, all, all); !isDirect(ts) {
			t.Fatalf("read-only translations = %+v, want one of the host file", ts)
		}

		rw := e.mustOpen("rw", linux.O_RDWR)
		defer rw.DecRef(e.ctx)
		m2, msRW, arRW := e.mapFile(rw, uint64(len(content)), true)
		if m2 != m {
			t.Fatalf("second mapping got another mappable")
		}
		msRO.mu.Lock()
		invalidated := len(msRO.invalidated)
		msRO.mu.Unlock()
		if invalidated == 0 {
			t.Fatal("read-only translations of the host file were not invalidated")
		}
		ts, err := m.Translate(e.ctx, all, all, hostarch.ReadWrite)
		if err != nil {
			t.Fatalf("writable Translate: %v", err)
		}
		if isDirect(ts) {
			t.Fatal("writable translation maps the host file, want the chunk cache")
		}
		if got := translatedBytes(t, ts, 0, all.End); !bytes.Equal(got, content) {
			t.Fatal("chunk bytes differ from the host file")
		}
		m.RemoveMapping(e.ctx, msRW, arRW, 0, true)
		m.RemoveMapping(e.ctx, msRO, arRO, 0, false)
	})
}

// TestDirectMmapInvalidatesBeforeRelease checks that a displaced host mapping
// file stays open until InvalidateAll finishes and that InvalidateAll runs
// without DataMu held.
func TestDirectMmapInvalidatesBeforeRelease(t *testing.T) {
	requireDirectMmapHost(t)
	e := newEnv(t)
	content := patterned(2 * chunkSize)
	e.writeFile("order", content)
	ro := e.mustOpen("order", linux.O_RDONLY)
	defer ro.DecRef(e.ctx)
	m, msRO, arRO := e.mapFile(ro, uint64(len(content)), false)
	defer m.RemoveMapping(e.ctx, msRO, arRO, 0, false)
	all := memmap.MappableRange{Start: 0, End: uint64(len(content))}
	ts := translateRead(t, e, m, all, all)
	if !isDirect(ts) {
		t.Fatalf("translations = %+v, want direct host file", ts)
	}
	directFile := ts[0].File.(*fsutil.MmapPreciseFile)
	data := m.(*fileData)

	var fdDuringInvalidate int = -2
	var dataLockHeld bool
	msRO.onInvalidate = func() {
		fdDuringInvalidate = directFile.FD()
		if data.DataMu.TryLock() {
			data.DataMu.Unlock() // +checklocksforce: TryLock succeeded
		} else {
			dataLockHeld = true
		}
	}

	rw := e.mustOpen("order", linux.O_RDWR)
	defer rw.DecRef(e.ctx)
	_, msRW, arRW := e.mapFile(rw, uint64(len(content)), true)
	defer m.RemoveMapping(e.ctx, msRW, arRW, 0, true)

	if fdDuringInvalidate < 0 {
		t.Fatalf("direct file FD during InvalidateAll = %d, want >= 0 (released too early)", fdDuringInvalidate)
	}
	if dataLockHeld {
		t.Fatal("InvalidateAll ran with DataMu held")
	}
	if fdAfter := directFile.FD(); fdAfter >= 0 {
		t.Fatalf("direct file FD after InvalidateAll = %d, want < 0 (not released)", fdAfter)
	}
}

// TestDirectMmapTranslateWritableUpgradeRace runs Translate + IncRef +
// MapInternal concurrently with a writable shared upgrade under -race.
func TestDirectMmapTranslateWritableUpgradeRace(t *testing.T) {
	requireDirectMmapHost(t)
	e := newEnv(t)
	page := uint64(hostarch.PageSize)
	content := patterned(int(2 * page))
	e.writeFile("race", content)

	for range 32 {
		ro := e.mustOpen("race", linux.O_RDONLY)
		m, msRO, arRO := e.mapFile(ro, uint64(len(content)), false)
		all := memmap.MappableRange{Start: 0, End: uint64(len(content))}

		// Hold an activeMu-like mutex around Translate..IncRef and Invalidate,
		// mirroring mm.MemoryManager.activeMu.
		var activeMu sync.Mutex
		var invalidations int
		msRO.onInvalidate = func() {
			activeMu.Lock()
			invalidations++
			activeMu.Unlock()
		}

		var stop atomic.Bool
		var wg sync.WaitGroup
		wg.Go(func() {
			for !stop.Load() {
				activeMu.Lock()
				ts, err := m.Translate(e.ctx, all, all, hostarch.Read)
				if err != nil {
					activeMu.Unlock()
					t.Errorf("Translate: %v", err)
					return
				}
				fr := memmap.FileRange{Start: ts[0].Offset, End: ts[0].Offset + ts[0].Source.Length()}
				ts[0].File.IncRef(fr, 0)
				activeMu.Unlock()

				bs, err := ts[0].File.MapInternal(fr, hostarch.Read)
				if err != nil {
					ts[0].File.DecRef(fr)
					t.Errorf("MapInternal after IncRef: %v", err)
					return
				}
				buf := make([]byte, len(content))
				_, copyErr := safemem.CopySeq(safemem.BlockSeqOf(safemem.BlockFromSafeSlice(buf)), bs)
				ts[0].File.DecRef(fr)
				if copyErr != nil {
					t.Errorf("CopySeq: %v", copyErr)
					return
				}
				if !bytes.Equal(buf, content) {
					t.Error("mapped bytes differ from file content")
					return
				}
			}
		})

		rw := e.mustOpen("race", linux.O_RDWR)
		_, msRW, arRW := e.mapFile(rw, uint64(len(content)), true)
		stop.Store(true)
		wg.Wait()
		activeMu.Lock()
		gotInv := invalidations
		activeMu.Unlock()
		if gotInv == 0 {
			t.Fatal("writable upgrade did not invalidate active read-only mapping")
		}

		m.RemoveMapping(e.ctx, msRW, arRW, 0, true)
		m.RemoveMapping(e.ctx, msRO, arRO, 0, false)
		rw.DecRef(e.ctx)
		ro.DecRef(e.ctx)
	}
}

// TestDirectMmapPrivateOnRDWR verifies that a MAP_PRIVATE mapping on an O_RDWR
// descriptor keeps direct mmap active, sets SentryOwnedContent=false, and an
// aborted writable ConfigureMMap does not invalidate active RO readers.
func TestDirectMmapPrivateOnRDWR(t *testing.T) {
	requireDirectMmapHost(t)
	e := newEnv(t)
	page := uint64(hostarch.PageSize)
	content := patterned(int(2 * page))
	e.writeFile("priv", content)

	ro := e.mustOpen("priv", linux.O_RDONLY)
	defer ro.DecRef(e.ctx)
	m, msRO, arRO := e.mapFile(ro, uint64(len(content)), false)
	defer m.RemoveMapping(e.ctx, msRO, arRO, 0, false)
	all := memmap.MappableRange{Start: 0, End: uint64(len(content))}
	if ts := translateRead(t, e, m, all, all); !isDirect(ts) {
		t.Fatalf("RO translations = %+v, want direct host file", ts)
	}

	rw := e.mustOpen("priv", linux.O_RDWR)
	defer rw.DecRef(e.ctx)
	privOpts := &memmap.MMapOpts{
		Length:   uint64(len(content)),
		Perms:    hostarch.Read,
		MaxPerms: hostarch.ReadWrite,
		Private:  true,
	}
	if err := rw.ConfigureMMap(e.ctx, privOpts); err != nil {
		t.Fatalf("ConfigureMMap(private): %v", err)
	}
	defer privOpts.MappingIdentity.DecRef(e.ctx)
	if privOpts.SentryOwnedContent {
		t.Fatal("SentryOwnedContent = true for direct private mapping, want false")
	}
	msPriv := &recordingSpace{}
	arPriv := hostarch.AddrRange{Start: 0x30000, End: 0x30000 + hostarch.Addr(len(content))}
	if err := privOpts.Mappable.AddMapping(e.ctx, msPriv, arPriv, 0, false); err != nil {
		t.Fatalf("AddMapping(private): %v", err)
	}
	defer privOpts.Mappable.RemoveMapping(e.ctx, msPriv, arPriv, 0, false)

	if ts := translateRead(t, e, m, all, all); !isDirect(ts) {
		t.Fatalf("translations after MAP_PRIVATE on O_RDWR = %+v, want direct host file", ts)
	}
	msRO.mu.Lock()
	invCount := len(msRO.invalidated)
	msRO.mu.Unlock()
	if invCount != 0 {
		t.Fatalf("MAP_PRIVATE on O_RDWR invalidated %d RO translations, want 0", invCount)
	}

	// Simulate a failing writable shared mmap(2) that never calls AddMapping.
	abortOpts := &memmap.MMapOpts{
		Length:   uint64(len(content)),
		Perms:    hostarch.ReadWrite,
		MaxPerms: hostarch.ReadWrite,
		Private:  false,
	}
	if err := rw.ConfigureMMap(e.ctx, abortOpts); err != nil {
		t.Fatalf("ConfigureMMap(aborted writable): %v", err)
	}
	abortOpts.MappingIdentity.DecRef(e.ctx)

	if ts := translateRead(t, e, m, all, all); !isDirect(ts) {
		t.Fatalf("aborted writable ConfigureMMap destroyed direct mapping: %+v", ts)
	}
	msRO.mu.Lock()
	invCount = len(msRO.invalidated)
	msRO.mu.Unlock()
	if invCount != 0 {
		t.Fatalf("aborted writable ConfigureMMap invalidated %d RO translations, want 0", invCount)
	}
}

// The host mapping file goes with the last mapping, and the next read-only
// mapping gets a new one.
func TestDirectMmapReleasedWithTheLastMapping(t *testing.T) {
	requireDirectMmapHost(t)
	e := newEnv(t)
	e.writeFile("f", patterned(8192))
	fd := e.mustOpen("f", linux.O_RDONLY)
	defer fd.DecRef(e.ctx)
	m, ms, ar := e.mapFile(fd, 8192, false)
	all := memmap.MappableRange{Start: 0, End: 8192}
	ts1 := translateRead(t, e, m, all, all)
	if !isDirect(ts1) {
		t.Fatalf("first mapping translations = %+v, want direct host file", ts1)
	}
	firstFile := ts1[0].File.(*fsutil.MmapPreciseFile)
	if firstFile.FD() < 0 {
		t.Fatalf("first direct file FD = %d, want >= 0", firstFile.FD())
	}

	m.RemoveMapping(e.ctx, ms, ar, 0, false)
	if firstFile.FD() >= 0 {
		t.Fatalf("first direct file FD after last unmap = %d, want < 0", firstFile.FD())
	}

	m, ms, ar = e.mapFile(fd, 8192, false)
	defer m.RemoveMapping(e.ctx, ms, ar, 0, false)
	ts2 := translateRead(t, e, m, all, all)
	if !isDirect(ts2) {
		t.Fatalf("translations after a remap = %+v, want one of the host file", ts2)
	}
	if ts2[0].File == firstFile {
		t.Fatal("remap reused the released host mapping file")
	}
}

// With direct mmap disabled on the workspace, read-only mappings use the chunk
// cache.
func TestDirectMmapOff(t *testing.T) {
	e := newEnv(t)
	e.ws.SetDirectMmap(false)
	e.writeFile("f", patterned(8192))
	fd := e.mustOpen("f", linux.O_RDONLY)
	defer fd.DecRef(e.ctx)
	m, ms, ar := e.mapFile(fd, 8192, false)
	defer m.RemoveMapping(e.ctx, ms, ar, 0, false)
	all := memmap.MappableRange{Start: 0, End: 8192}
	if ts := translateRead(t, e, m, all, all); isDirect(ts) {
		t.Fatal("DirectMmap off, but the translation maps the host file")
	}
}

// A host mapping file is not saved, so a checkpoint first invalidates its
// translations. The chunk cache needs no invalidation there.
func TestDirectMmapInvalidateUnsavable(t *testing.T) {
	requireDirectMmapHost(t)
	for _, direct := range []bool{true, false} {
		t.Run(map[bool]string{true: "direct", false: "chunks"}[direct], func(t *testing.T) {
			e := newEnv(t)
			e.ws.SetDirectMmap(direct)
			e.writeFile("f", patterned(8192))
			fd := e.mustOpen("f", linux.O_RDONLY)
			defer fd.DecRef(e.ctx)
			m, ms, ar := e.mapFile(fd, 8192, false)
			defer m.RemoveMapping(e.ctx, ms, ar, 0, false)
			if err := m.InvalidateUnsavable(e.ctx); err != nil {
				t.Fatalf("InvalidateUnsavable: %v", err)
			}
			ms.mu.Lock()
			n := len(ms.invalidated)
			ms.mu.Unlock()
			if got := n > 0; got != direct {
				t.Fatalf("invalidated = %v, want %v", got, direct)
			}
		})
	}
}
