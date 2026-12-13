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
	"testing"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/safemem"
	"z.gfire.dev/gvx/pkg/sentry/fsutil"
	"z.gfire.dev/gvx/pkg/sentry/memmap"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
	"z.gfire.dev/gvx/pkg/usermem"
)

func patterned(n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(i*7 + i/chunkSize)
	}
	return b
}

// translatedBytes reads [start, end) of the mappable through ts.
func translatedBytes(t *testing.T, ts []memmap.Translation, start, end uint64) []byte {
	t.Helper()
	out := make([]byte, 0, end-start)
	for _, tr := range ts {
		lo, hi := max(start, tr.Source.Start), min(end, tr.Source.End)
		if lo >= hi {
			continue
		}
		fr := memmap.FileRange{Start: tr.Offset + (lo - tr.Source.Start), End: tr.Offset + (hi - tr.Source.Start)}
		bs, err := tr.File.MapInternal(fr, hostarch.Read)
		if err != nil {
			t.Fatalf("MapInternal(%v): %v", fr, err)
		}
		buf := make([]byte, fr.Length())
		if _, err := safemem.CopySeq(safemem.BlockSeqOf(safemem.BlockFromSafeSlice(buf)), bs); err != nil {
			t.Fatalf("copy: %v", err)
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
	_, ok := ts[0].File.(*fsutil.MmapCachedFile)
	return ok
}

// A read-only mapping maps the host file: one translation covers the whole
// optional range, across chunk boundaries, with the host bytes.
func TestDirectMmapMapsTheHostFile(t *testing.T) {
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
		if n := len(m.(*fileData).Chunks); n != 0 {
			t.Fatalf("direct mapping loaded %d chunks, want 0", n)
		}
	})
}

// Writes by a host process and by the guest show in mapped pages at once,
// without an inotify watch, because both reach the host page cache.
func TestDirectMmapSeesHostAndGuestWrites(t *testing.T) {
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

// Translations stop at the page that holds end of file, and a required range
// past it is a bus error, as for the chunk cache.
func TestDirectMmapEndOfFile(t *testing.T) {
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
	var be *memmap.BusError
	if !errors.As(err, &be) {
		t.Fatalf("Translate past end of file: err = %v, want a bus error", err)
	}

	if err := e.setStat("short", linux.Statx{Mask: linux.STATX_SIZE, Size: 3 * page}); err != nil {
		t.Fatal(err)
	}
	ts = translateRead(t, e, m, memmap.MappableRange{Start: 2 * page, End: 3 * page}, memmap.MappableRange{Start: 0, End: 4 * page})
	if !isDirect(ts) || ts[0].Source.End != 3*page {
		t.Fatalf("translations after growing = %+v, want one ending at %d", ts, 3*page)
	}
}

// A writable shared mapping moves the file to the chunk cache, and the
// read-only translations of the host file are invalidated first.
func TestDirectMmapWritableMappingUsesTheChunkCache(t *testing.T) {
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

// The host mapping file goes with the last mapping, and the next read-only
// mapping gets a new one.
func TestDirectMmapReleasedWithTheLastMapping(t *testing.T) {
	e := newEnv(t)
	e.writeFile("f", patterned(8192))
	fd := e.mustOpen("f", linux.O_RDONLY)
	defer fd.DecRef(e.ctx)
	m, ms, ar := e.mapFile(fd, 8192, false)
	c := m.(*fileData)
	if c.direct == nil {
		t.Fatal("read-only mapping has no host mapping file")
	}
	m.RemoveMapping(e.ctx, ms, ar, 0, false)
	c.DataMu.Lock()
	gone := c.direct == nil
	c.DataMu.Unlock()
	if !gone {
		t.Fatal("host mapping file outlived the last mapping")
	}
	m, ms, ar = e.mapFile(fd, 8192, false)
	defer m.RemoveMapping(e.ctx, ms, ar, 0, false)
	all := memmap.MappableRange{Start: 0, End: 8192}
	if ts := translateRead(t, e, m, all, all); !isDirect(ts) {
		t.Fatalf("translations after a remap = %+v, want one of the host file", ts)
	}
}

// With DirectMmap off, read-only mappings use the chunk cache.
func TestDirectMmapOff(t *testing.T) {
	useChunkCache(t)
	e := newEnv(t)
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
	for _, direct := range []bool{true, false} {
		t.Run(map[bool]string{true: "direct", false: "chunks"}[direct], func(t *testing.T) {
			if !direct {
				useChunkCache(t)
			}
			e := newEnv(t)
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
