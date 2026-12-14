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
	"bytes"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"testing"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/sentry/memmap"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
	"z.gfire.dev/gvx/pkg/usermem"
)

// TestAddMappingWithoutConfigureMMapAfterLastUnmap replays the overlay pattern.
// It keeps a Mappable across unmap and fd close, then calls AddMapping again.
func TestAddMappingWithoutConfigureMMapAfterLastUnmap(t *testing.T) {
	for _, tc := range []struct {
		name     string
		flags    uint32
		writable bool
		at       hostarch.AccessType
	}{
		{"read-only", linux.O_RDONLY, false, hostarch.Read},
		{"shared-writable", linux.O_RDWR, true, hostarch.ReadWrite},
	} {
		t.Run(tc.name, func(t *testing.T) {
			forEachChunkMode(t, func(t *testing.T, e *env) {
				content := []byte("twenty-six bytes of data.")
				e.writeFile("layer-file", content)
				fd := e.mustOpen("layer-file", tc.flags)
				length := uint64(hostarch.PageSize)
				opts := &memmap.MMapOpts{Length: length, Offset: 0, Perms: tc.at, MaxPerms: tc.at, Private: !tc.writable}
				if err := fd.ConfigureMMap(e.ctx, opts); err != nil {
					fd.DecRef(e.ctx)
					t.Fatalf("ConfigureMMap: %v", err)
				}
				m := opts.Mappable
				ms := &recordingSpace{}
				ar := hostarch.AddrRange{Start: 0x10000, End: 0x10000 + hostarch.Addr(length)}
				if err := m.AddMapping(e.ctx, ms, ar, 0, tc.writable); err != nil {
					opts.MappingIdentity.DecRef(e.ctx)
					fd.DecRef(e.ctx)
					t.Fatalf("AddMapping: %v", err)
				}
				m.RemoveMapping(e.ctx, ms, ar, 0, tc.writable)
				opts.MappingIdentity.DecRef(e.ctx)
				fd.DecRef(e.ctx)
				data := m.(*fileData)
				data.DataMu.Lock()
				held := data.mh != nil || data.pending != nil
				data.DataMu.Unlock()
				if held {
					t.Fatal("the file data holds a handle after the last unmap")
				}

				ms2 := &recordingSpace{}
				ar2 := hostarch.AddrRange{Start: 0x50000, End: 0x50000 + hostarch.Addr(length)}
				if err := m.AddMapping(e.ctx, ms2, ar2, 0, tc.writable); err != nil {
					t.Fatalf("AddMapping after the last unmap: %v", err)
				}
				removed := false
				defer func() {
					if !removed {
						m.RemoveMapping(e.ctx, ms2, ar2, 0, tc.writable)
					}
				}()

				required := memmap.MappableRange{Start: 0, End: uint64(hostarch.PageSize)}
				ts, err := m.Translate(e.ctx, required, required, tc.at)
				if err != nil || len(ts) == 0 {
					t.Fatalf("Translate after AddMapping = (%v, %v), want a translation", ts, err)
				}
				bs, err := ts[0].File.MapInternal(memmap.FileRange{Start: ts[0].Offset, End: ts[0].Offset + uint64(len(content))}, hostarch.Read)
				if err != nil {
					t.Fatalf("MapInternal: %v", err)
				}
				if bs.NumBlocks() != 1 {
					t.Fatalf("MapInternal returned %d blocks, want 1", bs.NumBlocks())
				}
				if got := bs.Head().ToSlice(); string(got) != string(content) {
					t.Errorf("mapped bytes = %q, want %q", bs.Head().ToSlice(), content)
				}

				m.RemoveMapping(e.ctx, ms2, ar2, 0, tc.writable)
				removed = true
				data.DataMu.Lock()
				held = data.mh != nil || data.pending != nil
				data.DataMu.Unlock()
				if held {
					t.Error("the file data holds a handle after the second last unmap")
				}
			})
		})
	}
}

// TestSplitVMAUnmapDoesNotDropLiveMappingHandle verifies that split VMA unmaps
// keep surviving mappings translated. Process 2 splits its 4-page VMA and exits
// with 4 RemoveMapping calls. Process 1 must keep translating pages without
// ENODEV, and dentry refs must return cleanly to 1 after every mapping exits.
func TestSplitVMAUnmapDoesNotDropLiveMappingHandle(t *testing.T) {
	forEachChunkMode(t, func(t *testing.T, e *env) {
		page := uint64(hostarch.PageSize)
		total := 4 * page
		content := bytes.Repeat([]byte("ELF-SO-PAGE!"), int(total)/12+1)[:total]
		e.writeFile("libshared.so", content)

		fd1 := e.mustOpen("libshared.so", linux.O_RDONLY)
		d := fd1.Dentry().Impl().(*dentry)
		if d == nil {
			fd1.DecRef(e.ctx)
			t.Fatal("missing hostfs dentry for libshared.so")
		}
		opts1 := &memmap.MMapOpts{Length: total, Offset: 0, Perms: hostarch.Read, MaxPerms: hostarch.Read, Private: true}
		if err := fd1.ConfigureMMap(e.ctx, opts1); err != nil {
			fd1.DecRef(e.ctx)
			t.Fatalf("ConfigureMMap 1: %v", err)
		}
		ms1 := &recordingSpace{}
		ar1 := hostarch.AddrRange{Start: 0x10000, End: 0x10000 + hostarch.Addr(total)}
		if err := opts1.Mappable.AddMapping(e.ctx, ms1, ar1, 0, false); err != nil {
			opts1.MappingIdentity.DecRef(e.ctx)
			fd1.DecRef(e.ctx)
			t.Fatalf("AddMapping 1: %v", err)
		}
		fd1.DecRef(e.ctx)
		unmapped1 := false
		defer func() {
			if !unmapped1 {
				opts1.Mappable.RemoveMapping(e.ctx, ms1, ar1, 0, false)
				opts1.MappingIdentity.DecRef(e.ctx)
			}
		}()

		fd2 := e.mustOpen("libshared.so", linux.O_RDONLY)
		opts2 := &memmap.MMapOpts{Length: total, Offset: 0, Perms: hostarch.Read, MaxPerms: hostarch.Read, Private: true}
		if err := fd2.ConfigureMMap(e.ctx, opts2); err != nil {
			fd2.DecRef(e.ctx)
			t.Fatalf("ConfigureMMap 2: %v", err)
		}
		ms2 := &recordingSpace{}
		ar2 := hostarch.AddrRange{Start: 0x20000, End: 0x20000 + hostarch.Addr(total)}
		if err := opts2.Mappable.AddMapping(e.ctx, ms2, ar2, 0, false); err != nil {
			opts2.MappingIdentity.DecRef(e.ctx)
			fd2.DecRef(e.ctx)
			t.Fatalf("AddMapping 2: %v", err)
		}
		fd2.DecRef(e.ctx)

		// Process 2 exits after VMA splits: 4 RemoveMapping calls for 1 AddMapping.
		for i := uint64(0); i < 4; i++ {
			subAR := hostarch.AddrRange{
				Start: ar2.Start + hostarch.Addr(i*page),
				End:   ar2.Start + hostarch.Addr((i+1)*page),
			}
			opts2.Mappable.RemoveMapping(e.ctx, ms2, subAR, i*page, false)
		}
		opts2.MappingIdentity.DecRef(e.ctx)

		// Process 1 faults on the mapped library.
		req := memmap.MappableRange{Start: 0, End: page}
		ts, err := opts1.Mappable.Translate(e.ctx, req, req, hostarch.Read)
		if err != nil || len(ts) == 0 {
			t.Fatalf("Translate in surviving process = (%v, %v), want live translation", ts, err)
		}
		bs, err := ts[0].File.MapInternal(memmap.FileRange{Start: ts[0].Offset, End: ts[0].Offset + 12}, hostarch.Read)
		if err != nil {
			t.Fatalf("MapInternal: %v", err)
		}
		if got := string(bs.Head().ToSlice()); got != "ELF-SO-PAGE!" {
			t.Fatalf("mapped prefix = %q, want %q", got, "ELF-SO-PAGE!")
		}

		// Process 1 exits after a 2-way VMA split.
		half := 2 * page
		opts1.Mappable.RemoveMapping(e.ctx, ms1, hostarch.AddrRange{Start: ar1.Start, End: ar1.Start + hostarch.Addr(half)}, 0, false)
		opts1.Mappable.RemoveMapping(e.ctx, ms1, hostarch.AddrRange{Start: ar1.Start + hostarch.Addr(half), End: ar1.End}, half, false)
		opts1.MappingIdentity.DecRef(e.ctx)
		unmapped1 = true

		data := opts1.Mappable.(*fileData)
		data.DataMu.Lock()
		held := data.mh != nil || data.pending != nil
		data.DataMu.Unlock()
		if held {
			t.Error("file data still holds a handle after all mappings ended")
		}
		if got := d.refs.Load(); got != 1 {
			t.Errorf("dentry refs after unmap = %d, want 1 (parent cache entry)", got)
		}
	})
}

// TestAddMappingRemoveMappingRaceKeepsHandle exercises two-ConfigureMMap races
// on linked and unlinked files, plus mixed RO/RW concurrent mapping stress.
func TestAddMappingRemoveMappingRaceKeepsHandle(t *testing.T) {
	for _, unlink := range []bool{false, true} {
		name := "two-configure-last-unmap-linked"
		if unlink {
			name = "two-configure-last-unmap-unlinked"
		}
		t.Run(name, func(t *testing.T) {
			forEachChunkMode(t, func(t *testing.T, e *env) {
				page := uint64(hostarch.PageSize)
				e.writeFile("race.bin", bytes.Repeat([]byte("R"), int(page)))

				fdA := e.mustOpen("race.bin", linux.O_RDWR)
				defer fdA.DecRef(e.ctx)
				fdB := e.mustOpen("race.bin", linux.O_RDWR)
				defer fdB.DecRef(e.ctx)
				if unlink {
					if err := e.unlink("race.bin"); err != nil {
						t.Fatalf("unlink(race.bin): %v", err)
					}
				}

				optsA := &memmap.MMapOpts{Length: page, Perms: hostarch.ReadWrite, MaxPerms: hostarch.ReadWrite}
				if err := fdA.ConfigureMMap(e.ctx, optsA); err != nil {
					t.Fatalf("ConfigureMMap A: %v", err)
				}
				defer optsA.MappingIdentity.DecRef(e.ctx)

				optsB := &memmap.MMapOpts{Length: page, Perms: hostarch.ReadWrite, MaxPerms: hostarch.ReadWrite}
				if err := fdB.ConfigureMMap(e.ctx, optsB); err != nil {
					t.Fatalf("ConfigureMMap B: %v", err)
				}
				defer optsB.MappingIdentity.DecRef(e.ctx)

				msA, arA := &recordingSpace{}, hostarch.AddrRange{Start: 0x10000, End: 0x10000 + hostarch.Addr(page)}
				if err := optsA.Mappable.AddMapping(e.ctx, msA, arA, 0, true); err != nil {
					t.Fatalf("AddMapping A: %v", err)
				}
				// A unmaps completely, dropping c.mh while B's reservation must survive.
				optsA.Mappable.RemoveMapping(e.ctx, msA, arA, 0, true)

				msB, arB := &recordingSpace{}, hostarch.AddrRange{Start: 0x20000, End: 0x20000 + hostarch.Addr(page)}
				if err := optsB.Mappable.AddMapping(e.ctx, msB, arB, 0, true); err != nil {
					t.Fatalf("AddMapping B: %v", err)
				}
				defer optsB.Mappable.RemoveMapping(e.ctx, msB, arB, 0, true)

				req := memmap.MappableRange{Start: 0, End: page}
				if ts, err := optsB.Mappable.Translate(e.ctx, req, req, hostarch.ReadWrite); err != nil || len(ts) == 0 {
					t.Fatalf("Translate B after A unmap = (%v, %v), want live translation", ts, err)
				}
			})
		})
	}

	t.Run("concurrent-add-copy-remove-mixed-ro-rw", func(t *testing.T) {
		forEachChunkMode(t, func(t *testing.T, e *env) {
			page := uint64(hostarch.PageSize)
			e.writeFile("stress.bin", bytes.Repeat([]byte("S"), int(page)))

			fd := e.mustOpen("stress.bin", linux.O_RDWR)
			defer fd.DecRef(e.ctx)
			opts := &memmap.MMapOpts{Length: page, Perms: hostarch.ReadWrite, MaxPerms: hostarch.ReadWrite}
			if err := fd.ConfigureMMap(e.ctx, opts); err != nil {
				t.Fatalf("ConfigureMMap: %v", err)
			}
			defer opts.MappingIdentity.DecRef(e.ctx)

			const workers = 8
			iters := 200
			if runtime.GOOS == "windows" {
				iters = 80
			}
			req := memmap.MappableRange{Start: 0, End: page}
			var wg sync.WaitGroup
			for w := 0; w < workers; w++ {
				wg.Add(1)
				go func(id int) {
					defer wg.Done()
					ms := &recordingSpace{}
					writable := id%2 == 1
					at := hostarch.Read
					if writable {
						at = hostarch.ReadWrite
					}
					base := hostarch.Addr(0x100000 + uint64(id)*0x20000)
					srcAR := hostarch.AddrRange{Start: base, End: base + hostarch.Addr(page)}
					dstAR := hostarch.AddrRange{Start: base + hostarch.Addr(page), End: base + hostarch.Addr(2*page)}
					for i := 0; i < iters; i++ {
						if err := opts.Mappable.AddMapping(e.ctx, ms, srcAR, 0, writable); err != nil {
							t.Errorf("worker %d iter %d AddMapping: %v", id, i, err)
							return
						}
						if i%2 == 1 {
							if err := opts.Mappable.CopyMapping(e.ctx, ms, srcAR, dstAR, 0, writable); err != nil {
								opts.Mappable.RemoveMapping(e.ctx, ms, srcAR, 0, writable)
								t.Errorf("worker %d iter %d CopyMapping: %v", id, i, err)
								return
							}
						}
						ts, err := opts.Mappable.Translate(e.ctx, req, req, at)
						if err != nil || len(ts) == 0 {
							if i%2 == 1 {
								opts.Mappable.RemoveMapping(e.ctx, ms, dstAR, 0, writable)
							}
							opts.Mappable.RemoveMapping(e.ctx, ms, srcAR, 0, writable)
							t.Errorf("worker %d iter %d Translate = (%v, %v), want live translation", id, i, ts, err)
							return
						}
						if i%2 == 1 {
							opts.Mappable.RemoveMapping(e.ctx, ms, dstAR, 0, writable)
						}
						opts.Mappable.RemoveMapping(e.ctx, ms, srcAR, 0, writable)
					}
				}(w)
			}
			wg.Wait()
		})
	})

	t.Run("failed-mmap-pending-self-heals", func(t *testing.T) {
		forEachChunkMode(t, func(t *testing.T, e *env) {
			page := uint64(hostarch.PageSize)
			e.writeFile("heal.bin", bytes.Repeat([]byte("H"), int(page)))

			fd1 := e.mustOpen("heal.bin", linux.O_RDONLY)
			opts1 := &memmap.MMapOpts{Length: page, Perms: hostarch.Read, MaxPerms: hostarch.Read, Private: true}
			if err := fd1.ConfigureMMap(e.ctx, opts1); err != nil {
				fd1.DecRef(e.ctx)
				t.Fatalf("ConfigureMMap 1: %v", err)
			}
			// Simulate mm.MMap failing before AddMapping (e.g. ENOMEM/EEXIST).
			opts1.MappingIdentity.DecRef(e.ctx)
			fd1.DecRef(e.ctx)

			fd2 := e.mustOpen("heal.bin", linux.O_RDONLY)
			defer fd2.DecRef(e.ctx)
			opts2 := &memmap.MMapOpts{Length: page, Perms: hostarch.Read, MaxPerms: hostarch.Read, Private: true}
			if err := fd2.ConfigureMMap(e.ctx, opts2); err != nil {
				t.Fatalf("ConfigureMMap 2: %v", err)
			}
			defer opts2.MappingIdentity.DecRef(e.ctx)
			ms2 := &recordingSpace{}
			ar2 := hostarch.AddrRange{Start: 0x30000, End: 0x30000 + hostarch.Addr(page)}
			if err := opts2.Mappable.AddMapping(e.ctx, ms2, ar2, 0, false); err != nil {
				t.Fatalf("AddMapping 2: %v", err)
			}
			opts2.Mappable.RemoveMapping(e.ctx, ms2, ar2, 0, false)

			data := opts2.Mappable.(*fileData)
			data.DataMu.Lock()
			held := data.mh != nil || data.pending != nil
			data.DataMu.Unlock()
			if held {
				t.Fatal("failed ConfigureMMap leaked c.mh or c.pending after later unmap")
			}
		})
	})

	t.Run("unlinked-fork-clears-pending-then-exits", func(t *testing.T) {
		forEachChunkMode(t, func(t *testing.T, e *env) {
			page := uint64(hostarch.PageSize)
			e.writeFile("forked.bin", bytes.Repeat([]byte("F"), int(page)))

			fdA := e.mustOpen("forked.bin", linux.O_RDWR)
			defer fdA.DecRef(e.ctx)
			fdB := e.mustOpen("forked.bin", linux.O_RDWR)
			defer fdB.DecRef(e.ctx)
			if err := e.unlink("forked.bin"); err != nil {
				t.Fatalf("unlink(forked.bin): %v", err)
			}

			optsA := &memmap.MMapOpts{Length: page, Perms: hostarch.ReadWrite, MaxPerms: hostarch.ReadWrite}
			if err := fdA.ConfigureMMap(e.ctx, optsA); err != nil {
				t.Fatalf("ConfigureMMap A: %v", err)
			}
			defer optsA.MappingIdentity.DecRef(e.ctx)
			msA, arA := &recordingSpace{}, hostarch.AddrRange{Start: 0x10000, End: 0x10000 + hostarch.Addr(page)}
			if err := optsA.Mappable.AddMapping(e.ctx, msA, arA, 0, true); err != nil {
				t.Fatalf("AddMapping A: %v", err)
			}

			// Process B configures a mapping while Process A forks and then both exit.
			optsB := &memmap.MMapOpts{Length: page, Perms: hostarch.ReadWrite, MaxPerms: hostarch.ReadWrite}
			if err := fdB.ConfigureMMap(e.ctx, optsB); err != nil {
				optsA.Mappable.RemoveMapping(e.ctx, msA, arA, 0, true)
				t.Fatalf("ConfigureMMap B: %v", err)
			}
			defer optsB.MappingIdentity.DecRef(e.ctx)

			msChild, arChild := &recordingSpace{}, hostarch.AddrRange{Start: 0x20000, End: 0x20000 + hostarch.Addr(page)}
			if err := optsA.Mappable.CopyMapping(e.ctx, msChild, arA, arChild, 0, true); err != nil {
				optsA.Mappable.RemoveMapping(e.ctx, msA, arA, 0, true)
				t.Fatalf("CopyMapping child: %v", err)
			}
			optsA.Mappable.RemoveMapping(e.ctx, msA, arA, 0, true)
			optsA.Mappable.RemoveMapping(e.ctx, msChild, arChild, 0, true)

			msB, arB := &recordingSpace{}, hostarch.AddrRange{Start: 0x30000, End: 0x30000 + hostarch.Addr(page)}
			if err := optsB.Mappable.AddMapping(e.ctx, msB, arB, 0, true); err != nil {
				t.Fatalf("AddMapping B after unlinked fork+exit: %v", err)
			}
			defer optsB.Mappable.RemoveMapping(e.ctx, msB, arB, 0, true)

			req := memmap.MappableRange{Start: 0, End: page}
			if ts, err := optsB.Mappable.Translate(e.ctx, req, req, hostarch.ReadWrite); err != nil || len(ts) == 0 {
				t.Fatalf("Translate B = (%v, %v), want live translation", ts, err)
			}
		})
	})
}

// TestAddMappingROPendingDoesNotLeakOnFailedWritableReopen verifies that a
// failed writable AddMapping leaves an RO pending reservation untouched and
// leaks neither c.mh nor c.Chunks.
func TestAddMappingROPendingDoesNotLeakOnFailedWritableReopen(t *testing.T) {
	forEachChunkMode(t, func(t *testing.T, e *env) {
		page := uint64(hostarch.PageSize)
		e.writeFile("pending.bin", bytes.Repeat([]byte("P"), int(page)))

		fd := e.mustOpen("pending.bin", linux.O_RDONLY)
		defer fd.DecRef(e.ctx)
		if err := e.unlink("pending.bin"); err != nil {
			t.Fatalf("unlink(pending.bin): %v", err)
		}

		opts := &memmap.MMapOpts{Length: page, Perms: hostarch.Read, MaxPerms: hostarch.Read, Private: true}
		if err := fd.ConfigureMMap(e.ctx, opts); err != nil {
			t.Fatalf("ConfigureMMap: %v", err)
		}
		defer opts.MappingIdentity.DecRef(e.ctx)

		data := opts.Mappable.(*fileData)
		// Drop c.mh while leaving only the RO c.pending reservation.
		data.DataMu.Lock()
		data.DropLocked()
		data.DataMu.Unlock()

		msRW := &recordingSpace{}
		arRW := hostarch.AddrRange{Start: 0x40000, End: 0x40000 + hostarch.Addr(page)}
		if err := opts.Mappable.AddMapping(e.ctx, msRW, arRW, 0, true); !linuxerr.Equals(linuxerr.ENODEV, err) {
			t.Fatalf("writable AddMapping on unlinked RO pending = %v, want ENODEV", err)
		}

		data.DataMu.Lock()
		leakedMH := data.mh != nil || data.Chunks != nil || data.Active.Load()
		pendingStillSet := data.pending != nil && !data.pendingWritable
		data.DataMu.Unlock()
		if leakedMH {
			t.Fatal("failed writable AddMapping leaked c.mh, c.Chunks, or c.Active")
		}
		if !pendingStillSet {
			t.Fatal("failed writable AddMapping consumed the RO pending reservation")
		}

		// The RO mapping itself still succeeds using the preserved pending handle.
		msRO := &recordingSpace{}
		arRO := hostarch.AddrRange{Start: 0x50000, End: 0x50000 + hostarch.Addr(page)}
		if err := opts.Mappable.AddMapping(e.ctx, msRO, arRO, 0, false); err != nil {
			t.Fatalf("RO AddMapping after failed RW attempt: %v", err)
		}
		defer opts.Mappable.RemoveMapping(e.ctx, msRO, arRO, 0, false)
		req := memmap.MappableRange{Start: 0, End: page}
		if ts, err := opts.Mappable.Translate(e.ctx, req, req, hostarch.Read); err != nil || len(ts) == 0 {
			t.Fatalf("RO Translate = (%v, %v), want live translation", ts, err)
		}
	})
}

// TestHardlinkUnlinkAndDeadSiblingKeepMappingReopenAlive verifies that
// unlinking or destroying one hardlink never breaks mapping reopen through a
// surviving hardlink sibling.
func TestHardlinkUnlinkAndDeadSiblingKeepMappingReopenAlive(t *testing.T) {
	forEachChunkMode(t, func(t *testing.T, e *env) {
		page := uint64(hostarch.PageSize)
		payload := []byte("hardlink-shared-inode-bytes")
		e.writeFile("a.bin", payload)
		if err := e.link("a.bin", "b.bin"); err != nil {
			t.Fatalf("link(a.bin -> b.bin): %v", err)
		}

		// Keep a live VFS reference on b.bin (as overlay does for a lower layer).
		fdB := e.mustOpen("b.bin", linux.O_RDONLY)
		defer fdB.DecRef(e.ctx)
		optsB := &memmap.MMapOpts{Length: page, Perms: hostarch.Read, MaxPerms: hostarch.Read, Private: true}
		if err := fdB.ConfigureMMap(e.ctx, optsB); err != nil {
			t.Fatalf("ConfigureMMap(b.bin): %v", err)
		}
		defer optsB.MappingIdentity.DecRef(e.ctx)
		msB := &recordingSpace{}
		arB := hostarch.AddrRange{Start: 0x10000, End: 0x10000 + hostarch.Addr(page)}
		if err := optsB.Mappable.AddMapping(e.ctx, msB, arB, 0, false); err != nil {
			t.Fatalf("AddMapping(b.bin): %v", err)
		}
		optsB.Mappable.RemoveMapping(e.ctx, msB, arB, 0, false)

		// Map through a.bin, unlink a.bin while keeping fdA open (dead sibling),
		// then configure again through dead fdA and close fdA to destroy a.bin.
		fdA := e.mustOpen("a.bin", linux.O_RDONLY)
		optsA := &memmap.MMapOpts{Length: page, Perms: hostarch.Read, MaxPerms: hostarch.Read, Private: true}
		if err := fdA.ConfigureMMap(e.ctx, optsA); err != nil {
			fdA.DecRef(e.ctx)
			t.Fatalf("ConfigureMMap(a.bin): %v", err)
		}
		if err := e.unlink("a.bin"); err != nil {
			optsA.MappingIdentity.DecRef(e.ctx)
			fdA.DecRef(e.ctx)
			t.Fatalf("unlink(a.bin): %v", err)
		}
		msA := &recordingSpace{}
		arA := hostarch.AddrRange{Start: 0x20000, End: 0x20000 + hostarch.Addr(page)}
		if err := optsA.Mappable.AddMapping(e.ctx, msA, arA, 0, false); err != nil {
			optsA.MappingIdentity.DecRef(e.ctx)
			fdA.DecRef(e.ctx)
			t.Fatalf("AddMapping(a.bin): %v", err)
		}
		optsA.Mappable.RemoveMapping(e.ctx, msA, arA, 0, false)
		optsA.MappingIdentity.DecRef(e.ctx)
		fdA.DecRef(e.ctx)

		// Now all mappings are gone and a.bin is destroyed; b.bin must reopen cleanly.
		msB2 := &recordingSpace{}
		arB2 := hostarch.AddrRange{Start: 0x30000, End: 0x30000 + hostarch.Addr(page)}
		if err := optsB.Mappable.AddMapping(e.ctx, msB2, arB2, 0, false); err != nil {
			t.Fatalf("AddMapping(b.bin) after a.bin destroyed: %v", err)
		}
		defer optsB.Mappable.RemoveMapping(e.ctx, msB2, arB2, 0, false)

		req := memmap.MappableRange{Start: 0, End: page}
		ts, err := optsB.Mappable.Translate(e.ctx, req, req, hostarch.Read)
		if err != nil || len(ts) == 0 {
			t.Fatalf("Translate(b.bin) = (%v, %v), want live translation", ts, err)
		}
		bs, err := ts[0].File.MapInternal(memmap.FileRange{Start: ts[0].Offset, End: ts[0].Offset + uint64(len(payload))}, hostarch.Read)
		if err != nil {
			t.Fatalf("MapInternal: %v", err)
		}
		if got := string(bs.Head().ToSlice()); got != string(payload) {
			t.Fatalf("mapped bytes = %q, want %q", got, payload)
		}
	})
}

// TestConcurrentLinkTmpfileAndAddMapping races LinkAt of a linkable O_TMPFILE
// against repeated AddMapping/RemoveMapping cycles under -race.
func TestConcurrentLinkTmpfileAndAddMapping(t *testing.T) {
	forEachChunkMode(t, func(t *testing.T, e *env) {
		page := uint64(hostarch.PageSize)
		fd, err := e.vfsObj.OpenAt(e.ctx, e.creds, e.pop(""), &vfs.OpenOptions{
			Flags: linux.O_TMPFILE | linux.O_DIRECTORY | linux.O_RDWR,
			Mode:  0o600,
		})
		if err != nil {
			t.Fatalf("OpenAt(O_TMPFILE): %v", err)
		}
		defer fd.DecRef(e.ctx)
		payload := bytes.Repeat([]byte("T"), int(page))
		if _, err := fd.Write(e.ctx, usermem.BytesIOSequence(payload), vfs.WriteOptions{}); err != nil {
			t.Fatalf("Write(O_TMPFILE): %v", err)
		}

		opts := &memmap.MMapOpts{Length: page, Perms: hostarch.ReadWrite, MaxPerms: hostarch.ReadWrite}
		if err := fd.ConfigureMMap(e.ctx, opts); err != nil {
			t.Fatalf("ConfigureMMap(O_TMPFILE): %v", err)
		}
		defer opts.MappingIdentity.DecRef(e.ctx)

		// Consume the initial pending handle so workers exercise openMappingHandle.
		initMS := &recordingSpace{}
		initAR := hostarch.AddrRange{Start: 0x10000, End: 0x10000 + hostarch.Addr(page)}
		if err := opts.Mappable.AddMapping(e.ctx, initMS, initAR, 0, true); err != nil {
			t.Fatalf("initial AddMapping: %v", err)
		}
		opts.Mappable.RemoveMapping(e.ctx, initMS, initAR, 0, true)

		iters := 120
		if runtime.GOOS == "windows" {
			iters = 40
		}
		start := make(chan struct{})
		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			<-start
			if err := e.linkFD(fd, "materialized.bin"); err != nil {
				t.Errorf("linkFD(O_TMPFILE): %v", err)
			}
		}()
		go func() {
			defer wg.Done()
			<-start
			ms := &recordingSpace{}
			ar := hostarch.AddrRange{Start: 0x20000, End: 0x20000 + hostarch.Addr(page)}
			req := memmap.MappableRange{Start: 0, End: page}
			for i := 0; i < iters; i++ {
				if err := opts.Mappable.AddMapping(e.ctx, ms, ar, 0, false); err != nil {
					t.Errorf("iter %d AddMapping during LinkAt: %v", i, err)
					return
				}
				ts, err := opts.Mappable.Translate(e.ctx, req, req, hostarch.Read)
				opts.Mappable.RemoveMapping(e.ctx, ms, ar, 0, false)
				if err != nil || len(ts) == 0 {
					t.Errorf("iter %d Translate during LinkAt = (%v, %v)", i, ts, err)
					return
				}
			}
		}()
		close(start)
		wg.Wait()
	})
}

// TestSingleFileHostReplacementMappingReopen verifies single-file mount remap
// behavior after atomic host replacement.
func TestSingleFileHostReplacementMappingReopen(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows NTFS blocks replacing a single-file mount while a host handle is open")
	}
	s := newSingleEnv(t, "version-one-bytes", false)
	page := uint64(hostarch.PageSize)

	fd := s.mustOpen("mp", linux.O_RDONLY)
	defer fd.DecRef(s.ctx)
	opts := &memmap.MMapOpts{Length: page, Perms: hostarch.Read, MaxPerms: hostarch.Read, Private: true}
	if err := fd.ConfigureMMap(s.ctx, opts); err != nil {
		t.Fatalf("ConfigureMMap: %v", err)
	}
	defer opts.MappingIdentity.DecRef(s.ctx)

	ms1 := &recordingSpace{}
	ar1 := hostarch.AddrRange{Start: 0x10000, End: 0x10000 + hostarch.Addr(page)}
	if err := opts.Mappable.AddMapping(s.ctx, ms1, ar1, 0, false); err != nil {
		t.Fatalf("AddMapping 1: %v", err)
	}
	// Replace target atomically on host while mapping 1 is still live.
	tmp := filepath.Join(s.hostDir, "bound.tmp")
	if err := os.WriteFile(tmp, []byte("version-two-bytes"), 0o644); err != nil {
		opts.Mappable.RemoveMapping(s.ctx, ms1, ar1, 0, false)
		t.Fatalf("WriteFile v2: %v", err)
	}
	if err := os.Rename(tmp, s.file); err != nil {
		opts.Mappable.RemoveMapping(s.ctx, ms1, ar1, 0, false)
		t.Fatalf("Rename replacement: %v", err)
	}

	// Upgrading an active RO mapping to RW against a replaced file must fail with ENODEV.
	msUpgrade := &recordingSpace{}
	arUpgrade := hostarch.AddrRange{Start: 0x20000, End: 0x20000 + hostarch.Addr(page)}
	if err := opts.Mappable.AddMapping(s.ctx, msUpgrade, arUpgrade, 0, true); !linuxerr.Equals(linuxerr.ENODEV, err) {
		opts.Mappable.RemoveMapping(s.ctx, ms1, ar1, 0, false)
		t.Fatalf("RW upgrade across single-file replacement = %v, want ENODEV", err)
	}

	// After unmapping completely, a cold remap opens the replacement file cleanly.
	opts.Mappable.RemoveMapping(s.ctx, ms1, ar1, 0, false)
	ms2 := &recordingSpace{}
	ar2 := hostarch.AddrRange{Start: 0x30000, End: 0x30000 + hostarch.Addr(page)}
	if err := opts.Mappable.AddMapping(s.ctx, ms2, ar2, 0, false); err != nil {
		t.Fatalf("cold AddMapping after single-file replacement: %v", err)
	}
	defer opts.Mappable.RemoveMapping(s.ctx, ms2, ar2, 0, false)

	req := memmap.MappableRange{Start: 0, End: page}
	ts, err := opts.Mappable.Translate(s.ctx, req, req, hostarch.Read)
	if err != nil || len(ts) == 0 {
		t.Fatalf("Translate after replacement = (%v, %v)", ts, err)
	}
	bs, err := ts[0].File.MapInternal(memmap.FileRange{Start: ts[0].Offset, End: ts[0].Offset + 17}, hostarch.Read)
	if err != nil {
		t.Fatalf("MapInternal: %v", err)
	}
	if got := string(bs.Head().ToSlice()); got != "version-two-bytes" {
		t.Fatalf("mapped replacement bytes = %q, want %q", got, "version-two-bytes")
	}
}

// TestWritableMapsSurvivesSplitVMAUnmap verifies that removing 1 page from a
// 4-page writable mapping keeps WritableMaps equal to 3 and persists later
// stores to the surviving pages when flushed.
func TestWritableMapsSurvivesSplitVMAUnmap(t *testing.T) {
	forEachChunkMode(t, func(t *testing.T, e *env) {
		page := uint64(hostarch.PageSize)
		total := 4 * page
		e.writeFile("shared.bin", bytes.Repeat([]byte("W"), int(total)))

		fd := e.mustOpen("shared.bin", linux.O_RDWR)
		defer fd.DecRef(e.ctx)
		opts := &memmap.MMapOpts{Length: total, Perms: hostarch.ReadWrite, MaxPerms: hostarch.ReadWrite}
		if err := fd.ConfigureMMap(e.ctx, opts); err != nil {
			t.Fatalf("ConfigureMMap: %v", err)
		}
		defer opts.MappingIdentity.DecRef(e.ctx)

		ms := &recordingSpace{}
		ar := hostarch.AddrRange{Start: 0x30000, End: 0x30000 + hostarch.Addr(total)}
		if err := opts.Mappable.AddMapping(e.ctx, ms, ar, 0, true); err != nil {
			t.Fatalf("AddMapping: %v", err)
		}
		remAR := ar
		remOff := uint64(0)
		defer func() {
			if remAR.Length() > 0 {
				opts.Mappable.RemoveMapping(e.ctx, ms, remAR, remOff, true)
			}
		}()

		req := memmap.MappableRange{Start: 0, End: total}
		ts, err := opts.Mappable.Translate(e.ctx, req, req, hostarch.ReadWrite)
		if err != nil || len(ts) == 0 {
			t.Fatalf("Translate: (%v, %v)", ts, err)
		}
		// Remove page 0 of 4; 3 writable pages remain mapped.
		opts.Mappable.RemoveMapping(e.ctx, ms, hostarch.AddrRange{Start: ar.Start, End: ar.Start + hostarch.Addr(page)}, 0, true)
		remAR.Start += hostarch.Addr(page)
		remOff += page

		data := opts.Mappable.(*fileData)
		data.DataMu.Lock()
		wmaps := data.WritableMaps
		allDirty := len(data.Chunks) > 0
		for _, ch := range data.Chunks {
			if !ch.Dirty {
				allDirty = false
			}
		}
		data.DataMu.Unlock()
		if wmaps != 3 {
			t.Fatalf("WritableMaps after removing 1 of 4 pages = %d, want 3", wmaps)
		}
		if !allDirty {
			t.Fatal("cached chunk lost Dirty flag while 3 writable pages remain mapped")
		}

		// Write into page 2 AFTER the partial unmap and flush via SyncData.
		const marker = "POST-SPLIT-STORE"
		bs, err := ts[0].File.MapInternal(memmap.FileRange{
			Start: ts[0].Offset + page,
			End:   ts[0].Offset + page + uint64(len(marker)),
		}, hostarch.ReadWrite)
		if err != nil {
			t.Fatalf("MapInternal surviving page: %v", err)
		}
		copy(bs.Head().ToSlice(), marker)
		if err := data.SyncData(); err != nil {
			t.Fatalf("SyncData: %v", err)
		}
		diskBytes, err := os.ReadFile(e.host("shared.bin"))
		if err != nil {
			t.Fatalf("ReadFile(shared.bin): %v", err)
		}
		if got := string(diskBytes[page : page+uint64(len(marker))]); got != marker {
			t.Fatalf("host file bytes after partial-unmap SyncData = %q, want %q", got, marker)
		}

		// Unmap remaining 3 pages (as 1 + 2).
		opts.Mappable.RemoveMapping(e.ctx, ms, hostarch.AddrRange{Start: ar.Start + hostarch.Addr(page), End: ar.Start + hostarch.Addr(2*page)}, page, true)
		remAR.Start += hostarch.Addr(page)
		remOff += page
		opts.Mappable.RemoveMapping(e.ctx, ms, hostarch.AddrRange{Start: ar.Start + hostarch.Addr(2*page), End: ar.End}, 2*page, true)
		remAR = hostarch.AddrRange{}

		data.DataMu.Lock()
		finalW := data.WritableMaps
		data.DataMu.Unlock()
		if finalW != 0 {
			t.Fatalf("WritableMaps after unmapping all 4 pages = %d, want 0", finalW)
		}
	})
}
