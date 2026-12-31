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

package ext4lite

import (
	"fmt"
	"math"
	"testing"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
	"z.gfire.dev/gvx/pkg/usermem"
)

// populate creates n small regular files in 100 directories, so the dentry
// cache holds n inodes, as a guest that walked a large tree does.
func (e *env) populate(n int) {
	e.t.Helper()
	for d := range 100 {
		e.mustMkdir(fmt.Sprintf("d%d", d))
	}
	for i := range n {
		fd := e.mustOpen(fmt.Sprintf("d%d/f%d", i%100, i), linux.O_CREAT|linux.O_WRONLY)
		fd.DecRef(e.ctx)
	}
}

// BenchmarkSyncMappedCachedInodes measures the background flush and sync(2)
// path on a filesystem whose cache holds many regular files and no mapping.
func BenchmarkSyncMappedCachedInodes(b *testing.B) {
	for _, n := range []int{1000, 10000, 50000} {
		b.Run(fmt.Sprintf("inodes=%d", n), func(b *testing.B) {
			e := newEnv(b)
			e.populate(n)
			b.ResetTimer()
			for range b.N {
				if err := e.fs.syncMapped(); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

// BenchmarkFlushMappedClean measures the write-back of a file that a guest
// maps writable and that has no change since the last flush. Every chunk
// stays dirty while the writable mapping exists, so each flush compares every
// page with the file.
func BenchmarkFlushMappedClean(b *testing.B) {
	for _, mib := range []int{1, 16} {
		b.Run(fmt.Sprintf("mapped=%dMiB", mib), func(b *testing.B) {
			e := newEnv(b)
			size := mib << 20
			e.writeFile("db", pattern(7, size))
			fd := e.mustOpen("db", linux.O_RDWR)
			defer fd.DecRef(e.ctx)
			mp := e.mapFile(fd, uint64(size), true)
			defer mp.remove()
			for off := 0; off < size; off += chunkSize {
				mp.store(uint64(off), []byte{1})
			}
			ino := fd.Impl().(*regularFD).dentry.inode
			if err := ino.flushMapped(0, math.MaxUint64); err != nil {
				b.Fatal(err)
			}
			b.SetBytes(int64(size))
			b.ResetTimer()
			for range b.N {
				if err := ino.flushMapped(0, math.MaxUint64); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

// BenchmarkPreadOfWritableMappedFile measures a 4 KiB pread of a file that a
// guest maps writable. The read writes back the chunk that it overlaps first.
// The file has 64 MiB and every one of its 1024 chunks is cached and dirty.
func BenchmarkPreadOfWritableMappedFile(b *testing.B) {
	e := newEnv(b)
	const size = 64 << 20
	e.writeFile("db", pattern(7, size))
	fd := e.mustOpen("db", linux.O_RDWR)
	defer fd.DecRef(e.ctx)
	mp := e.mapFile(fd, size, true)
	defer mp.remove()
	for off := 0; off < size; off += chunkSize {
		mp.store(uint64(off), []byte{1})
	}
	buf := make([]byte, 4096)
	b.ResetTimer()
	for i := range b.N {
		off := int64(i%1024) * chunkSize
		if _, err := fd.PRead(e.ctx, usermem.BytesIOSequence(buf), off, vfs.ReadOptions{}); err != nil {
			b.Fatal(err)
		}
	}
}
