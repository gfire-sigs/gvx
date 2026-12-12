// Copyright 2025 The gVisor Authors.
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

package stateio

import (
	"io"

	"z.gfire.dev/gvx/internal/xsys/unix"
	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/aio"
	"z.gfire.dev/gvx/pkg/atomicbitops"
	"z.gfire.dev/gvx/pkg/log"
	"z.gfire.dev/gvx/pkg/sentry/hostfd"
	"z.gfire.dev/gvx/pkg/sentry/memmap"
)

// directWrites limits the number of concurrent writes by all FDWriters to
// O_DIRECT files, since each occupies a host thread. With 256 KiB writes,
// throughput to ext4 on AWS EBS barely increased beyond 16 concurrent writes,
// and throughput to XFS on local NVMe barely changed beyond 4.
var directWrites = make(chan struct{}, 16)

// FDWriter implements AsyncWriter for a host file descriptor.
type FDWriter struct {
	NoRegisterClientFD

	// fd is the file descriptor.
	fd atomicbitops.Int32

	// maxWriteBytes and maxRanges are AsyncWriter parameters. Both are
	// immutable.
	maxWriteBytes uint32
	maxRanges     uint32

	// preextend is true if fd's size should be explicitly extended before
	// writing.
	preextend bool

	// allocate is true if pre-extension should allocate blocks.
	allocate bool

	q        *aio.GoQueue
	inflight []fdWrite
	cs       []aio.Completion

	// pending contains the IDs of enqueued writes that have not been
	// submitted to q. enqueue adds writes to pending only while preextend is
	// true.
	pending []int

	// off is the offset into fd of the next enqueued write; equivalently,
	// off would be the file's size if inflight and enqueued writes complete
	// successfully, in the absence of any file extension due to reservations.
	off int64

	// fileSize will be the file's size if inflight writes complete
	// successfully; it does not include enqueued writes.
	fileSize int64

	// reserved is the value passed to the last call to Reserve that has not
	// yet resulted in file extension.
	reserved int64
}

type fdWrite struct {
	off   int64
	done  uint64
	total uint64
	src   LocalClientRanges
}

// NewFDWriter returns an FDWriter that writes to the given host file
// descriptor. It takes ownership of the file descriptor.
//
// Note that FDWriter.MaxWriteBytes()/MaxRanges() may be less than
// maxWriteBytes/maxRanges respectively, due to implementation constraints.
//
// Preconditions:
// - fd has file offset 0.
// - If fd is a regular file, it is empty.
// - maxWriteBytes > 0.
// - maxRanges > 0.
// - maxParallel > 0.
func NewFDWriter(fd int32, maxWriteBytes uint64, maxRanges, maxParallel int) *FDWriter {
	if maxWriteBytes <= 0 {
		panic("invalid maxWriteBytes")
	}
	if maxRanges <= 0 {
		panic("invalid maxRanges")
	}
	if maxParallel <= 0 {
		panic("invalid maxParallel")
	}

	direct := false
	if statusFlags, err := unix.FcntlInt(uintptr(fd), unix.F_GETFL, 0); err != nil {
		log.Warningf("PERF: stateio.FDWriter: failed to get file status flags for FD %d: %v; falling back to serial aio.GoQueue", fd, err)
		// leave direct false
	} else {
		direct = (statusFlags & unix.O_DIRECT) != 0
	}

	var q *aio.GoQueue
	allocate := false
	if direct {
		// O_DIRECT writes to a file can often execute in parallel, but many
		// filesystems serialize O_DIRECT writes that extend the file,
		// necessitating file extension in advance of writes. ext4 also
		// serializes O_DIRECT writes that allocate blocks, and XFS executes them
		// more slowly, so allocate blocks in advance there. Elsewhere,
		// allocated blocks can cost, e.g. Btrfs doesn't compress them.
		q = aio.NewLimitedGoQueue(maxParallel, directWrites)
		var fs unix.Statfs_t
		if err := unix.Fstatfs(int(fd), &fs); err != nil {
			log.Warningf("PERF: stateio.FDWriter: failed to get filesystem type of FD %d: %v; not allocating blocks in advance", fd, err)
		} else {
			allocate = fs.Type == unix.EXT4_SUPER_MAGIC || fs.Type == unix.XFS_SUPER_MAGIC
		}
	} else {
		// Don't use parallel aio.GoQueue for writing since most filesystems
		// serialize buffered writes to a given file.
		q = aio.NewSerialGoQueue(maxParallel)
	}

	w := &FDWriter{
		fd:            atomicbitops.FromInt32(fd),
		maxWriteBytes: uint32(min(maxWriteBytes, uint64(linux.MAX_RW_COUNT))),
		maxRanges:     uint32(min(maxRanges, hostfd.MaxReadWriteIov)),
		preextend:     direct,
		allocate:      allocate,
		q:             q,
		inflight:      make([]fdWrite, maxParallel),
		cs:            make([]aio.Completion, 0, maxParallel),
	}
	if w.preextend {
		w.pending = make([]int, 0, maxParallel)
	}
	return w
}

// Close implements AsyncWriter.Close.
func (w *FDWriter) Close() error {
	fd := w.fd.Swap(-1)
	if fd == -1 {
		return nil
	}
	w.q.Destroy()
	return unix.Close(int(fd))
}

// MaxWriteBytes implements AsyncWriter.MaxWriteBytes.
func (w *FDWriter) MaxWriteBytes() uint64 {
	return uint64(w.maxWriteBytes)
}

// MaxRanges implements AsyncWriter.MaxRanges.
func (w *FDWriter) MaxRanges() int {
	return int(w.maxRanges)
}

// MaxParallel implements AsyncWriter.MaxParallel.
func (w *FDWriter) MaxParallel() int {
	return len(w.inflight)
}

// AddWrite implements AsyncWriter.AddWrite.
func (w *FDWriter) AddWrite(id int, _ SourceFile, _ memmap.FileRange, srcMap []byte) {
	w.inflight[id] = fdWrite{
		off:   w.off,
		total: uint64(len(srcMap)),
		src:   LocalClientMapping(srcMap),
	}
	w.enqueue(id)
	w.off += int64(len(srcMap))
}

// AddWritev implements AsyncWriter.AddWritev.
func (w *FDWriter) AddWritev(id int, total uint64, _ SourceFile, _ []memmap.FileRange, srcMaps []unix.Iovec) {
	w.inflight[id] = fdWrite{
		off:   w.off,
		total: total,
		src:   LocalClientMappings(srcMaps),
	}
	w.enqueue(id)
	w.off += int64(total)
}

// enqueue enqueues the inflight write with the given ID.
func (w *FDWriter) enqueue(id int) {
	if w.preextend {
		// Extending the file, with fallocate(2) or ftruncate(2), can block
		// behind inflight O_DIRECT writes. Thus the file is extended in Wait,
		// which may block, rather than in AddWrite, and the write is held
		// until then so that it doesn't extend the file itself.
		w.pending = append(w.pending, id)
	} else {
		w.submit(id)
	}
}

// submit submits the remainder of the inflight write with the given ID to
// w.q.
func (w *FDWriter) submit(id int) {
	inflight := &w.inflight[id]
	if inflight.src.Mapping != nil {
		aio.Write(w.q, uint64(id), w.fd.Load(), inflight.off, inflight.src.Mapping)
	} else {
		aio.Writev(w.q, uint64(id), w.fd.Load(), inflight.off, inflight.src.Iovecs)
	}
}

// Wait implements AsyncWriter.Wait.
func (w *FDWriter) Wait(cs []Completion, minCompletions int) ([]Completion, error) {
	// If pre-extension is enabled, and enqueued writes will extend the file,
	// explicitly extend the file before submitting writes.
	if w.preextend && w.fileSize < w.off {
		newSize := max(w.off, w.reserved)
		w.reserved = 0
		fd := int(w.fd.Load())
		var err error
		if w.allocate {
			err = unix.Fallocate(fd, 0 /* mode */, w.fileSize, newSize-w.fileSize)
			if err == unix.EOPNOTSUPP {
				// Extending the file without allocating blocks still
				// prevents writes from extending it.
				log.Warningf("PERF: stateio.FDWriter: FD %d does not support fallocate(2); extending it without allocating blocks", fd)
				w.allocate = false
			}
		}
		if !w.allocate {
			err = unix.Ftruncate(fd, newSize)
		}
		if err != nil {
			// This can occur if e.g. the file is FUSE-backed, and the FUSE
			// server doesn't support file extension.
			log.Warningf("PERF: stateio.FDWriter: failed to extend FD %d to %d bytes: %v; disabling file pre-extension", fd, newSize, err)
			w.preextend = false
			// Update w.fileSize assuming that all writes complete
			// successfully, as below.
			w.fileSize = w.off
		} else {
			w.fileSize = newSize
		}
	} else {
		// Update w.fileSize assuming that all writes complete successfully.
		// w.fileSize can be greater than w.off due to a previous fallocate.
		w.fileSize = max(w.fileSize, w.off)
	}
	for _, id := range w.pending {
		w.submit(id)
	}
	w.pending = w.pending[:0]

retry:
	numCompletions := 0
	aioCS, err := w.q.Wait(w.cs, minCompletions)
	enqueuedAny := false
	for _, aioC := range aioCS {
		id := int(aioC.ID)
		inflight := &w.inflight[id]
		switch {
		case aioC.Result < 0:
			cs = append(cs, Completion{
				ID:  id,
				N:   inflight.done,
				Err: aioC.Err(),
			})
			numCompletions++
		case aioC.Result == 0:
			cs = append(cs, Completion{
				ID:  id,
				N:   inflight.done,
				Err: io.ErrShortWrite,
			})
			numCompletions++
		default:
			n := uint64(aioC.Result)
			done := inflight.done + n
			if done == inflight.total {
				cs = append(cs, Completion{
					ID: id,
					N:  done,
				})
				numCompletions++
			} else {
				// Need to continue the write to get a full write or error.
				inflight.off += int64(n)
				inflight.done = done
				inflight.src = inflight.src.DropFirst(n)
				w.submit(id)
				enqueuedAny = true
			}
		}
	}
	if enqueuedAny {
		minCompletions = max(minCompletions-numCompletions, 0)
		goto retry
	}
	return cs, err
}

// Reserve implements AsyncWriter.Reserve.
func (w *FDWriter) Reserve(n uint64) {
	w.reserved = int64(n)
}

// Finalize implements AsyncWriter.Finalize.
func (w *FDWriter) Finalize() error {
	return nil
}
