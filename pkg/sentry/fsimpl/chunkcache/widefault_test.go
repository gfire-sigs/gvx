package chunkcache

import (
	"errors"
	"testing"

	"z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/safemem"
	"z.gfire.dev/gvx/pkg/sentry/memmap"
)

var testPage = uint64(hostarch.PageSize)

// wideCache returns a cache with WideFaults over a file of size bytes.
func wideCache(t *testing.T, mem ChunkMemory, size uint64) (*Cache, *fileBackend) {
	t.Helper()
	b := &fileBackend{mem: mem, size: size}
	c := &Cache{WideFaults: true}
	c.Init(b)
	c.Chunks = make(map[uint64]*Chunk)
	t.Cleanup(func() {
		c.MapsMu.Lock()
		c.DataMu.Lock()
		c.DropLocked()
		c.DataMu.Unlock()
		c.MapsMu.Unlock()
	})
	return c, b
}

// fault translates the page at off and checks the result against the rules of
// memmap.Mappable.
func fault(t *testing.T, c *Cache, off, optionalEnd uint64, at hostarch.AccessType) []memmap.Translation {
	t.Helper()
	required := memmap.MappableRange{Start: off, End: off + testPage}
	optional := memmap.MappableRange{Start: 0, End: optionalEnd}
	ts, err := c.Translate(context.Background(), required, optional, at)
	if cerr := memmap.CheckTranslateResult(required, optional, at, ts, err); cerr != nil {
		t.Fatalf("fault at %#x: %v", off, cerr)
	}
	if err != nil {
		t.Fatalf("fault at %#x: %v", off, err)
	}
	return ts
}

func dirtyChunks(c *Cache) int {
	n := 0
	for _, ch := range c.Chunks {
		if ch.Dirty {
			n++
		}
	}
	return n
}

// forEachMemory runs fn with chunks on the Go heap and in a memory file.
func forEachMemory(t *testing.T, fn func(t *testing.T, mem ChunkMemory)) {
	t.Run("heap", func(t *testing.T) { fn(t, nil) })
	t.Run("memfile", func(t *testing.T) { fn(t, &memoryFileChunks{MemoryFile: newMemoryFile(t)}) })
}

func TestWideFaultLoadsAheadOfReadsInOrder(t *testing.T) {
	forEachMemory(t, func(t *testing.T, mem ChunkMemory) {
		const size = 64 * ChunkSize
		c, _ := wideCache(t, mem, size)
		const ahead = WideFault / ChunkSize
		for _, tc := range []struct {
			off       uint64
			chunks    int
			start, to uint64
		}{
			{3*ChunkSize + ChunkSize/2, 1, 3, 4},      // nothing is loaded before it
			{4 * ChunkSize, 1 + ahead, 3, 4 + ahead},  // the chunk before it is loaded
			{4*ChunkSize + testPage, 1 + ahead, 3, 8}, // already loaded
			{30 * ChunkSize, 2 + ahead, 30, 31},       // far from the others
		} {
			ts := fault(t, c, tc.off, size, hostarch.Read)
			if len(c.Chunks) != tc.chunks {
				t.Errorf("%d chunks are loaded after the fault at %#x, want %d", len(c.Chunks), tc.off, tc.chunks)
			}
			want := memmap.MappableRange{Start: tc.start * ChunkSize, End: tc.to * ChunkSize}
			if len(ts) != 1 || ts[0].Source != want {
				t.Errorf("the fault at %#x mapped %v, want one range %v", tc.off, ts, want)
			}
		}
	})
}

func TestWideFaultMapsLoadedNeighbors(t *testing.T) {
	const size = 64 * ChunkSize
	c, _ := wideCache(t, nil, size)
	for off := uint64(0); off < size; off += ChunkSize {
		fault(t, c, off, off+ChunkSize, hostarch.Read)
	}
	const off = 40 * ChunkSize
	ts := fault(t, c, off, size, hostarch.Read)
	want := memmap.MappableRange{Start: off - WideFault, End: min(size, off+testPage+WideFault)}
	if got := ts[0].Source; got != want {
		t.Errorf("mapped %v, want %v", got, want)
	}
}

// TestWideFaultOverScatteredChunks loads chunks in descending order, so that
// adjacent chunks of the file are not adjacent in the memory file.
func TestWideFaultOverScatteredChunks(t *testing.T) {
	mem := &memoryFileChunks{MemoryFile: newMemoryFile(t)}
	const size = 8 * ChunkSize
	c, _ := wideCache(t, mem, size)
	for idx := 7; idx >= 0; idx-- {
		off := uint64(idx) * ChunkSize
		fault(t, c, off, off+ChunkSize, hostarch.Read)
	}
	required := memmap.MappableRange{Start: 2*ChunkSize - testPage, End: 4*ChunkSize + testPage}
	optional := memmap.MappableRange{Start: 0, End: size}
	ts, err := c.Translate(context.Background(), required, optional, hostarch.Read)
	if err != nil {
		t.Fatalf("Translate: %v", err)
	}
	if err := memmap.CheckTranslateResult(required, optional, hostarch.Read, ts, err); err != nil {
		t.Error(err)
	}
	for _, tr := range ts {
		bs, err := tr.File.MapInternal(tr.FileRange(), hostarch.Read)
		if err != nil {
			t.Fatalf("MapInternal: %v", err)
		}
		buf := make([]byte, tr.Source.Length())
		if _, err := safemem.CopySeq(safemem.BlockSeqOf(safemem.BlockFromSafeSlice(buf)), bs); err != nil {
			t.Fatalf("CopySeq: %v", err)
		}
		for i := uint64(0); i < uint64(len(buf)); i += testPage {
			if got, want := buf[i], byte((tr.Source.Start+i)/ChunkSize+1); got != want {
				t.Errorf("byte at %#x = %d, want %d", tr.Source.Start+i, got, want)
			}
		}
	}
}

func TestWideWriteFaultDirtiesOnlyItsChunk(t *testing.T) {
	forEachMemory(t, func(t *testing.T, mem ChunkMemory) {
		const size = 16 * ChunkSize
		c, _ := wideCache(t, mem, size)
		for i, off := range []uint64{5 * ChunkSize, 6 * ChunkSize} {
			if i == 1 { // the page was mapped for reading first
				fault(t, c, off, size, hostarch.Read)
			}
			ts := fault(t, c, off, size, hostarch.ReadWrite)
			if got, want := dirtyChunks(c), i+1; got != want {
				t.Errorf("%d dirty chunks after %d write faults, want %d", got, i+1, want)
			}
			want := memmap.MappableRange{Start: 5 * ChunkSize, End: off + ChunkSize}
			if len(ts) != 1 || ts[0].Source != want {
				t.Errorf("translations = %v, want one of %v", ts, want)
			}
		}
	})
}

// failingBackend fails to read from the chunk at index bad on.
type failingBackend struct {
	fileBackend
	bad uint64
}

func (b *failingBackend) ReadChunkAtLocked(dst []byte, off int64) error {
	if uint64(off)>>ChunkShift >= b.bad {
		return errors.New("bad chunk")
	}
	return b.fileBackend.ReadChunkAtLocked(dst, off)
}

func TestWideFaultIgnoresFailedReadahead(t *testing.T) {
	const size = 8 * ChunkSize
	c, b := wideCache(t, nil, size)
	c.Init(&failingBackend{fileBackend: *b, bad: 2})
	fault(t, c, 0, size, hostarch.Read)
	ts := fault(t, c, ChunkSize, size, hostarch.Read)
	if want := (memmap.MappableRange{Start: 0, End: 2 * ChunkSize}); ts[0].Source != want {
		t.Errorf("mapped %v, want the readable part %v", ts[0].Source, want)
	}
	page := memmap.MappableRange{Start: 2 * ChunkSize, End: 2*ChunkSize + testPage}
	var be *memmap.BusError
	if ts, err := c.Translate(context.Background(), page, page, hostarch.Read); !errors.As(err, &be) {
		t.Errorf("Translate of an unreadable page = (%v, %v), want a bus error", ts, err)
	}
}
