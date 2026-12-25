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

package image

import (
	"bytes"
	"compress/gzip"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
)

// Limits of the walk.
const (
	// walkMaxInodes is the most inodes that one walk visits.
	walkMaxInodes = 2000
	// walkMaxDepth is the deepest level of a walk. The root directory is level 1.
	walkMaxDepth = 32
	// walkMaxRead is the number of bytes after which a walk stops to visit inodes. The
	// directory reads of a walk also stop at the size of the image, because ReadDir refuses
	// the reads past that size. A walk and a mount use the same rule.
	walkMaxRead = 256 << 20
	// walkEdge is the number of bytes that a walk reads at the start and at the end of a file.
	walkEdge = 4096
)

// Limits of one call of the parser.
const (
	// callMaxAlloc is the most bytes that one call allocates.
	callMaxAlloc = 32 << 20
	// callMaxReadAt is the most calls of ReadAt of the source that one call makes.
	callMaxReadAt = 100000
	// callBaseRead is the fixed part of the read limit of a call that has a request.
	callBaseRead = 16 << 20
	// callReadFactor multiplies the request in the read limit. The factor is the depth limit
	// of an extent tree plus one, because each data block can need one chain of node reads.
	callReadFactor = 6
	// callReadSlack is the last part of the read limit of a call that has a request.
	callReadSlack = 1 << 20
	// openReadLimit is the most bytes that Open reads. It is the largest group descriptor
	// table of 64 MiB, plus callReadSlack.
	openReadLimit = 64<<20 + callReadSlack
	// violationsKept is the number of violation messages that a monitor keeps.
	violationsKept = 8
)

// callReadBudget returns the most bytes that one call with a request of request bytes reads.
func callReadBudget(request int64) int64 {
	return callBaseRead + callReadFactor*request + callReadSlack
}

var (
	// errOutside reports a read that starts or ends outside the source.
	errOutside = errors.New("read outside the source")
	// errOverBudget reports a read that passes the limit of the current call.
	errOverBudget = errors.New("call exceeded its read limit")
)

// countingSource serves an image of size bytes. The bytes that data holds come first. The
// bytes after data come from gen, or they are zero when gen is nil. A read that starts or ends
// outside the image sets outside and fails. A read that passes the limit of the current call
// sets overBudget and fails, so that the call ends at once. Its methods are safe for
// concurrent use.
type countingSource struct {
	data []byte
	size int64
	// gen computes block blk of the image into buf, which holds one block.
	gen func(blk int64, buf []byte)
	// genMu guards genBuf, which holds one generated block.
	genMu     sync.Mutex
	genBuf    []byte
	calls     atomic.Int64
	readBytes atomic.Int64
	// readsEnd and bytesEnd hold the counts at which the current call must stop.
	readsEnd   atomic.Int64
	bytesEnd   atomic.Int64
	outside    atomic.Bool
	overBudget atomic.Bool
}

// newCountingSource returns a source that serves the bytes of img and zeros after them.
func newCountingSource(img []byte) *countingSource {
	return newGeneratedSource(img, int64(len(img)), nil)
}

// newGeneratedSource returns a source of size bytes. Its first bytes are data, and the bytes
// after data come from gen.
func newGeneratedSource(data []byte, size int64, gen func(blk int64, buf []byte)) *countingSource {
	s := &countingSource{data: data, size: size, gen: gen, genBuf: make([]byte, bldBlockSize)}
	s.readsEnd.Store(math.MaxInt64)
	s.bytesEnd.Store(math.MaxInt64)
	return s
}

// beginCall gives the next call a limit of reads calls of ReadAt and bytes bytes.
func (s *countingSource) beginCall(reads, bytes int64) {
	s.readsEnd.Store(s.calls.Load() + reads)
	s.bytesEnd.Store(s.readBytes.Load() + bytes)
}

// ReadAt implements Source.
func (s *countingSource) ReadAt(p []byte, off int64) (int, error) {
	n := s.calls.Add(1)
	if off < 0 || off > s.size || int64(len(p)) > s.size-off {
		s.outside.Store(true)
		return 0, errOutside
	}
	if n > s.readsEnd.Load() || s.readBytes.Load()+int64(len(p)) > s.bytesEnd.Load() {
		s.overBudget.Store(true)
		return 0, errOverBudget
	}
	s.fill(p, off)
	s.readBytes.Add(int64(len(p)))
	return len(p), nil
}

// fill writes the bytes at off of the image to p.
func (s *countingSource) fill(p []byte, off int64) {
	n := 0
	if off < int64(len(s.data)) {
		n = copy(p, s.data[off:])
	}
	if s.gen != nil && n < len(p) {
		s.genMu.Lock()
		for n < len(p) {
			pos := off + int64(n)
			s.gen(pos/bldBlockSize, s.genBuf)
			n += copy(p[n:], s.genBuf[pos%bldBlockSize:])
		}
		s.genMu.Unlock()
	}
	clear(p[n:])
}

// callCost is the measured cost of one call of the parser.
type callCost struct {
	name    string
	request int64
	budget  int64
	alloc   uint64
	reads   int64
	bytes   int64
}

// callMonitor makes the calls of a walk and measures each one. It keeps the worst cost of each
// kind, the cost of the last call, and the first violations of the limits.
//
// The allocation of a call is the difference of runtime.MemStats.TotalAlloc. That counter
// counts the bytes that the whole process allocates, so the goroutines of other tests add to
// it. A test that uses a callMonitor must not call t.Parallel.
type callMonitor struct {
	src        *countingSource
	calls      int
	last       callCost
	worstAlloc callCost
	worstReads callCost
	worstBytes callCost
	violations []string
	violated   int
}

// call makes one call of the parser that has a request of request bytes. Its read limit
// follows from the request.
func (c *callMonitor) call(name string, request int64, fn func() error) error {
	return c.run(name, request, callReadBudget(request), fn)
}

// open makes the call of Open. Open has no request, and its read limit is openReadLimit.
func (c *callMonitor) open(fn func() error) error {
	return c.run("Open", 0, openReadLimit, fn)
}

// run makes one call through fn and measures it. The error of fn is returned unchanged.
func (c *callMonitor) run(name string, request, budget int64, fn func() error) error {
	c.calls++
	c.src.beginCall(callMaxReadAt, budget)
	reads0, bytes0 := c.src.calls.Load(), c.src.readBytes.Load()
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	err := fn()
	runtime.ReadMemStats(&after)
	cost := callCost{
		name:    name,
		request: request,
		budget:  budget,
		alloc:   after.TotalAlloc - before.TotalAlloc,
		reads:   c.src.calls.Load() - reads0,
		bytes:   c.src.readBytes.Load() - bytes0,
	}
	c.record(cost, c.src.overBudget.Swap(false))
	return err
}

// record keeps the worst costs of a call, and it records each limit that the call breaks.
func (c *callMonitor) record(cost callCost, rejected bool) {
	c.last = cost
	if cost.alloc > c.worstAlloc.alloc {
		c.worstAlloc = cost
	}
	if cost.reads > c.worstReads.reads {
		c.worstReads = cost
	}
	if cost.bytes > c.worstBytes.bytes {
		c.worstBytes = cost
	}
	if cost.alloc > callMaxAlloc {
		c.violate("call %s allocated %d bytes, limit %d", cost.name, cost.alloc, callMaxAlloc)
	}
	if cost.reads > callMaxReadAt {
		c.violate("call %s made %d ReadAt calls, limit %d", cost.name, cost.reads, callMaxReadAt)
	}
	if cost.bytes > cost.budget {
		c.violate("call %s read %d bytes, limit %d for a request of %d bytes",
			cost.name, cost.bytes, cost.budget, cost.request)
	}
	if rejected {
		c.violate("call %s exceeded its read limit", cost.name)
	}
}

// violate records one violation of a limit.
func (c *callMonitor) violate(format string, args ...any) {
	c.violated++
	if len(c.violations) < violationsKept {
		c.violations = append(c.violations, fmt.Sprintf(format, args...))
	}
}

// summary describes the calls of the monitor and their worst costs.
func (c *callMonitor) summary() string {
	return fmt.Sprintf("%d calls; worst allocation %d bytes (%s); worst ReadAt count %d (%s); worst bytes read %d (%s, request %d, limit %d)",
		c.calls, c.worstAlloc.alloc, c.worstAlloc.name, c.worstReads.reads, c.worstReads.name,
		c.worstBytes.bytes, c.worstBytes.name, c.worstBytes.request, c.worstBytes.budget)
}

// assert fails the test for each violation of a limit that the monitor kept.
func (c *callMonitor) assert(t testing.TB) {
	t.Helper()
	for _, v := range c.violations {
		t.Error(v)
	}
	if c.violated > len(c.violations) {
		t.Errorf("%d more limit violations", c.violated-len(c.violations))
	}
}

// walkImage walks the tree of m from the root directory and makes each call through mon. The
// root directory is level 1. The walk visits at most walkMaxInodes inodes and descends at most
// walkMaxDepth levels. It stops without an error once the source has served walkMaxRead
// bytes. It reads each directory and each symbolic link, and the first and the last walkEdge
// bytes of each regular file. An error ends the visit of one inode. It returns the number of
// visited inodes.
func walkImage(mon *callMonitor, m *Image) int {
	visited := 0
	buf := make([]byte, walkEdge)
	var visit func(n uint32, level int)
	visit = func(n uint32, level int) {
		if visited >= walkMaxInodes || level > walkMaxDepth || mon.src.readBytes.Load() >= walkMaxRead {
			return
		}
		visited++
		var in *Inode
		err := mon.call("Inode", int64(m.inodeSize), func() (err error) {
			in, err = m.Inode(n)
			return err
		})
		if err != nil {
			return
		}
		switch in.Mode & modeTypeMask {
		case modeDir:
			var ents []Dirent
			err := mon.call("ReadDir", int64(in.Size), func() (err error) {
				ents, err = m.ReadDir(in)
				return err
			})
			if err != nil {
				return
			}
			for _, d := range ents {
				visit(d.Inode, level+1)
			}
		case modeLnk:
			mon.call("Readlink", int64(in.Size), func() error {
				_, err := m.Readlink(in)
				return err
			})
		case modeReg:
			mon.call("ReadAt", walkEdge, func() error {
				_, err := m.ReadAt(in, buf, 0)
				return err
			})
			if in.Size > walkEdge {
				off := min(in.Size-walkEdge, math.MaxInt64)
				mon.call("ReadAt", walkEdge, func() error {
					_, err := m.ReadAt(in, buf, int64(off))
					return err
				})
			}
		}
	}
	visit(RootInode, 1)
	return visited
}

// walkResult is the outcome of one open and one walk of an image.
type walkResult struct {
	src     *countingSource
	mon     *callMonitor
	visited int
	openErr error
}

// runWalk opens the image of src and walks it. Each call of the parser is measured. The walk
// does not run when Open fails.
func runWalk(src *countingSource) walkResult {
	mon := &callMonitor{src: src}
	var m *Image
	openErr := mon.open(func() (err error) {
		m, err = Open(src, src.size)
		return err
	})
	res := walkResult{src: src, mon: mon, openErr: openErr}
	if openErr == nil {
		res.visited = walkImage(mon, m)
	}
	return res
}

// assert fails the test when the source saw a read outside the image, or when a call broke a
// limit.
func (r walkResult) assert(t testing.TB) {
	t.Helper()
	if r.src.outside.Load() {
		t.Errorf("a read started or ended outside the source of %d bytes", r.src.size)
	}
	r.mon.assert(t)
}

// seedNames are the images of testdata that seed FuzzImage.
var seedNames = []string{"default4k", "android4k", "block1k", "multigroup1k"}

// seedCutBytes is the number of bytes that a cut seed keeps.
const seedCutBytes = 64 << 10

// seed is one input of FuzzImage, with a name for the log.
type seed struct {
	name string
	img  []byte
}

// gunzipTestdata returns the decompressed content of a file of testdata.
func gunzipTestdata(file string) ([]byte, error) {
	f, err := os.Open(filepath.Join("testdata", file))
	if err != nil {
		return nil, err
	}
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
		return nil, err
	}
	defer gz.Close()
	return io.ReadAll(gz)
}

// mustGunzip returns the content of a file of testdata. It fails the test on an error.
func mustGunzip(t testing.TB, file string) []byte {
	t.Helper()
	img, err := gunzipTestdata(file)
	if err != nil {
		t.Fatalf("read %s: %v", file, err)
	}
	return img
}

// patchCut returns a copy of cut, which holds the first bytes of a testdata image. The copy
// has a superblock that Open accepts for the cut. Its blocks_count names the blocks of the cut.
// If the cut then has more than one group, blocks_per_group names all blocks of the cut, so
// that the cut has one group. Its inodes_count is at most the inodes of that group.
func patchCut(cut []byte) []byte {
	img := append([]byte(nil), cut...)
	const sb = testSuperOff
	bs := 1024 << le32(img[sb+24:])
	blocks := uint32(len(img) / bs)
	putU32(img, sb+4, blocks)
	if le32(img[sb+96:])&0x80 != 0 {
		putU32(img, sb+336, 0)
	}
	first := le32(img[sb+20:])
	bpg := le32(img[sb+32:])
	ipg := le32(img[sb+40:])
	if (blocks-first-1)/bpg+1 > 1 {
		bpg = blocks
		putU32(img, sb+32, bpg)
	}
	if le32(img[sb:]) > ipg {
		putU32(img, sb, ipg)
	}
	return img
}

// seedImages returns the seeds of FuzzImage. They are the testdata images cut to seedCutBytes,
// the same cuts after patchCut, the full block1k, default4k, and android4k images, and the
// images that the builder of this file makes.
func seedImages(t testing.TB) []seed {
	t.Helper()
	var out []seed
	for _, name := range seedNames {
		full := mustGunzip(t, name+".img.gz")
		cut := full[:min(len(full), seedCutBytes)]
		out = append(out, seed{name + " cut", cut}, seed{name + " cut patched", patchCut(cut)})
	}
	out = append(
		out,
		seed{"block1k full", mustGunzip(t, "block1k.img.gz")},
		seed{"default4k full", mustGunzip(t, "default4k.img.gz")},
		seed{"android4k full", mustGunzip(t, "android4k.img.gz")},
	)
	return append(
		out,
		seed{"builder minimal", bldMinimal()},
		seed{"builder depth one", bldDepthOne()},
		seed{"builder two block dir", bldTwoBlockDir()},
	)
}

// FuzzImage opens the fuzzed bytes as an image and walks it. Each call of the parser stays
// within its limits.
func FuzzImage(f *testing.F) {
	for _, s := range seedImages(f) {
		f.Add(s.img)
	}
	f.Fuzz(func(t *testing.T, img []byte) {
		res := runWalk(newCountingSource(img))
		res.assert(t)
	})
}

// TestHostileSeedCosts walks each seed of FuzzImage. It logs whether Open passes, how many
// inodes the walk visits, and the worst cost of a call, so that go test -v shows each seed.
func TestHostileSeedCosts(t *testing.T) {
	for _, s := range seedImages(t) {
		res := runWalk(newCountingSource(s.img))
		t.Logf("%s: %d bytes, Open passes %t, walk visited %d inodes; %s",
			s.name, len(s.img), res.openErr == nil, res.visited, res.mon.summary())
		if res.openErr != nil {
			t.Logf("%s: Open error: %v", s.name, res.openErr)
		}
		res.assert(t)
	}
}

// Layout of the images of the builder. A block is 1 KiB. The image has one group of 8192
// blocks and 16 inodes of 128 bytes. Block 0 is the boot block, block 1 holds the superblock,
// block 2 holds the group descriptor, and blocks 5 and 6 hold the inode table. The root
// directory uses block 7 unless a builder says otherwise.
const (
	bldBlockSize  = 1024
	bldInodeSize  = 128
	bldDescBlock  = 2
	bldInodeTable = 5
	bldRootBlock  = 7
	bldExtentMax  = 84
	bldModeDir    = 0x41ED
	bldModeReg    = 0x81A4
	bldModeLnk    = 0xA1FF
	bldFlagExts   = 0x80000
	bldFtypeReg   = 1
	bldFtypeDir   = 2
	bldFtypeLnk   = 7
	bldMagic      = 0xF30A
)

// bldRec is one directory record of the builder.
type bldRec struct {
	ino   uint32
	name  string
	ftype uint8
}

// bldImage is an image under construction.
type bldImage struct {
	img []byte
}

// newBldImage returns an image of blocks blocks. It holds the superblock and the group
// descriptor, and it has no inode and no data.
func newBldImage(blocks int) *bldImage {
	img := make([]byte, blocks*bldBlockSize)
	const sb = testSuperOff
	putU32(img, sb+0, 16)
	putU32(img, sb+4, uint32(blocks))
	putU32(img, sb+20, 1)
	putU32(img, sb+24, 0)
	putU32(img, sb+32, 8192)
	putU32(img, sb+40, 16)
	putU16(img, sb+56, 0xEF53)
	putU32(img, sb+76, 1)
	putU32(img, sb+84, 11)
	putU16(img, sb+88, bldInodeSize)
	putU32(img, sb+96, 0x0002|0x0040)
	putU32(img, bldDescBlock*bldBlockSize+8, bldInodeTable)
	return &bldImage{img: img}
}

// setInode writes inode n. The first 60 bytes of block are the i_block of the inode.
func (b *bldImage) setInode(n uint32, mode uint16, size uint64, flags uint32, links uint16, block []byte) {
	off := bldInodeTable*bldBlockSize + int(n-1)*bldInodeSize
	putU16(b.img, off, mode)
	putU16(b.img, off+26, links)
	putU32(b.img, off+4, uint32(size))
	putU32(b.img, off+108, uint32(size>>32))
	putU32(b.img, off+32, flags)
	copy(b.img[off+40:off+100], block)
}

// setBlock writes data at block blk.
func (b *bldImage) setBlock(blk int, data []byte) {
	copy(b.img[blk*bldBlockSize:], data)
}

// dirBlock returns one block of directory records. The last record ends at the end of the
// block. Each other record is as long as its name needs, with a multiple of four bytes.
func dirBlock(recs ...bldRec) []byte {
	blk := make([]byte, bldBlockSize)
	off := 0
	for k, r := range recs {
		n := (8 + len(r.name) + 3) &^ 3
		if k == len(recs)-1 {
			n = bldBlockSize - off
		}
		putU32(blk, off, r.ino)
		putU16(blk, off+4, uint16(n))
		blk[off+6] = byte(len(r.name))
		blk[off+7] = r.ftype
		copy(blk[off+8:], r.name)
		off += n
	}
	return blk
}

// extentLeaf returns a leaf entry. The entry maps n blocks from logical block lb to the
// physical block phys.
func extentLeaf(lb uint32, n uint16, phys uint64) []byte {
	e := make([]byte, 12)
	binary.LittleEndian.PutUint32(e[0:], lb)
	binary.LittleEndian.PutUint16(e[4:], n)
	binary.LittleEndian.PutUint16(e[6:], uint16(phys>>32))
	binary.LittleEndian.PutUint32(e[8:], uint32(phys))
	return e
}

// extentIndex returns an index entry. The entry starts at logical block lb and names the
// node at block child.
func extentIndex(lb uint32, child uint64) []byte {
	e := make([]byte, 12)
	binary.LittleEndian.PutUint32(e[0:], lb)
	binary.LittleEndian.PutUint32(e[4:], uint32(child))
	binary.LittleEndian.PutUint16(e[8:], uint16(child>>32))
	return e
}

// extentNode returns an extent node of depth with room for maxEntries entries.
func extentNode(depth, maxEntries uint16, entries ...[]byte) []byte {
	var hdr [12]byte
	binary.LittleEndian.PutUint16(hdr[0:], bldMagic)
	binary.LittleEndian.PutUint16(hdr[2:], uint16(len(entries)))
	binary.LittleEndian.PutUint16(hdr[4:], maxEntries)
	binary.LittleEndian.PutUint16(hdr[6:], depth)
	return append(hdr[:], bytes.Join(entries, nil)...)
}

// inodeRoot returns the 60 bytes of i_block that hold node.
func inodeRoot(node []byte) []byte {
	block := make([]byte, 60)
	copy(block, node)
	return block
}

// bldMinimal returns the smallest image of the builder. It is 8 KiB long, and its root
// directory holds "." and "..".
func bldMinimal() []byte {
	b := newBldImage(8)
	b.setBlock(bldRootBlock, dirBlock(
		bldRec{RootInode, ".", bldFtypeDir},
		bldRec{RootInode, "..", bldFtypeDir},
	))
	b.setInode(RootInode, bldModeDir, bldBlockSize, bldFlagExts, 2,
		inodeRoot(extentNode(0, 4, extentLeaf(0, 1, bldRootBlock))))
	return b.img
}

// bldDepthOne returns an image whose root directory has an extent tree of depth 1. The tree
// has one index entry, which names the leaf at block 8. The image also holds a regular file
// and a symbolic link.
func bldDepthOne() []byte {
	b := newBldImage(16)
	b.setBlock(bldRootBlock, dirBlock(
		bldRec{RootInode, ".", bldFtypeDir},
		bldRec{RootInode, "..", bldFtypeDir},
		bldRec{12, "f", bldFtypeReg},
		bldRec{13, "l", bldFtypeLnk},
	))
	b.setBlock(8, extentNode(0, bldExtentMax, extentLeaf(0, 1, bldRootBlock)))
	b.setInode(RootInode, bldModeDir, bldBlockSize, bldFlagExts, 3,
		inodeRoot(extentNode(1, 4, extentIndex(0, 8))))
	b.setBlock(9, bytes.Repeat([]byte("abcd"), 450))
	b.setInode(12, bldModeReg, 1800, bldFlagExts, 1,
		inodeRoot(extentNode(0, 4, extentLeaf(0, 2, 9))))
	b.setInode(13, bldModeLnk, 1, 0, 1, []byte("f"))
	return b.img
}

// bldTwoBlockDir returns an image whose root directory is two blocks long. The second block
// of the root holds a symbolic link and an empty file. The image also holds a subdirectory.
func bldTwoBlockDir() []byte {
	b := newBldImage(16)
	b.setBlock(bldRootBlock, dirBlock(
		bldRec{RootInode, ".", bldFtypeDir},
		bldRec{RootInode, "..", bldFtypeDir},
		bldRec{12, "a", bldFtypeDir},
	))
	b.setBlock(8, dirBlock(
		bldRec{13, "b", bldFtypeLnk},
		bldRec{14, "e", bldFtypeReg},
	))
	b.setBlock(9, dirBlock(
		bldRec{12, ".", bldFtypeDir},
		bldRec{RootInode, "..", bldFtypeDir},
	))
	b.setInode(RootInode, bldModeDir, 2*bldBlockSize, bldFlagExts, 3,
		inodeRoot(extentNode(0, 4, extentLeaf(0, 2, bldRootBlock))))
	b.setInode(12, bldModeDir, bldBlockSize, bldFlagExts, 2,
		inodeRoot(extentNode(0, 4, extentLeaf(0, 1, 9))))
	b.setInode(13, bldModeLnk, 3, 0, 1, []byte("a/x"))
	b.setInode(14, bldModeReg, 0, bldFlagExts, 1, inodeRoot(extentNode(0, 4)))
	return b.img
}
