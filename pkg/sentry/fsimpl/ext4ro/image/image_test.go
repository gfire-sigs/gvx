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
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// testImages names the test images. They cover 4 KiB blocks, 1 KiB blocks, and the features of an APEX payload.
var testImages = []string{"default4k", "android4k", "block1k"}

// multiGroupImage is 12 MiB with 1 KiB blocks, 48 groups of 256 blocks, and 64 inodes per
// group. Its 32-byte group descriptors fill two blocks.
const multiGroupImage = "multigroup1k"

// listedImages are the images that have a listing and a FIFO /pipe. The tests of the file
// system contents use them. The tests that need /many or /sparse.bin use testImages.
var listedImages = append(append([]string(nil), testImages...), multiGroupImage)

// testFifoType is S_IFIFO. The tests find the FIFO of an image by its mode.
const testFifoType = 0x1000

// testIndexFlag is EXT4_INDEX_FL, the flag of a directory with a hash index.
const testIndexFlag = 0x1000

// listEntry is one line of a listing that first-boot-evidence/ext4/make.sh wrote.
type listEntry struct {
	path  string
	typ   string
	mode  uint16
	uid   uint32
	gid   uint32
	size  uint64
	links uint16
	hash  string
}

// walkedEntry is one path that the walk of a tree found.
type walkedEntry struct {
	inode *Inode
	// hash is the SHA-256 of a regular file, the target of a symlink, or "-" for a directory.
	hash string
}

func loadGz(t *testing.T, file string) []byte {
	t.Helper()
	f, err := os.Open(filepath.Join("testdata", file))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
		t.Fatal(err)
	}
	data, err := io.ReadAll(gz)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func loadImage(t *testing.T, name string) []byte {
	t.Helper()
	return loadGz(t, name+".img.gz")
}

func openImage(t *testing.T, img []byte) *Image {
	t.Helper()
	m, err := Open(bytes.NewReader(img), int64(len(img)))
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	return m
}

func openNamed(t *testing.T, name string) *Image {
	t.Helper()
	return openImage(t, loadImage(t, name))
}

func loadListing(t *testing.T, name string) []listEntry {
	t.Helper()
	var out []listEntry
	for line := range strings.SplitSeq(string(loadGz(t, name+".list.gz")), "\n") {
		if line == "" {
			continue
		}
		f := strings.Split(line, "\t")
		if len(f) != 8 {
			t.Fatalf("listing line %q has %d fields, want 8", line, len(f))
		}
		mode, err := strconv.ParseUint(f[2], 8, 16)
		if err != nil {
			t.Fatalf("listing mode %q: %v", f[2], err)
		}
		uid, err := strconv.ParseUint(f[3], 10, 32)
		if err != nil {
			t.Fatalf("listing uid %q: %v", f[3], err)
		}
		gid, err := strconv.ParseUint(f[4], 10, 32)
		if err != nil {
			t.Fatalf("listing gid %q: %v", f[4], err)
		}
		size, err := strconv.ParseUint(f[5], 10, 64)
		if err != nil {
			t.Fatalf("listing size %q: %v", f[5], err)
		}
		links, err := strconv.ParseUint(f[6], 10, 16)
		if err != nil {
			t.Fatalf("listing links %q: %v", f[6], err)
		}
		out = append(out, listEntry{
			path:  f[0],
			typ:   f[1],
			mode:  uint16(mode),
			uid:   uint32(uid),
			gid:   uint32(gid),
			size:  size,
			links: uint16(links),
			hash:  f[7],
		})
	}
	return out
}

// typeName maps the file type bits of a mode to the words of debugfs.
func typeName(mode uint16) string {
	switch mode & modeTypeMask {
	case modeReg:
		return "regular"
	case modeDir:
		return "directory"
	case modeLnk:
		return "symlink"
	}
	return "other"
}

// hashFile reads a whole regular file and returns its SHA-256 as hex text.
// It returns an error instead of failing a test, so that goroutines can call it.
func hashFile(m *Image, in *Inode) (string, error) {
	h := sha256.New()
	buf := make([]byte, 4096)
	var off int64
	for {
		n, err := m.ReadAt(in, buf, off)
		h.Write(buf[:n])
		off += int64(n)
		if err == io.EOF {
			break
		}
		if err != nil {
			return "", err
		}
		if n == 0 {
			return "", fmt.Errorf("no progress at offset %d", off)
		}
	}
	if uint64(off) != in.Size {
		return "", fmt.Errorf("read %d bytes of a file of %d bytes", off, in.Size)
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// walkTree returns every path below the root, with its inode and its content hash.
func walkTree(t *testing.T, m *Image) map[string]walkedEntry {
	t.Helper()
	root, err := m.Inode(RootInode)
	if err != nil {
		t.Fatalf("Inode(RootInode): %v", err)
	}
	out := make(map[string]walkedEntry)
	walkDir(t, m, root, "", 0, out)
	return out
}

func walkDir(t *testing.T, m *Image, dir *Inode, prefix string, depth int, out map[string]walkedEntry) {
	t.Helper()
	if depth > 8 {
		t.Fatalf("directory nesting above 8 at %q", prefix)
	}
	ents, err := m.ReadDir(dir)
	if err != nil {
		t.Fatalf("ReadDir(%q): %v", prefix, err)
	}
	for _, d := range ents {
		p := prefix + "/" + d.Name
		in, err := m.Inode(d.Inode)
		if err != nil {
			t.Fatalf("Inode(%s): %v", p, err)
		}
		switch in.Mode & modeTypeMask {
		case modeDir:
			out[p] = walkedEntry{inode: in, hash: "-"}
			walkDir(t, m, in, p, depth+1, out)
		case modeLnk:
			target, err := m.Readlink(in)
			if err != nil {
				t.Fatalf("Readlink(%s): %v", p, err)
			}
			out[p] = walkedEntry{inode: in, hash: target}
		case modeReg:
			h, err := hashFile(m, in)
			if err != nil {
				t.Fatalf("hash of %s: %v", p, err)
			}
			out[p] = walkedEntry{inode: in, hash: h}
		default:
			out[p] = walkedEntry{inode: in, hash: "?"}
		}
	}
}

// lookupPath returns the inode of a path below the root.
func lookupPath(t *testing.T, m *Image, p string) *Inode {
	t.Helper()
	cur, err := m.Inode(RootInode)
	if err != nil {
		t.Fatalf("Inode(RootInode): %v", err)
	}
	for name := range strings.SplitSeq(strings.Trim(p, "/"), "/") {
		ents, err := m.ReadDir(cur)
		if err != nil {
			t.Fatalf("ReadDir before %q: %v", name, err)
		}
		found := false
		for _, d := range ents {
			if d.Name != name {
				continue
			}
			cur, err = m.Inode(d.Inode)
			if err != nil {
				t.Fatalf("Inode(%q): %v", name, err)
			}
			found = true
			break
		}
		if !found {
			t.Fatalf("%s: no entry %q", p, name)
		}
	}
	return cur
}

func TestImageWalkMatchesListing(t *testing.T) {
	for _, name := range listedImages {
		t.Run(name, func(t *testing.T) {
			m := openNamed(t, name)
			want := loadListing(t, name)
			got := walkTree(t, m)
			// The listing omits the FIFO /pipe. TestImageFifoPipe verifies it, so the walk
			// removes it here and requires it to be the only path that the listing lacks.
			var fifos []string
			for p, e := range got {
				if e.inode.Mode&modeTypeMask == testFifoType {
					fifos = append(fifos, p)
					delete(got, p)
				}
			}
			if len(fifos) != 1 || fifos[0] != "/pipe" {
				t.Fatalf("FIFOs %v, want [/pipe]", fifos)
			}
			if len(got) != len(want) {
				t.Fatalf("walked %d paths without the FIFO, listing has %d", len(got), len(want))
			}
			for _, w := range want {
				g, ok := got[w.path]
				if !ok {
					t.Errorf("%s: not found by the walk", w.path)
					continue
				}
				requireListedEntry(t, g, w)
			}
		})
	}
}

// requireListedEntry verifies that the walked entry g equals the listing entry w.
func requireListedEntry(t *testing.T, g walkedEntry, w listEntry) {
	t.Helper()
	in := g.inode
	if tn := typeName(in.Mode); tn != w.typ {
		t.Errorf("%s: type %s, want %s", w.path, tn, w.typ)
	}
	if mode := in.Mode & 0o7777; mode != w.mode {
		t.Errorf("%s: mode %04o, want %04o", w.path, mode, w.mode)
	}
	if in.UID != w.uid || in.GID != w.gid {
		t.Errorf("%s: owner %d:%d, want %d:%d", w.path, in.UID, in.GID, w.uid, w.gid)
	}
	if in.Size != w.size {
		t.Errorf("%s: size %d, want %d", w.path, in.Size, w.size)
	}
	if in.Links != w.links {
		t.Errorf("%s: links %d, want %d", w.path, in.Links, w.links)
	}
	if g.hash != w.hash {
		t.Errorf("%s: hash %s, want %s", w.path, g.hash, w.hash)
	}
}

// helloTimes holds the expected times of /hello.txt in seconds since the epoch.
//
// The values come from od of the inode bytes of each image (inode 13, the extra words
// of all three times are 0, so the nanoseconds are 0) and from first-boot-evidence/ext4/make.sh.
// make.sh sets atime and mtime with touch -d @1600000000. mke2fs sets ctime from
// SOURCE_DATE_EPOCH=1700000000. default4k keeps the touched atime. android4k and block1k
// have atime 1700000000.
var helloTimes = map[string]struct{ atime, mtime, ctime int64 }{
	"default4k": {atime: 1600000000, mtime: 1600000000, ctime: 1700000000},
	"android4k": {atime: 1700000000, mtime: 1600000000, ctime: 1700000000},
	"block1k":   {atime: 1700000000, mtime: 1600000000, ctime: 1700000000},
	// multigroup1k was read with od: hello.txt is inode 13, and its extra words are zero.
	multiGroupImage: {atime: 1600000000, mtime: 1600000000, ctime: 1700000000},
}

func TestImageHelloTimes(t *testing.T) {
	for _, name := range listedImages {
		t.Run(name, func(t *testing.T) {
			m := openNamed(t, name)
			in := lookupPath(t, m, "/hello.txt")
			want, ok := helloTimes[name]
			if !ok {
				t.Fatalf("no expected times for %s", name)
			}
			if got := in.Atime.Unix(); got != want.atime {
				t.Errorf("atime %d, want %d", got, want.atime)
			}
			if got := in.Mtime.Unix(); got != want.mtime {
				t.Errorf("mtime %d, want %d", got, want.mtime)
			}
			if got := in.Ctime.Unix(); got != want.ctime {
				t.Errorf("ctime %d, want %d", got, want.ctime)
			}
			for field, ts := range map[string]time.Time{"atime": in.Atime, "mtime": in.Mtime, "ctime": in.Ctime} {
				if ns := ts.Nanosecond(); ns != 0 {
					t.Errorf("%s nanoseconds %d, want 0", field, ns)
				}
			}
		})
	}
}

func TestImageFifoPipe(t *testing.T) {
	for _, name := range testImages {
		t.Run(name, func(t *testing.T) {
			m := openNamed(t, name)
			in := lookupPath(t, m, "/pipe")
			if got := in.Mode & modeTypeMask; got != testFifoType {
				t.Errorf("type %#x, want FIFO %#x", got, testFifoType)
			}
			if got := in.Mode & 0o7777; got != 0o644 {
				t.Errorf("mode %04o, want 0644", got)
			}
			if _, err := m.ReadAt(in, make([]byte, 16), 0); err == nil {
				t.Errorf("ReadAt on a FIFO returned no error")
			}
		})
	}
}

func TestImageHashIndexDirectory(t *testing.T) {
	for _, name := range testImages {
		t.Run(name, func(t *testing.T) {
			m := openNamed(t, name)
			many := lookupPath(t, m, "/many")
			if name != "android4k" && many.flags&testIndexFlag == 0 {
				t.Errorf("/many has no hash index flag, flags %#x", many.flags)
			}
			ents, err := m.ReadDir(many)
			if err != nil {
				t.Fatalf("ReadDir(/many): %v", err)
			}
			if len(ents) != 600 {
				t.Fatalf("/many has %d entries, want 600", len(ents))
			}
			seen := make(map[string]bool, len(ents))
			for _, d := range ents {
				seen[d.Name] = true
			}
			for i := range 600 {
				if name := fmt.Sprintf("a-long-file-name-for-the-hash-index-%d", i); !seen[name] {
					t.Errorf("/many has no entry %q", name)
				}
			}
		})
	}
}

func TestImageSparseFileHolesReadZero(t *testing.T) {
	for _, name := range testImages {
		t.Run(name, func(t *testing.T) {
			m := openNamed(t, name)
			in := lookupPath(t, m, "/sparse.bin")
			if in.Size != 300000 {
				t.Fatalf("size %d, want 300000", in.Size)
			}
			if depth := in.block[6]; depth != 1 || in.block[7] != 0 {
				t.Errorf("root extent header depth %d, want 1", depth)
			}
			for _, rd := range []struct {
				name string
				off  int64
				n    int
				err  error
				// data is the content that the read returns. A read at the end has none.
				data string
			}{
				{name: "ReadAt(0)", off: 0, n: 8, data: "block 00"},
				{name: "ReadAt(5 blocks)", off: 5 * 4096, n: 8, data: "block 01"},
				{name: "ReadAt across the end", off: 299996, n: 4, err: io.EOF},
				{name: "ReadAt at the size", off: 300000, n: 0, err: io.EOF},
			} {
				buf := make([]byte, 8)
				n, err := m.ReadAt(in, buf, rd.off)
				if n != rd.n || err != rd.err || (rd.data != "" && string(buf) != rd.data) {
					t.Errorf("%s = %d, %v, %q; want %d, %v, %q", rd.name, n, err, buf, rd.n, rd.err, rd.data)
				}
			}
			hole := make([]byte, 4096)
			if n, err := m.ReadAt(in, hole, 4096); n != 4096 || err != nil {
				t.Errorf("ReadAt(hole) = %d, %v; want 4096, nil", n, err)
			}
			if i := bytes.IndexFunc(hole, func(b rune) bool { return b != 0 }); i >= 0 {
				t.Errorf("hole byte %d = %#x, want 0", i, hole[i])
			}
		})
	}
}

func TestImageSymlinks(t *testing.T) {
	for _, name := range testImages {
		t.Run(name, func(t *testing.T) {
			m := openNamed(t, name)
			short := lookupPath(t, m, "/short.lnk")
			if got, err := m.Readlink(short); err != nil || got != "hello.txt" {
				t.Errorf("Readlink(short) = %q, %v; want hello.txt", got, err)
			}
			if short.flags&0x80000 != 0 {
				t.Errorf("short symlink has the extents flag, want a fast symlink")
			}
			long := lookupPath(t, m, "/long.lnk")
			want := "/" + strings.Repeat("x", 150) + "/target"
			if got, err := m.Readlink(long); err != nil || got != want {
				t.Errorf("Readlink(long) = %q, %v; want %q", got, err, want)
			}
		})
	}
}

func TestImageConcurrentReads(t *testing.T) {
	m := openNamed(t, "default4k")
	got := walkTree(t, m)
	var paths []string
	for p, e := range got {
		if e.inode.Mode&modeTypeMask == modeReg {
			paths = append(paths, p)
		}
	}
	sort.Strings(paths)
	if len(paths) == 0 {
		t.Fatal("the walk found no regular file")
	}
	var wg sync.WaitGroup
	for g := range 8 {
		wg.Go(func() {
			for k, p := range paths {
				if k%8 != g {
					continue
				}
				in, err := m.Inode(got[p].inode.Number)
				if err != nil {
					t.Errorf("Inode(%s): %v", p, err)
					continue
				}
				h, err := hashFile(m, in)
				if err != nil {
					t.Errorf("hash of %s: %v", p, err)
					continue
				}
				if h != got[p].hash {
					t.Errorf("%s: concurrent hash %s, want %s", p, h, got[p].hash)
				}
			}
		})
	}
	wg.Wait()
}
