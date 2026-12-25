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

package ext4ro

import (
	"bytes"
	"encoding/binary"
	"strings"
	"testing"
	"time"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/fspath"
	"z.gfire.dev/gvx/pkg/sentry/fsimpl/ext4ro/image"
	"z.gfire.dev/gvx/pkg/sentry/fsimpl/kernfs"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
)

// exImageNames lists the test images of the image package.
var exImageNames = []string{"default4k", "android4k", "block1k", "multigroup1k"}

// exDefaultLimits returns the limits of a mount in production.
func exDefaultLimits() treeLimits {
	return defaultTreeLimits()
}

// exOpenImage opens data with the image package.
func exOpenImage(t *testing.T, data []byte) *image.Image {
	t.Helper()
	img, err := image.Open(&exBacking{data: data}, int64(len(data)))
	if err != nil {
		t.Fatalf("image.Open: %v", err)
	}
	return img
}

// exImageNode returns the inode of path in data, as the image package reads it.
func exImageNode(t *testing.T, img *image.Image, path string) *image.Inode {
	t.Helper()
	cur, err := img.Inode(image.RootInode)
	if err != nil {
		t.Fatalf("root inode: %v", err)
	}
	for part := range strings.SplitSeq(strings.Trim(path, "/"), "/") {
		if part == "" {
			continue
		}
		ents, err := img.ReadDir(cur)
		if err != nil {
			t.Fatalf("ReadDir before %s: %v", part, err)
		}
		found := false
		for _, e := range ents {
			if e.Name == part {
				cur, err = img.Inode(e.Inode)
				if err != nil {
					t.Fatalf("Inode of %s: %v", part, err)
				}
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("%s: no entry %q", path, part)
		}
	}
	return cur
}

// exPatchDirent returns a copy of data in which the directory record of name
// names inode ino. The record has an 8-byte header, and the name follows it. The
// test fails unless exactly one occurrence of name has a record header that fits
// the name and names a non-zero inode. The other occurrences are file data.
func exPatchDirent(t *testing.T, data []byte, name string, ino uint32) []byte {
	t.Helper()
	var recs []int
	for at := 0; ; {
		i := bytes.Index(data[at:], []byte(name))
		if i < 0 {
			break
		}
		at += i
		rec := at - 8
		if rec >= 0 && int(data[rec+6]) == len(name) && int(binary.LittleEndian.Uint16(data[rec+4:])) >= 8+len(name) &&
			binary.LittleEndian.Uint32(data[rec:]) != 0 {
			recs = append(recs, rec)
		}
		at++
	}
	if len(recs) != 1 {
		t.Fatalf("name %q has %d directory records in the image, want 1", name, len(recs))
	}
	out := bytes.Clone(data)
	binary.LittleEndian.PutUint32(out[recs[0]:], ino)
	return out
}

// requireListingTree verifies that the walk of a mount equals the listing of an image.
func requireListingTree(t *testing.T, got map[string]exWalked, want map[string]exListEntry) {
	t.Helper()
	if len(got) != len(want) {
		t.Fatalf("walk has %d paths, listing has %d", len(got), len(want))
	}
	for path, w := range want {
		g, ok := got[path]
		if !ok {
			t.Fatalf("%s: missing from the walk", path)
		}
		if g.typ != w.typ {
			t.Errorf("%s: type %s, want %s", path, g.typ, w.typ)
		}
		if g.perm != w.perm {
			t.Errorf("%s: mode %04o, want %04o", path, g.perm, w.perm)
		}
		if g.uid != w.uid || g.gid != w.gid {
			t.Errorf("%s: owner %d:%d, want %d:%d", path, g.uid, g.gid, w.uid, w.gid)
		}
		if g.size != w.size {
			t.Errorf("%s: size %d, want %d", path, g.size, w.size)
		}
		if g.links != w.links {
			t.Errorf("%s: links %d, want %d", path, g.links, w.links)
		}
		if w.typ == "regular" && g.sum != w.sum {
			t.Errorf("%s: sha256 %s, want %s", path, g.sum, w.sum)
		}
		if w.typ == "symlink" && g.target != w.target {
			t.Errorf("%s: target %q, want %q", path, g.target, w.target)
		}
	}
}

// requireImageTree verifies that the tree of the mount m equals the listing of the image name.
func requireImageTree(t *testing.T, m *exMount, name string) {
	t.Helper()
	got := m.walkTree(t)
	// The listing has no special files, so the walk has the FIFO of the image alone.
	pipe, ok := got["/pipe"]
	if !ok || pipe.typ != "fifo" {
		t.Fatalf("/pipe: got %+v, want a FIFO", pipe)
	}
	delete(got, "/pipe")
	requireListingTree(t, got, exLoadListing(t, name))
}

// TestExt4roTreeMatchesListing walks each test image through the VFS and
// compares the result with the listing of the image. The FIFO /pipe is not in
// the listing, so the walk must report it as the only extra path.
func TestExt4roTreeMatchesListing(t *testing.T) {
	for _, name := range exImageNames {
		t.Run(name, func(t *testing.T) {
			f := newExFixture(t)
			data := exLoadImage(t, name)
			requireImageTree(t, f.mount(t, &exBacking{data: data}), name)
		})
	}
}

// TestExt4roStatAndStatfs verifies the metadata that stat and statfs report. The
// values come from the image, and the times of /hello.txt are the ones that
// each image holds.
func TestExt4roStatAndStatfs(t *testing.T) {
	f := newExFixture(t)
	for _, name := range exImageNames {
		t.Run(name, func(t *testing.T) {
			data := exLoadImage(t, name)
			img := exOpenImage(t, data)
			m := f.mount(t, &exBacking{data: data})

			st, err := f.vfsObj.StatAt(f.sctx, f.creds, m.pop("/hello.txt"), &vfs.StatOptions{Mask: linux.STATX_BASIC_STATS})
			if err != nil {
				t.Fatalf("StatAt: %v", err)
			}
			requireStatOfNode(t, st, img, exImageNode(t, img, "/hello.txt"))
			if st.Size != 11 || st.Nlink != 2 {
				t.Errorf("size %d links %d, want 11 and 2", st.Size, st.Nlink)
			}
			if st.Mtime.Sec != 1600000000 || st.Ctime.Sec != 1700000000 {
				t.Errorf("mtime %d ctime %d, want 1600000000 and 1700000000", st.Mtime.Sec, st.Ctime.Sec)
			}
			wantAtime := int64(1700000000)
			if name == "default4k" {
				wantAtime = 1600000000
			}
			if name != "multigroup1k" && st.Atime.Sec != wantAtime {
				t.Errorf("atime %d, want %d", st.Atime.Sec, wantAtime)
			}

			sfs, err := f.vfsObj.StatFSAt(f.sctx, f.creds, m.pop("/hello.txt"))
			if err != nil {
				t.Fatalf("StatFSAt: %v", err)
			}
			requireStatfsOfImage(t, sfs, img)
		})
	}
}

// requireStatOfNode verifies that st reports the number, the blocks, and the times of node,
// and the block size of img.
func requireStatOfNode(t *testing.T, st linux.Statx, img *image.Image, node *image.Inode) {
	t.Helper()
	if st.Ino != uint64(node.Number) {
		t.Errorf("ino %d, want %d", st.Ino, node.Number)
	}
	if st.Blksize != img.BlockSize() {
		t.Errorf("blksize %d, want %d", st.Blksize, img.BlockSize())
	}
	if st.Blocks != node.Blocks {
		t.Errorf("blocks %d, want %d", st.Blocks, node.Blocks)
	}
	if st.Mtime.Sec != node.Mtime.Unix() || st.Atime.Sec != node.Atime.Unix() || st.Ctime.Sec != node.Ctime.Unix() {
		t.Errorf("times a=%d m=%d c=%d, want a=%d m=%d c=%d", st.Atime.Sec, st.Mtime.Sec, st.Ctime.Sec,
			node.Atime.Unix(), node.Mtime.Unix(), node.Ctime.Unix())
	}
}

// requireStatfsOfImage verifies that sfs reports the ext4 magic, the block size, and the
// counts of img. The free counts are zero.
func requireStatfsOfImage(t *testing.T, sfs linux.Statfs, img *image.Image) {
	t.Helper()
	if sfs.Type != linux.EXT_SUPER_MAGIC {
		t.Errorf("statfs type %#x, want %#x", sfs.Type, linux.EXT_SUPER_MAGIC)
	}
	if sfs.BlockSize != int64(img.BlockSize()) {
		t.Errorf("statfs block size %d, want %d", sfs.BlockSize, img.BlockSize())
	}
	if sfs.Blocks != img.Blocks() || sfs.BlocksFree != 0 {
		t.Errorf("statfs blocks %d free %d, want %d and 0", sfs.Blocks, sfs.BlocksFree, img.Blocks())
	}
	if sfs.Files != uint64(img.Inodes()) || sfs.FilesFree != 0 {
		t.Errorf("statfs files %d free %d, want %d and 0", sfs.Files, sfs.FilesFree, img.Inodes())
	}
}

// TestExt4roMountReleasesBackingOnce verifies that the release of the last
// reference of the mount releases the backing exactly once.
func TestExt4roMountReleasesBackingOnce(t *testing.T) {
	f := newExFixture(t)
	b := &exBacking{data: exLoadImage(t, "default4k")}
	fs, root, err := NewFilesystem(f.sctx, f.vfsObj, f.creds, exFsType{}, b)
	if err != nil {
		t.Fatalf("NewFilesystem: %v", err)
	}
	mnt := f.vfsObj.NewDisconnectedMount(fs, root, &vfs.MountOptions{})
	fs.DecRef(f.sctx)
	root.DecRef(f.sctx)
	if got := b.releases.Load(); got != 0 {
		t.Fatalf("releases before the unmount: %d, want 0", got)
	}
	mnt.DecRef(f.sctx)
	if got := b.releases.Load(); got != 1 {
		t.Fatalf("releases after the unmount: %d, want 1", got)
	}
}

// TestExt4roFailedMountReleasesBackingOnce verifies that a mount that fails
// releases the backing exactly once, and that it fails with EUCLEAN.
func TestExt4roFailedMountReleasesBackingOnce(t *testing.T) {
	f := newExFixture(t)
	data := exLoadImage(t, "default4k")
	dirNo := exImageNode(t, exOpenImage(t, data), "/dir").Number
	cases := []struct {
		name string
		data []byte
		lim  treeLimits
		want error
	}{
		{name: "not an image", data: make([]byte, 1<<20), lim: exDefaultLimits(), want: linuxerr.EUCLEAN},
		{name: "directory reached twice", data: exPatchDirent(t, data, "hello.txt", dirNo), lim: exDefaultLimits(), want: linuxerr.EUCLEAN},
		{name: "too deep", data: data, lim: treeLimits{maxInodes: maxInodes, maxDepth: 1, maxEntries: maxEntries}, want: linuxerr.EUCLEAN},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			b := &exBacking{data: tc.data}
			_, _, err := newFilesystem(f.sctx, f.vfsObj, exFsType{}, b, tc.lim)
			if err != tc.want {
				t.Fatalf("newFilesystem: %v, want %v", err, tc.want)
			}
			if got := b.releases.Load(); got != 1 {
				t.Fatalf("releases: %d, want 1", got)
			}
		})
	}
}

// TestExt4roDirReachedTwiceIsEUCLEAN makes /hello.txt name the directory /dir.
// The directory /dir is then reached twice, so the mount fails with EUCLEAN.
func TestExt4roDirReachedTwiceIsEUCLEAN(t *testing.T) {
	f := newExFixture(t)
	data := exLoadImage(t, "default4k")
	dirNo := exImageNode(t, exOpenImage(t, data), "/dir").Number
	patched := exPatchDirent(t, data, "hello.txt", dirNo)

	img := exOpenImage(t, patched)
	ents, err := img.ReadDir(exImageNode(t, img, "/"))
	if err != nil {
		t.Fatalf("ReadDir of the patched root: %v", err)
	}
	var seen bool
	for _, e := range ents {
		if e.Name == "hello.txt" {
			seen = e.Inode == dirNo
		}
	}
	if !seen {
		t.Fatalf("the patch does not make hello.txt name inode %d", dirNo)
	}

	b := &exBacking{data: patched}
	if _, _, err := NewFilesystem(f.sctx, f.vfsObj, f.creds, exFsType{}, b); err != linuxerr.EUCLEAN {
		t.Fatalf("NewFilesystem: %v, want EUCLEAN", err)
	}
}

// TestExt4roDepthLimit tests the depth limit. The directory /dir/sub is at
// depth 2, so a limit of 1 fails and a limit of 2 mounts the image.
func TestExt4roDepthLimit(t *testing.T) {
	f := newExFixture(t)
	data := exLoadImage(t, "default4k")

	b := &exBacking{data: data}
	if _, _, err := newFilesystem(f.sctx, f.vfsObj, exFsType{}, b, treeLimits{maxInodes: maxInodes, maxDepth: 1, maxEntries: maxEntries}); err != linuxerr.EUCLEAN {
		t.Fatalf("depth limit 1: %v, want EUCLEAN", err)
	}
	m := f.mountLimits(t, &exBacking{data: data}, treeLimits{maxInodes: maxInodes, maxDepth: 2, maxEntries: maxEntries})
	fd, err := m.open("/dir/sub", linux.O_RDONLY|linux.O_DIRECTORY)
	if err != nil {
		t.Fatalf("open /dir/sub with depth limit 2: %v", err)
	}
	fd.DecRef(f.sctx)
}

// TestExt4roInodeLimit tests the inode limit. The mount succeeds with the
// number of inodes that it reaches, and it fails with one inode fewer.
func TestExt4roInodeLimit(t *testing.T) {
	f := newExFixture(t)
	data := exLoadImage(t, "default4k")
	walked := f.mount(t, &exBacking{data: data}).walkTree(t)
	inos := map[uint64]bool{image.RootInode: true}
	for _, w := range walked {
		inos[w.ino] = true
	}
	n := len(inos)

	f.mountLimits(t, &exBacking{data: data}, treeLimits{maxInodes: n, maxDepth: maxDepth, maxEntries: maxEntries})
	b := &exBacking{data: data}
	if _, _, err := newFilesystem(f.sctx, f.vfsObj, exFsType{}, b, treeLimits{maxInodes: n - 1, maxDepth: maxDepth, maxEntries: maxEntries}); err != linuxerr.EUCLEAN {
		t.Fatalf("inode limit %d: %v, want EUCLEAN", n-1, err)
	}
	if got := b.releases.Load(); got != 1 {
		t.Fatalf("releases: %d, want 1", got)
	}
}

// TestExt4roUnusedModeIsEUCLEAN makes /hello.txt name an unused inode. Its mode
// has no file type, so the mount fails with EUCLEAN.
func TestExt4roUnusedModeIsEUCLEAN(t *testing.T) {
	f := newExFixture(t)
	data := exLoadImage(t, "default4k")
	img := exOpenImage(t, data)
	var unused uint32
	for n := uint32(image.RootInode + 1); n <= img.Inodes(); n++ {
		ino, err := img.Inode(n)
		if err != nil {
			continue
		}
		// 0xF000 is S_IFMT. A mode with no file type bits has no file type.
		if ino.Mode&0xF000 == 0 {
			unused = n
			break
		}
	}
	if unused == 0 {
		t.Fatal("the image has no inode without a file type")
	}
	patched := exPatchDirent(t, data, "hello.txt", unused)
	if _, _, err := NewFilesystem(f.sctx, f.vfsObj, f.creds, exFsType{}, &exBacking{data: patched}); err != linuxerr.EUCLEAN {
		t.Fatalf("NewFilesystem with inode %d: %v, want EUCLEAN", unused, err)
	}
}

// TestExt4roHardLinkSharesObject verifies that /hello.txt and /dir/hard.txt use
// one inode object, and that the object holds one reference for each name.
func TestExt4roHardLinkSharesObject(t *testing.T) {
	f := newExFixture(t)
	data := exLoadImage(t, "default4k")
	img := exOpenImage(t, data)
	nodes, err := scanTree(img, exDefaultLimits())
	if err != nil {
		t.Fatalf("scanTree: %v", err)
	}
	fs := &filesystem{img: img, devMinor: 1}
	root := fs.buildTree(f.sctx, nodes)
	defer root.DecRef(f.sctx)

	helloNo := exImageNode(t, img, "/hello.txt").Number
	if got := nodes[helloNo].names; got != 2 {
		t.Fatalf("names of /hello.txt: %d, want 2", got)
	}
	obj, ok := nodes[helloNo].obj.(*regularFile)
	if !ok {
		t.Fatalf("object of /hello.txt is %T, want *regularFile", nodes[helloNo].obj)
	}
	if got := obj.n.Load(); got != 2 {
		t.Fatalf("references of the shared object: %d, want 2", got)
	}

	hello, err := root.Lookup(f.sctx, "hello.txt")
	if err != nil {
		t.Fatalf("Lookup hello.txt: %v", err)
	}
	defer hello.DecRef(f.sctx)
	dirNode, err := root.Lookup(f.sctx, "dir")
	if err != nil {
		t.Fatalf("Lookup dir: %v", err)
	}
	defer dirNode.DecRef(f.sctx)
	hard, err := dirNode.(*dirInode).Lookup(f.sctx, "hard.txt")
	if err != nil {
		t.Fatalf("Lookup hard.txt: %v", err)
	}
	defer hard.DecRef(f.sctx)
	if hello != obj || hard != obj {
		t.Fatalf("the names reach %p and %p, want the object %p", hello, hard, obj)
	}
}

// TestExt4roSpecialFileOpenIsENXIO verifies that a FIFO, a character device, a
// block device, and a socket do not open. Each open gives ENXIO, for read and write
// requests alike. The image has one FIFO, so the test sets its mode to each type.
func TestExt4roSpecialFileOpenIsENXIO(t *testing.T) {
	f := newExFixture(t)
	data := exLoadImage(t, "default4k")
	pipeNo := exImageNode(t, exOpenImage(t, data), "/pipe").Number
	modes := []struct {
		name string
		mode uint16
	}{
		{"fifo", 0x1000 | 0o644},
		{"chardev", 0x2000 | 0o644},
		{"blockdev", 0x6000 | 0o644},
		{"socket", 0xC000 | 0o644},
	}
	flagSets := []struct {
		name  string
		flags uint32
	}{
		{"read", linux.O_RDONLY},
		{"write", linux.O_WRONLY},
		{"read-write", linux.O_RDWR},
		{"truncate", linux.O_RDONLY | linux.O_TRUNC},
	}
	for _, md := range modes {
		t.Run(md.name, func(t *testing.T) {
			patched, off := exInodeBytes(t, data, pipeNo)
			binary.LittleEndian.PutUint16(patched[off:], md.mode)
			m := f.mount(t, &exBacking{data: patched})
			st, err := f.vfsObj.StatAt(f.sctx, f.creds, m.pop("/pipe"), &vfs.StatOptions{Mask: linux.STATX_BASIC_STATS})
			if err != nil {
				t.Fatalf("StatAt /pipe: %v", err)
			}
			if got := st.Mode & 0xF000; got != md.mode&0xF000 {
				t.Fatalf("mode type %#o, want %#o", got, md.mode&0xF000)
			}
			for _, fs := range flagSets {
				if _, err := m.open("/pipe", fs.flags); err != linuxerr.ENXIO {
					t.Errorf("%s open: %v, want ENXIO", fs.name, err)
				}
			}
		})
	}
}

// TestExt4roWritesGiveEROFS verifies that each change of the tree fails with EROFS.
// The calls run as the root user, so the permission rules allow the calls.
func TestExt4roWritesGiveEROFS(t *testing.T) {
	f := newExFixture(t)
	m := f.mount(t, &exBacking{data: exLoadImage(t, "default4k")})
	ctx, creds := f.sctx, f.creds
	open := func(path string, flags uint32) error {
		fd, err := f.vfsObj.OpenAt(ctx, creds, m.pop(path), &vfs.OpenOptions{Flags: flags, Mode: 0o644})
		if fd != nil {
			fd.DecRef(ctx)
		}
		return err
	}
	calls := []struct {
		name string
		call func() error
	}{
		{"mkdir", func() error {
			return f.vfsObj.MkdirAt(ctx, creds, m.pop("/newdir"), &vfs.MkdirOptions{Mode: 0o755})
		}},
		{"create", func() error { return open("/new.txt", linux.O_CREAT|linux.O_WRONLY) }},
		{"link", func() error {
			return f.vfsObj.LinkAt(ctx, creds, m.pop("/hello.txt"), m.pop("/hello2.txt"))
		}},
		{"symlink", func() error {
			return f.vfsObj.SymlinkAt(ctx, creds, m.pop("/newlink"), "target")
		}},
		{"mknod", func() error {
			return f.vfsObj.MknodAt(ctx, creds, m.pop("/newfifo"), &vfs.MknodOptions{Mode: linux.ModeNamedPipe | 0o644})
		}},
		{"unlink", func() error { return f.vfsObj.UnlinkAt(ctx, creds, m.pop("/hello.txt")) }},
		{"rmdir", func() error { return f.vfsObj.RmdirAt(ctx, creds, m.pop("/empty")) }},
		{"rename", func() error {
			return f.vfsObj.RenameAt(ctx, creds, m.pop("/hello.txt"), m.pop("/moved.txt"), &vfs.RenameOptions{})
		}},
		{"setattr", func() error {
			return f.vfsObj.SetStatAt(ctx, creds, m.pop("/hello.txt"), &vfs.SetStatOptions{
				Stat: linux.Statx{Mask: linux.STATX_MODE, Mode: 0o600},
			})
		}},
		{"open for write", func() error { return open("/hello.txt", linux.O_WRONLY) }},
		{"open read-write", func() error { return open("/hello.txt", linux.O_RDWR) }},
		{"open with O_TRUNC", func() error { return open("/hello.txt", linux.O_RDONLY|linux.O_TRUNC) }},
		{"setxattr", func() error {
			return f.vfsObj.SetXattrAt(ctx, creds, m.pop("/hello.txt"), &vfs.SetXattrOptions{Name: "user.test", Value: "v"})
		}},
		{"removexattr", func() error {
			return f.vfsObj.RemoveXattrAt(ctx, creds, m.pop("/hello.txt"), "user.test")
		}},
	}
	for _, c := range calls {
		if err := c.call(); err != linuxerr.EROFS {
			t.Errorf("%s: %v, want EROFS", c.name, err)
		}
	}
	// O_NOFOLLOW makes the open reach the symbolic link itself. Linux gives ELOOP
	// for that open (open(2)), also on a read-only file system.
	if err := open("/long.lnk", linux.O_WRONLY|linux.O_NOFOLLOW); err != linuxerr.ELOOP {
		t.Errorf("open symlink for write: %v, want ELOOP", err)
	}
}

// TestExt4roXattrs verifies that no file has an extended attribute. A read gives
// ENODATA, and a list is empty.
func TestExt4roXattrs(t *testing.T) {
	f := newExFixture(t)
	m := f.mount(t, &exBacking{data: exLoadImage(t, "default4k")})
	_, err := f.vfsObj.GetXattrAt(f.sctx, f.creds, m.pop("/hello.txt"), &vfs.GetXattrOptions{Name: "user.test", Size: 64})
	if err != linuxerr.ENODATA {
		t.Fatalf("getxattr: %v, want ENODATA", err)
	}
	names, err := f.vfsObj.ListXattrAt(f.sctx, f.creds, m.pop("/hello.txt"), 0)
	if err != nil || len(names) != 0 {
		t.Fatalf("listxattr: %v %v, want no names", names, err)
	}
}

// exInodeBytes returns a copy of data and the byte offset of the raw inode n in
// the copy. The offset comes from the superblock and the group descriptor of the
// group of n. The test fails unless the mode at the offset is the mode that the
// image package reads.
func exInodeBytes(t *testing.T, data []byte, n uint32) ([]byte, int) {
	t.Helper()
	const sb = 1024
	u16 := func(off int) uint64 { return uint64(binary.LittleEndian.Uint16(data[off:])) }
	u32 := func(off int) uint64 { return uint64(binary.LittleEndian.Uint32(data[off:])) }
	bs := uint64(1024) << u32(sb+24)
	first := u32(sb + 20)
	ipg := u32(sb + 40)
	isize := u16(sb + 88)
	is64 := u32(sb+96)&0x80 != 0
	descSize := uint64(32)
	if is64 {
		descSize = u16(sb + 254)
	}
	desc := int((first+1)*bs + uint64(n-1)/ipg*descSize)
	table := u32(desc + 8)
	if is64 {
		table |= u32(desc+40) << 32
	}
	off := int(table*bs + uint64(n-1)%ipg*isize)
	ino, err := exOpenImage(t, data).Inode(n)
	if err != nil {
		t.Fatalf("Inode %d: %v", n, err)
	}
	if got := binary.LittleEndian.Uint16(data[off:]); got != ino.Mode {
		t.Fatalf("inode %d: mode at offset %d is %#o, the image package reads %#o", n, off, got, ino.Mode)
	}
	return bytes.Clone(data), off
}

// TestExt4roRootNotDirectoryIsEUCLEAN makes the root inode a regular file. The
// mount fails with EUCLEAN, and it releases the backing once.
func TestExt4roRootNotDirectoryIsEUCLEAN(t *testing.T) {
	f := newExFixture(t)
	patched, off := exInodeBytes(t, exLoadImage(t, "default4k"), image.RootInode)
	binary.LittleEndian.PutUint16(patched[off:], 0x8000|0o644)
	b := &exBacking{data: patched}
	if _, _, err := NewFilesystem(f.sctx, f.vfsObj, f.creds, exFsType{}, b); err != linuxerr.EUCLEAN {
		t.Fatalf("NewFilesystem with a regular root: %v, want EUCLEAN", err)
	}
	if got := b.releases.Load(); got != 1 {
		t.Fatalf("releases: %d, want 1", got)
	}
}

// exTryIncRef calls TryIncRef on another goroutine. A broken retry loop then fails
// the test at the timeout, instead of hanging the test binary.
func exTryIncRef(t *testing.T, r *inodeRefs) bool {
	t.Helper()
	done := make(chan bool, 1)
	go func() { done <- r.TryIncRef() }()
	select {
	case ok := <-done:
		return ok
	case <-time.After(5 * time.Second):
		t.Fatal("TryIncRef does not return")
		return false
	}
}

// TestExt4roInodeRefsTryIncRef verifies the reference count of an inode. TryIncRef
// takes a reference while the count is positive, and it fails at zero. A decrement
// below zero panics.
func TestExt4roInodeRefsTryIncRef(t *testing.T) {
	var r inodeRefs
	r.init()
	if !exTryIncRef(t, &r) {
		t.Fatal("TryIncRef of a live inode failed")
	}
	if got := r.n.Load(); got != 2 {
		t.Fatalf("references after TryIncRef: %d, want 2", got)
	}
	if r.decRef() {
		t.Fatal("decRef with one reference left reports zero")
	}
	if !r.decRef() {
		t.Fatal("decRef of the last reference does not report zero")
	}
	if exTryIncRef(t, &r) {
		t.Fatal("TryIncRef of a dead inode succeeded")
	}
	if got := r.n.Load(); got != 0 {
		t.Fatalf("references after a failed TryIncRef: %d, want 0", got)
	}
	panicked := func() (p bool) {
		defer func() { p = recover() != nil }()
		r.decRef()
		return false
	}()
	if !panicked {
		t.Fatal("decRef below zero does not panic")
	}
}

// TestExt4roLastReferenceReleasesFileAndMemory verifies that the release of the mount
// destroys the tree and the memory file of a mapped file. The test closes the
// descriptor before the release. The file has two names, so its count reaches zero
// only after both directories are destroyed.
func TestExt4roLastReferenceReleasesFileAndMemory(t *testing.T) {
	f := newExFixture(t)
	b := &exBacking{data: exLoadImage(t, "default4k")}
	fs, root, err := NewFilesystem(f.sctx, f.vfsObj, f.creds, exFsType{}, b)
	if err != nil {
		t.Fatalf("NewFilesystem: %v", err)
	}
	mnt := f.vfsObj.NewDisconnectedMount(fs, root, &vfs.MountOptions{})
	vd := vfs.MakeVirtualDentry(mnt, root)
	fs.DecRef(f.sctx)
	root.DecRef(f.sctx)

	fd, err := f.vfsObj.OpenAt(f.sctx, f.creds, &vfs.PathOperation{Root: vd, Start: vd, Path: fspath.Parse("/hello.txt")}, &vfs.OpenOptions{Flags: linux.O_RDONLY})
	if err != nil {
		t.Fatalf("open /hello.txt: %v", err)
	}
	exMapOnce(t, f, fd, exPageRound(11))
	inode := fd.Impl().(*regularFileFD).inode
	inode.memMu.Lock()
	mem := inode.mem
	inode.memMu.Unlock()
	if mem == nil {
		t.Fatal("the load left no memory file")
	}
	if got := mem.ReadRefs(); got != 1 {
		t.Fatalf("memory file references before the release: %d, want 1", got)
	}
	// The file keeps its names and its dentry, so a dropped extra reference
	// must not release the memory file.
	inode.IncRef()
	inode.DecRef(f.sctx)
	if got := mem.ReadRefs(); got != 1 {
		t.Fatalf("memory file references while the file has names: %d, want 1", got)
	}
	fd.DecRef(f.sctx)
	mnt.DecRef(f.sctx)

	if got := b.releases.Load(); got != 1 {
		t.Fatalf("backing releases: %d, want 1", got)
	}
	if got := inode.n.Load(); got != 0 {
		t.Fatalf("references of the file after the release: %d, want 0", got)
	}
	if got := mem.ReadRefs(); got != 0 {
		t.Fatalf("memory file references after the release: %d, want 0", got)
	}
}

// TestExt4roDirectoryAndSymlinkOpen verifies two opens. A write open of a directory
// gives EISDIR: kernfs rejects every write access to a directory before the file
// system runs. A read open of a symbolic link with O_NOFOLLOW gives ELOOP.
func TestExt4roDirectoryAndSymlinkOpen(t *testing.T) {
	f := newExFixture(t)
	m := f.mount(t, &exBacking{data: exLoadImage(t, "default4k")})
	if _, err := m.open("/dir", linux.O_WRONLY); err != linuxerr.EISDIR {
		t.Errorf("write open of a directory: %v, want EISDIR", err)
	}
	if _, err := m.open("/long.lnk", linux.O_RDONLY|linux.O_NOFOLLOW); err != linuxerr.ELOOP {
		t.Errorf("read open of a symlink with O_NOFOLLOW: %v, want ELOOP", err)
	}
}

// TestExt4roUnsupportedInodeIsEINVAL sets the inline data flag, which the image
// package does not read, on the root inode and then on /hello.txt. The mount fails
// with EINVAL in both cases, and it releases the backing once.
func TestExt4roUnsupportedInodeIsEINVAL(t *testing.T) {
	f := newExFixture(t)
	data := exLoadImage(t, "default4k")
	helloNo := exImageNode(t, exOpenImage(t, data), "/hello.txt").Number
	const inlineData = 0x10000000
	for _, tc := range []struct {
		name string
		n    uint32
	}{
		{"root", image.RootInode},
		{"file", helloNo},
	} {
		t.Run(tc.name, func(t *testing.T) {
			patched, off := exInodeBytes(t, data, tc.n)
			flags := binary.LittleEndian.Uint32(patched[off+32:])
			binary.LittleEndian.PutUint32(patched[off+32:], flags|inlineData)
			b := &exBacking{data: patched}
			if _, _, err := NewFilesystem(f.sctx, f.vfsObj, f.creds, exFsType{}, b); err != linuxerr.EINVAL {
				t.Fatalf("NewFilesystem: %v, want EINVAL", err)
			}
			if got := b.releases.Load(); got != 1 {
				t.Fatalf("releases: %d, want 1", got)
			}
		})
	}
}

// TestExt4roDirectorySizeNotBlockMultipleIsEUCLEAN gives /dir a size of 4097
// bytes. ReadDir rejects a size that is not a multiple of the block size, so the
// mount fails with EUCLEAN and releases the backing once.
func TestExt4roDirectorySizeNotBlockMultipleIsEUCLEAN(t *testing.T) {
	f := newExFixture(t)
	data := exLoadImage(t, "default4k")
	dirNo := exImageNode(t, exOpenImage(t, data), "/dir").Number
	patched, off := exInodeBytes(t, data, dirNo)
	binary.LittleEndian.PutUint32(patched[off+4:], 4097)
	b := &exBacking{data: patched}
	if _, _, err := NewFilesystem(f.sctx, f.vfsObj, f.creds, exFsType{}, b); err != linuxerr.EUCLEAN {
		t.Fatalf("NewFilesystem: %v, want EUCLEAN", err)
	}
	if got := b.releases.Load(); got != 1 {
		t.Fatalf("releases: %d, want 1", got)
	}
}

// TestExt4roSymlinkZeroByteIsEUCLEAN puts a zero byte into the inline target of
// /short.lnk. The target is "hello.txt" in the image. The mount fails with EUCLEAN.
func TestExt4roSymlinkZeroByteIsEUCLEAN(t *testing.T) {
	f := newExFixture(t)
	data := exLoadImage(t, "default4k")
	img := exOpenImage(t, data)
	shortNo := exImageNode(t, img, "/short.lnk").Number
	ino, err := img.Inode(shortNo)
	if err != nil {
		t.Fatalf("Inode: %v", err)
	}
	if target, err := img.Readlink(ino); err != nil || target != "hello.txt" {
		t.Fatalf("image target %q %v, want hello.txt", target, err)
	}
	patched, off := exInodeBytes(t, data, shortNo)
	// The inline target starts at byte 40 of the inode, in i_block.
	patched[off+40] = 0
	b := &exBacking{data: patched}
	if _, _, err := NewFilesystem(f.sctx, f.vfsObj, f.creds, exFsType{}, b); err != linuxerr.EUCLEAN {
		t.Fatalf("NewFilesystem: %v, want EUCLEAN", err)
	}
	if got := b.releases.Load(); got != 1 {
		t.Fatalf("releases: %d, want 1", got)
	}
}

// TestExt4roReadlinkBackingErrorIsEIO makes the backing fail the read of the
// target of /long.lnk, which is stored in extents. The readlink gives EIO.
func TestExt4roReadlinkBackingErrorIsEIO(t *testing.T) {
	f := newExFixture(t)
	b := &exBacking{data: exLoadImage(t, "default4k")}
	m := f.mount(t, b)
	b.failNext.Store(true)
	if target, err := f.vfsObj.ReadlinkAt(f.sctx, f.creds, m.pop("/long.lnk")); err != linuxerr.EIO {
		t.Fatalf("ReadlinkAt: %q %v, want EIO", target, err)
	}
}

// exRefCount returns the reference count of a kernfs inode of the tree. It returns -1
// for an inode type that the tree does not have.
func exRefCount(in kernfs.Inode) int64 {
	switch x := in.(type) {
	case *dirInode:
		return x.n.Load()
	case *regularFile:
		return x.n.Load()
	case *symlink:
		return x.n.Load()
	case *special:
		return x.n.Load()
	}
	return -1
}

// TestExt4roDefaultTreeLimits checks the limits that a mount uses: 200000 inodes, 64
// levels of directories, and 400000 directory entries.
func TestExt4roDefaultTreeLimits(t *testing.T) {
	want := treeLimits{maxInodes: 200000, maxDepth: 64, maxEntries: 400000}
	if got := defaultTreeLimits(); got != want {
		t.Fatalf("default limits %+v, want %+v", got, want)
	}
}

// TestExt4roEntryLimit checks the limit on the directory entries of a mount. The mount
// counts each name, so a hard link counts once for each of its names. The walk of
// default4k lists each name once, so the walk gives the number that the mount must accept.
func TestExt4roEntryLimit(t *testing.T) {
	f := newExFixture(t)
	data := exLoadImage(t, "default4k")
	names := len(f.mount(t, &exBacking{data: data}).walkTree(t))
	lim := defaultTreeLimits()
	lim.maxEntries = names
	f.mountLimits(t, &exBacking{data: data}, lim)

	b := &exBacking{data: data}
	lim.maxEntries = names - 1
	if _, _, err := newFilesystem(f.sctx, f.vfsObj, exFsType{}, b, lim); err != linuxerr.EUCLEAN {
		t.Fatalf("entry limit %d: %v, want EUCLEAN", names-1, err)
	}
	if got := b.releases.Load(); got != 1 {
		t.Fatalf("releases: %d, want 1", got)
	}
}

// TestExt4roBuildDropsEntryLists checks that the mount keeps no entry list of the scan.
// The directories keep their entries as children, and the scan lists are dropped.
func TestExt4roBuildDropsEntryLists(t *testing.T) {
	f := newExFixture(t)
	img := exOpenImage(t, exLoadImage(t, "default4k"))
	nodes, err := scanTree(img, defaultTreeLimits())
	if err != nil {
		t.Fatalf("scanTree: %v", err)
	}
	fs := &filesystem{img: img, devMinor: 1}
	root := fs.buildTree(f.sctx, nodes)
	defer root.DecRef(f.sctx)
	for n, nd := range nodes {
		if nd.entries != nil {
			t.Fatalf("inode %d keeps %d entries of the scan", n, len(nd.entries))
		}
	}
}

// TestExt4roReleaseDestroysEveryInodeOnce walks default4k through the VFS, which takes
// references on the dentries, and collects every inode of the tree. After the release
// of the mount, each inode has no reference, and each directory has no child.
func TestExt4roReleaseDestroysEveryInodeOnce(t *testing.T) {
	f := newExFixture(t)
	b := &exBacking{data: exLoadImage(t, "default4k")}
	fs, root, err := NewFilesystem(f.sctx, f.vfsObj, f.creds, exFsType{}, b)
	if err != nil {
		t.Fatalf("NewFilesystem: %v", err)
	}
	mnt := f.vfsObj.NewDisconnectedMount(fs, root, &vfs.MountOptions{})
	vd := vfs.MakeVirtualDentry(mnt, root)
	rootDir := root.Impl().(*kernfs.Dentry).Inode().(*dirInode)
	fs.DecRef(f.sctx)
	root.DecRef(f.sctx)
	m := &exMount{f: f, mnt: mnt, root: vd}
	m.walkTree(t)

	seen := make(map[kernfs.Inode]bool)
	var dirs []*dirInode
	var inodes []kernfs.Inode
	var collect func(d *dirInode)
	collect = func(d *dirInode) {
		seen[d] = true
		dirs = append(dirs, d)
		inodes = append(inodes, d)
		d.ForEachChild(func(_ string, child kernfs.Inode) {
			if seen[child] {
				return
			}
			if cd, ok := child.(*dirInode); ok {
				collect(cd)
				return
			}
			seen[child] = true
			inodes = append(inodes, child)
		})
	}
	collect(rootDir)
	if len(inodes) < 600 {
		t.Fatalf("the tree has %d inodes, want at least 600", len(inodes))
	}

	mnt.DecRef(f.sctx)
	if got := b.releases.Load(); got != 1 {
		t.Fatalf("backing releases: %d, want 1", got)
	}
	for _, in := range inodes {
		if n := exRefCount(in); n != 0 {
			t.Errorf("%T: %d references after the release, want 0", in, n)
		}
	}
	for _, d := range dirs {
		children := 0
		d.ForEachChild(func(string, kernfs.Inode) { children++ })
		if children != 0 {
			t.Errorf("directory keeps %d children after the release", children)
		}
	}
}
