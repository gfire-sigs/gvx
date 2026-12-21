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

// Package ext4ro provides a read-only file system on an ext4 image. The mount
// reads the tree of the image once. It reads the content of a file on demand,
// and it loads the content of a memory mapping once.
package ext4ro

import (
	"errors"
	"fmt"
	"time"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/atomicbitops"
	"z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/log"
	"z.gfire.dev/gvx/pkg/sentry/fsimpl/ext4ro/image"
	"z.gfire.dev/gvx/pkg/sentry/fsimpl/kernfs"
	"z.gfire.dev/gvx/pkg/sentry/kernel/auth"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
)

const (
	// maxInodes is the largest number of inodes that a mount accepts.
	maxInodes = 200000

	// maxDepth is the deepest level of a directory tree. The root is at level 0.
	maxDepth = 64

	// maxEntries is the largest number of directory entries of a mount. Each name
	// counts, so a hard link counts once for each of its names.
	maxEntries = 400000

	// defaultMaxCachedDentries is the size of the dentry cache of a mount.
	defaultMaxCachedDentries = uint64(1000)
)

// treeLimits bounds the tree that a mount builds.
type treeLimits struct {
	// maxInodes is the largest number of inodes, the root included.
	maxInodes int
	// maxDepth is the deepest level of a directory.
	maxDepth int
	// maxEntries is the largest number of directory entries.
	maxEntries int
}

// defaultTreeLimits returns the limits that a mount uses.
func defaultTreeLimits() treeLimits {
	return treeLimits{maxInodes: maxInodes, maxDepth: maxDepth, maxEntries: maxEntries}
}

// Backing is the byte source of a mounted image.
type Backing interface {
	image.Source

	// Size returns the size of the image in bytes.
	Size() int64

	// Release drops the backing. The mount calls Release exactly once. It does so when the
	// file system releases its last reference, or when the mount fails.
	Release(ctx context.Context)
}

// NewFilesystem mounts the image in b. It reads the whole tree of the image.
// NewFilesystem owns b, also on an error. The caller owns the references of the
// returned file system and root dentry.
func NewFilesystem(ctx context.Context, vfsObj *vfs.VirtualFilesystem, _ *auth.Credentials, fsType vfs.FilesystemType, b Backing) (*vfs.Filesystem, *vfs.Dentry, error) {
	return newFilesystem(ctx, vfsObj, fsType, b, defaultTreeLimits())
}

// newFilesystem mounts the image in b with the limits lim. It owns b. On an
// error it releases b, and it releases nothing else.
func newFilesystem(ctx context.Context, vfsObj *vfs.VirtualFilesystem, fsType vfs.FilesystemType, b Backing, lim treeLimits) (*vfs.Filesystem, *vfs.Dentry, error) {
	img, err := image.Open(b, b.Size())
	if err != nil {
		b.Release(ctx)
		return nil, nil, mountError(err)
	}
	nodes, err := scanTree(img, lim)
	if err != nil {
		b.Release(ctx)
		return nil, nil, err
	}
	devMinor, err := vfsObj.GetAnonBlockDevMinor()
	// Unreachable in tests: GetAnonBlockDevMinor fails only when every anonymous minor is in use.
	if err != nil {
		b.Release(ctx)
		return nil, nil, err
	}
	fs := &filesystem{backing: b, img: img, devMinor: devMinor}
	if sb, ok := b.(sourcedBacking); ok {
		fs.source = sb.Source()
	}
	root := fs.buildTree(ctx, nodes)
	fs.VFSFilesystem().Init(vfsObj, fsType, fs)
	fs.MaxCachedDentries = defaultMaxCachedDentries
	var rootD kernfs.Dentry
	rootD.InitRoot(&fs.Filesystem, root)
	return fs.VFSFilesystem(), rootD.VFSDentry(), nil
}

// node is one inode that a mount reaches.
type node struct {
	// ino is the inode of the image.
	ino *image.Inode
	// depth is the level of a directory. The root is at level 0.
	depth int
	// names counts the directory entries that name the inode.
	names uint32
	// entries holds the entries of a directory.
	entries []image.Dirent
	// obj is the kernfs inode that buildTree creates.
	obj kernfs.Inode
}

// scanTree reads every directory that the root reaches. It returns the inodes
// by their numbers. It reads each directory once, and it returns EUCLEAN for a
// directory that the tree names twice. It returns EUCLEAN when the tree exceeds a
// limit of lim.
func scanTree(img *image.Image, lim treeLimits) (map[uint32]*node, error) {
	root, err := img.Inode(image.RootInode)
	if err != nil {
		return nil, mountError(err)
	}
	if fileType(root) != linux.ModeDirectory {
		return nil, corruptError("root inode %d is not a directory", root.Number)
	}
	s := treeScan{
		img:     img,
		lim:     lim,
		nodes:   map[uint32]*node{image.RootInode: {ino: root}},
		pending: []uint32{image.RootInode},
	}
	for len(s.pending) > 0 {
		n := s.pending[len(s.pending)-1]
		s.pending = s.pending[:len(s.pending)-1]
		if err := s.readDir(s.nodes[n]); err != nil {
			return nil, err
		}
	}
	return s.nodes, nil
}

// treeScan is the state of one scan of a tree.
type treeScan struct {
	// img is the image that holds the tree.
	img *image.Image
	// lim bounds the tree.
	lim treeLimits
	// nodes holds the inodes that the scan reached, by their numbers.
	nodes map[uint32]*node
	// pending holds the directories that the scan reached and did not read.
	pending []uint32
	// entries counts the directory entries of the tree.
	entries int
}

// readDir reads the entries of dir and adds each entry to the tree.
func (s *treeScan) readDir(dir *node) error {
	ents, err := s.img.ReadDir(dir.ino)
	if err != nil {
		return mountError(err)
	}
	dir.entries = ents
	s.entries += len(ents)
	if s.entries > s.lim.maxEntries {
		return corruptError("the tree has more than %d directory entries", s.lim.maxEntries)
	}
	for _, e := range ents {
		if child, ok := s.nodes[e.Inode]; ok {
			if fileType(child.ino) == linux.ModeDirectory {
				return corruptError("directory %d is reached twice", e.Inode)
			}
			child.names++
			continue
		}
		if err := s.addInode(e.Inode, dir.depth+1); err != nil {
			return err
		}
	}
	return nil
}

// addInode reads the inode n of level depth, and it adds the inode to the tree with one name.
// A directory becomes pending. The target of a symbolic link must be readable.
func (s *treeScan) addInode(n uint32, depth int) error {
	ino, err := s.img.Inode(n)
	if err != nil {
		return mountError(err)
	}
	if len(s.nodes) >= s.lim.maxInodes {
		return corruptError("the tree has more than %d inodes", s.lim.maxInodes)
	}
	if !hasFileType(ino.Mode) {
		return corruptError("inode %d has mode %#o without a file type", n, ino.Mode)
	}
	s.nodes[n] = &node{ino: ino, depth: depth, names: 1}
	switch fileType(ino) {
	case linux.ModeDirectory:
		if depth > s.lim.maxDepth {
			return corruptError("directory %d is at level %d, the limit is %d", n, depth, s.lim.maxDepth)
		}
		s.pending = append(s.pending, n)
	case linux.ModeSymlink:
		if _, err := s.img.Readlink(ino); err != nil {
			return mountError(err)
		}
	}
	return nil
}

// buildTree creates the kernfs inodes of nodes and links the directories. It
// returns the root directory. The reference of the root belongs to the caller.
// It cannot fail, because scanTree validated the tree.
func (fs *filesystem) buildTree(ctx context.Context, nodes map[uint32]*node) *dirInode {
	for n, nd := range nodes {
		nd.obj = fs.newInode(ctx, n, nd.ino)
		// The new inode holds one reference for its first name. Each further
		// name takes another reference.
		for i := uint32(1); i < nd.names; i++ {
			nd.obj.IncRef()
		}
	}
	for _, nd := range nodes {
		d, ok := nd.obj.(*dirInode)
		if !ok {
			continue
		}
		children := make(map[string]kernfs.Inode, len(nd.entries))
		for _, e := range nd.entries {
			children[e.Name] = nodes[e.Inode].obj
		}
		d.OrderedChildren.Populate(children)
	}
	// The children hold the names now, so the scan lists are not kept.
	for _, nd := range nodes {
		nd.entries = nil
	}
	return nodes[image.RootInode].obj.(*dirInode)
}

// newInode creates the kernfs inode of the image inode ino. Its reference count is
// one.
func (fs *filesystem) newInode(ctx context.Context, n uint32, ino *image.Inode) kernfs.Inode {
	switch fileType(ino) {
	case linux.ModeDirectory:
		d := &dirInode{}
		d.initMeta(ctx, fs, n, ino)
		return d
	case linux.ModeRegular:
		f := &regularFile{}
		f.initMeta(ctx, fs, n, ino)
		return f
	case linux.ModeSymlink:
		s := &symlink{}
		s.initMeta(ctx, fs, n, ino)
		return s
	default:
		s := &special{}
		s.initMeta(ctx, fs, n, ino)
		return s
	}
}

// fileType returns the file type bits of the inode.
func fileType(ino *image.Inode) linux.FileMode {
	return linux.FileMode(ino.Mode).FileType()
}

// hasFileType reports whether mode has one of the seven file types.
func hasFileType(mode uint16) bool {
	switch linux.FileMode(mode).FileType() {
	case linux.ModeRegular, linux.ModeDirectory, linux.ModeSymlink,
		linux.ModeCharacterDevice, linux.ModeBlockDevice, linux.ModeNamedPipe, linux.ModeSocket:
		return true
	}
	return false
}

// mountError maps an error of the image package to the error of a mount.
func mountError(err error) error {
	switch {
	case errors.Is(err, image.ErrCorrupt):
		log.Warningf("ext4ro: %v", err)
		return linuxerr.EUCLEAN
	case errors.Is(err, image.ErrUnsupported):
		log.Warningf("ext4ro: %v", err)
		return linuxerr.EINVAL
	default:
		log.Warningf("ext4ro: read of the image failed: %v", err)
		return linuxerr.EIO
	}
}

// corruptError logs the reason of an EUCLEAN and returns EUCLEAN.
func corruptError(format string, args ...any) error {
	log.Warningf("ext4ro: %s", fmt.Sprintf(format, args...))
	return linuxerr.EUCLEAN
}

// filesystem is one mount of an image. It holds the image, and the backing
// that the image reads.
type filesystem struct {
	kernfs.Filesystem

	// backing is the source of the image. Release drops it after the tree.
	backing Backing
	// img reads the image.
	img *image.Image
	// devMinor is the anonymous device minor of the mount. st_dev reports it.
	devMinor uint32
	// source is the mount source of the file system. It is empty when the backing
	// names no device.
	source string
}

// sourcedBacking is a Backing that names the device of its image. The file system
// reports that name as its mount source.
type sourcedBacking interface {
	// Source returns the source string of the mount, such as /dev/block/loop7.
	Source() string
}

// MountSource implements vfs.MountSourceProvider.MountSource. It returns the source
// string that mount(2) received, or the empty string when the backing names no device.
func (fs *filesystem) MountSource() string {
	return fs.source
}

// Release implements vfs.FilesystemImpl.Release. It releases the tree, then it frees
// the anonymous device minor, and then it releases the backing.
func (fs *filesystem) Release(ctx context.Context) {
	fs.Filesystem.Release(ctx)
	fs.Filesystem.VFSFilesystem().VirtualFilesystem().PutAnonBlockDevMinor(fs.devMinor)
	fs.backing.Release(ctx)
}

// MountOptions implements vfs.FilesystemImpl.MountOptions. The file system has
// no option of its own.
func (*filesystem) MountOptions() string {
	return ""
}

// inodeRefs counts the names of an inode, and the dentries and the file
// descriptions that use it. The count is one for a new inode.
type inodeRefs struct {
	n atomicbitops.Int64
}

// init sets the count of a new inode to one.
func (r *inodeRefs) init() {
	r.n.Store(1)
}

// IncRef implements kernfs.Inode.IncRef.
func (r *inodeRefs) IncRef() {
	r.n.Add(1)
}

// TryIncRef implements kernfs.Inode.TryIncRef. It fails once the count is zero.
func (r *inodeRefs) TryIncRef() bool {
	for {
		n := r.n.Load()
		if n <= 0 {
			return false
		}
		if r.n.CompareAndSwap(n, n+1) {
			return true
		}
	}
}

// decRef drops one reference. It reports whether the count reached zero, so the
// caller destroys the inode.
func (r *inodeRefs) decRef() bool {
	n := r.n.Add(-1)
	if n < 0 {
		panic(fmt.Sprintf("ext4ro: reference count of an inode is %d", n))
	}
	return n == 0
}

// imageMeta holds the state of an inode of the image, and the methods that
// all inodes share. A change of the tree gives EROFS.
type imageMeta struct {
	kernfs.InodeAttrs
	kernfs.InodeAlwaysValid
	kernfs.InodeWatches
	kernfs.InodeNotAnonymous
	kernfs.InodeFSOwned
	inodeRefs

	// fs is the mount of the inode.
	fs *filesystem
	// ino is the inode of the image.
	ino *image.Inode
}

// initMeta sets the state of a new inode. The owner and the mode come from the
// image. The inode number is the number of the image.
func (m *imageMeta) initMeta(ctx context.Context, fs *filesystem, n uint32, ino *image.Inode) {
	m.fs = fs
	m.ino = ino
	m.InodeAttrs.InitWithIDs(ctx, auth.KUID(ino.UID), auth.KGID(ino.GID), linux.UNNAMED_MAJOR, fs.devMinor, uint64(n), linux.FileMode(ino.Mode))
	m.inodeRefs.init()
}

// Stat implements kernfs.Inode.Stat. The size, the blocks, the links, the block
// size, and the times come from the image.
func (m *imageMeta) Stat(ctx context.Context, vfsfs *vfs.Filesystem, opts vfs.StatOptions) (linux.Statx, error) {
	stat, err := m.InodeAttrs.Stat(ctx, vfsfs, opts)
	// Unreachable: InodeAttrs.Stat never returns an error.
	if err != nil {
		return linux.Statx{}, err
	}
	stat.Mask |= linux.STATX_SIZE | linux.STATX_BLOCKS
	stat.Size = m.ino.Size
	stat.Blocks = m.ino.Blocks
	stat.Nlink = uint32(m.ino.Links)
	stat.Blksize = m.fs.img.BlockSize()
	stat.Atime = statxTime(m.ino.Atime)
	stat.Mtime = statxTime(m.ino.Mtime)
	stat.Ctime = statxTime(m.ino.Ctime)
	return stat, nil
}

// statxTime converts t to a timestamp of stat.
func statxTime(t time.Time) linux.StatxTimestamp {
	return linux.StatxTimestamp{Sec: t.Unix(), Nsec: uint32(t.Nanosecond())}
}

// StatFS implements kernfs.Inode.StatFS. It reports the ext4 magic, the block
// size, and the counts of the image. The free counts are zero.
func (m *imageMeta) StatFS(context.Context, *vfs.Filesystem) (linux.Statfs, error) {
	st := vfs.GenericStatFS(linux.EXT_SUPER_MAGIC)
	st.BlockSize = int64(m.fs.img.BlockSize())
	st.Blocks = m.fs.img.Blocks()
	st.BlocksFree = 0
	st.BlocksAvailable = 0
	st.Files = uint64(m.fs.img.Inodes())
	st.FilesFree = 0
	return st, nil
}

// Keep implements kernfs.Inode.Keep. The tree exists only in memory, so the
// dentry cache must not evict it.
func (*imageMeta) Keep() bool {
	return true
}

// SetStat implements kernfs.Inode.SetStat. A change of the tree gives EROFS.
func (*imageMeta) SetStat(context.Context, *vfs.Filesystem, *auth.Credentials, vfs.SetStatOptions) error {
	return linuxerr.EROFS
}

// NewFile implements kernfs.Inode.NewFile. It gives EROFS.
func (*imageMeta) NewFile(context.Context, string, vfs.OpenOptions) (kernfs.Inode, error) {
	return nil, linuxerr.EROFS
}

// NewDir implements kernfs.Inode.NewDir. It gives EROFS.
func (*imageMeta) NewDir(context.Context, string, vfs.MkdirOptions) (kernfs.Inode, error) {
	return nil, linuxerr.EROFS
}

// NewLink implements kernfs.Inode.NewLink. It gives EROFS.
func (*imageMeta) NewLink(context.Context, string, kernfs.Inode) (kernfs.Inode, error) {
	return nil, linuxerr.EROFS
}

// NewSymlink implements kernfs.Inode.NewSymlink. It gives EROFS.
func (*imageMeta) NewSymlink(context.Context, string, string) (kernfs.Inode, error) {
	return nil, linuxerr.EROFS
}

// NewNode implements kernfs.Inode.NewNode. It gives EROFS.
func (*imageMeta) NewNode(context.Context, string, vfs.MknodOptions) (kernfs.Inode, error) {
	return nil, linuxerr.EROFS
}

// Unlink implements kernfs.Inode.Unlink. It gives EROFS.
func (*imageMeta) Unlink(context.Context, string, kernfs.Inode) error {
	return linuxerr.EROFS
}

// RmDir implements kernfs.Inode.RmDir. It gives EROFS.
func (*imageMeta) RmDir(context.Context, string, kernfs.Inode) error {
	return linuxerr.EROFS
}

// Rename implements kernfs.Inode.Rename. It gives EROFS.
func (*imageMeta) Rename(context.Context, string, string, kernfs.Inode, kernfs.Inode) error {
	return linuxerr.EROFS
}

// Readlink implements kernfs.Inode.Readlink. Only a symbolic link has a target.
func (*imageMeta) Readlink(context.Context, *vfs.Mount) (string, error) {
	return "", linuxerr.EINVAL
}

// Getlink implements kernfs.Inode.Getlink. Only a symbolic link has a target.
func (*imageMeta) Getlink(context.Context, *vfs.Mount) (vfs.VirtualDentry, string, error) {
	return vfs.VirtualDentry{}, "", linuxerr.EINVAL
}

// ListXattr implements kernfs.InodeWithXattrs.ListXattr. The image has no
// extended attributes that the mount reports, so the list is empty.
func (*imageMeta) ListXattr(context.Context, uint64) ([]string, error) {
	return []string{}, nil
}

// GetXattr implements kernfs.InodeWithXattrs.GetXattr. No attribute exists.
func (*imageMeta) GetXattr(context.Context, vfs.GetXattrOptions) (string, error) {
	return "", linuxerr.ENODATA
}

// SetXattr implements kernfs.InodeWithXattrs.SetXattr. It gives EROFS.
func (*imageMeta) SetXattr(context.Context, vfs.SetXattrOptions) error {
	return linuxerr.EROFS
}

// RemoveXattr implements kernfs.InodeWithXattrs.RemoveXattr. It gives EROFS.
func (*imageMeta) RemoveXattr(context.Context, string) error {
	return linuxerr.EROFS
}

// checkWriteOpen returns EROFS when flags ask for write access or truncation.
func checkWriteOpen(flags uint32) error {
	if flags&linux.O_ACCMODE != linux.O_RDONLY || flags&linux.O_TRUNC != 0 {
		return linuxerr.EROFS
	}
	return nil
}

// nonDir gives the directory methods of an inode that is not a directory.
type nonDir struct{}

// HasChildren implements kernfs.Inode.HasChildren.
func (nonDir) HasChildren() bool {
	return false
}

// Lookup implements kernfs.Inode.Lookup. A file has no entries.
func (nonDir) Lookup(context.Context, string) (kernfs.Inode, error) {
	return nil, linuxerr.ENOTDIR
}

// IterDirents implements kernfs.Inode.IterDirents. A file has no entries.
func (nonDir) IterDirents(context.Context, *vfs.Mount, vfs.IterDirentsCallback, int64, int64) (int64, error) {
	return 0, linuxerr.ENOTDIR
}

// special is a device node, a FIFO, or a socket of the image. It has no driver,
// so it does not open.
type special struct {
	imageMeta
	nonDir
}

// Open implements kernfs.Inode.Open. Every open gives ENXIO, for read and write
// requests alike. A read-only mount does not give EROFS for these files.
func (s *special) Open(_ context.Context, _ *vfs.ResolvingPath, _ *kernfs.Dentry, _ vfs.OpenOptions) (*vfs.FileDescription, error) {
	return nil, linuxerr.ENXIO
}

// DecRef implements kernfs.Inode.DecRef. A special inode holds no resource.
func (s *special) DecRef(context.Context) {
	s.decRef()
}
