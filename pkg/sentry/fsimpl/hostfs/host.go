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
	"errors"
	"os"
	"time"
)

// This file defines the contract between the platform-neutral hostfs code and
// the per-platform host access layer. Each platform file set defines a
// hostRoot type with the methods of hostBackend, and these package functions:
//
//	func newHostRoot(root *os.Root) (*hostRoot, error)
//	func hostErrno(err error) (error, bool)
//
// Every path method takes a cleaned, slash-separated, workspace-relative path
// with no "." or ".." components ("." names the workspace root itself). No
// method may reach a file by absolute path or follow a symbolic link,
// junction, or mount point at any component.
//
// The pinned-directory methods take an open directory handle (hostDirHandle,
// declared by each platform file set) and one name without a separator. They
// resolve the name inside that directory only, so a lookup costs one host call
// at any depth. The caller of openDirAt owns the handle that it returns and
// releases it with closeDir. The handle of rootDir belongs to the backend.

// hostBackend is the host access layer that Workspace uses. hostRoot
// implements it. Tests wrap it to count host calls.
type hostBackend interface {
	close() error
	open(rel string, flags int, perm os.FileMode) (*os.File, error)
	openDir(rel string) (*os.File, error)
	lstat(rel string) (hostInfo, error)
	fstat(f *os.File) (hostInfo, error)
	mkdir(rel string) error
	unlink(rel string) error
	rmdir(rel string) error
	rename(oldRel, newRel string) error
	link(oldRel, newRel string) error
	readlink(rel string) (string, error)
	readDir(rel string) ([]hostDirEntry, error)
	// readDirNames lists the names in rel without their types. Unlike
	// readDir it costs no lstat for an entry whose type the listing leaves
	// unknown, as NFSv3 does for most entries of a large directory.
	readDirNames(rel string) ([]string, error)
	syncDir(rel string) error
	chtimes(rel string, atime, mtime *time.Time) error

	// caseInsensitive reports whether the volume folds name case.
	caseInsensitive() bool
	// caseVerified reports that lstat and openDirAt already compare the
	// stored name with the requested name, so callers need no second check.
	caseVerified() bool

	// rootDir returns the pinned workspace directory.
	rootDir() hostDirHandle
	// openDirAt opens the directory name inside dir. It returns
	// ErrPathTraversal when name is a link and never follows it.
	openDirAt(dir hostDirHandle, name string) (hostDirHandle, hostInfo, error)
	// closeDir releases a handle that openDirAt returned.
	closeDir(dir hostDirHandle) error
	// fstatDir reads the metadata of the directory that dir names.
	fstatDir(dir hostDirHandle) (hostInfo, error)
	// lstatAt is lstat for name inside dir.
	lstatAt(dir hostDirHandle, name string) (hostInfo, error)
	// lstatAtCached is lstatAt with AT_STATX_DONT_SYNC on Linux so a network
	// file system may answer from its client attribute cache without server
	// revalidation. Cached attributes may be arbitrarily stale while resident.
	lstatAtCached(dir hostDirHandle, name string) (hostInfo, error)
	// openChildAt is open for name inside dir.
	openChildAt(dir hostDirHandle, name string, flags int, perm os.FileMode) (*os.File, error)
	// mkdirAt, unlinkAt, rmdirAt, renameAt, linkAt, symlinkAt, readlinkAt, and
	// chtimesAt are the pinned-directory mutations and link reads. They make
	// one host call at any depth.
	mkdirAt(dir hostDirHandle, name string) error
	mkdirModeAt(dir hostDirHandle, name string, mode uint32) error
	chmodAt(dir hostDirHandle, name string, mode uint32, openFD *os.File) error
	chownAt(dir hostDirHandle, name string, uid, gid int, openFD *os.File) error
	unlinkAt(dir hostDirHandle, name string) error
	rmdirAt(dir hostDirHandle, name string) error
	renameAt(oldDir hostDirHandle, oldName string, newDir hostDirHandle, newName string) error
	linkAt(oldDir hostDirHandle, oldName string, newDir hostDirHandle, newName string) error
	symlinkAt(dir hostDirHandle, name, target string) error
	readlinkAt(dir hostDirHandle, name string) (string, error)
	chtimesAt(dir hostDirHandle, name string, atime, mtime *time.Time) error
	// readDirAt lists the directory that dir names. The listing carries the
	// type of each entry, and the inode number where the host reports it.
	readDirAt(dir hostDirHandle) ([]hostDirEntry, error)
	// syncDirAt flushes the directory that dir names, as syncDir does for a
	// path.
	syncDirAt(dir hostDirHandle) error

	// existsByID reports whether the host still holds a file with the
	// identity key, without a path. It returns errHostUnsupported on a host
	// or a volume that cannot open a file by identity. See fileKey.
	existsByID(key fileKey) (bool, error)

	// hostOps holds the host calls of the extended operations of GVXIP-001
	// section 4.3. See host_ops.go.
	hostOps
}

// childInfoOpener is an optional hostBackend extension that returns the
// hostInfo fetched while validating a newly opened regular file, eliminating a
// second fstat syscall during file creation.
type childInfoOpener interface {
	openChildAtInfo(dir hostDirHandle, name string, flags int, perm os.FileMode) (*os.File, hostInfo, error)
}

// hostKind is the file type of a host directory entry.
type hostKind uint8

const (
	// hostKindRegular is a regular file.
	hostKindRegular hostKind = iota + 1
	// hostKindDir is a directory.
	hostKindDir
	// hostKindSymlink is a host symbolic link that hostfs may report and read
	// but never traverses.
	hostKindSymlink
	// hostKindOther is any other host object, such as a device, a socket, or a
	// junction. hostfs refuses to open these.
	hostKindOther
	// hostKindSpecial is a placeholder file that stands for a socket, a FIFO,
	// or a device node. The host holds an empty regular file, and .gvx_meta
	// holds the type. Only entryFromInfo produces this kind. The host layer
	// never reports it.
	hostKindSpecial
)

// hostID identifies a host file independent of the path used to reach it.
// Hard links share one hostID.
//
// +stateify savable
type hostID struct {
	dev uint64
	ino uint64
}

// fileKey identifies one host file for as long as the file exists. A record
// of .gvx_meta keys on it, so a host process that renames the file keeps the
// record, and a new file that reuses an inode number gets none.
//
// On Windows the key holds the volume serial number and the 128-bit file id of
// FILE_ID_INFO in dev, ino, and ino2. NTFS and ReFS never reuse the pair while
// the volume lives. On macOS the key holds the device and the inode number.
// APFS never reuses an inode number, and it lowers the birth time of a file
// when a process sets an earlier modification time, so the birth time stays out
// of the key. On Linux the key also holds the birth time in nanoseconds in
// btime. It tells a new file from an old one that had the same inode number,
// because ext4 reuses an inode number at the next create.
//
// A backend stores the raw device number in dev. The Workspace replaces the
// device of the workspace root with zero before it stores a key, so a volume
// that gets another device number after a reboot keeps its records.
// +stateify savable
type fileKey struct {
	dev  uint64
	ino  uint64
	ino2 uint64
	// btime is the birth time in nanoseconds, or zero on a platform whose
	// keys hold none. See keysCarryBirthTime.
	btime int64
}

// isZero reports whether k names no file.
func (k fileKey) isZero() bool {
	return k == fileKey{}
}

// inodeKey identifies a live host file in maps such as filesystem.inodes and
// roContentCache. When fidOK is true, fid distinguishes files that share a
// reused inode number or a truncated 64-bit hostID (such as Windows ReFS
// 128-bit FILE_ID_INFO). When fidOK is false, fid is normalized to zero so
// keying falls back to id.
//
// +stateify savable
type inodeKey struct {
	id    hostID
	fid   fileKey
	fidOK bool
}

func inodeKeyFor(info hostInfo) inodeKey {
	k := inodeKey{id: info.id, fidOK: info.fidOK}
	if info.fidOK {
		k.fid = info.fid
	}
	return k
}

// sameHostFile reports whether a and b describe the same host file. When both
// carry a usable fid, fid must also match so a reused or truncated hostID does
// not alias distinct files.
func sameHostFile(a, b hostInfo) bool {
	if a.id != b.id || a.kind != b.kind {
		return false
	}
	return !(a.fidOK && b.fidOK && a.fid != b.fid)
}

// hostInfo is the host metadata of one entry, obtained without following
// symbolic links.
//
// +stateify savable
type hostInfo struct {
	kind hostKind
	id   hostID
	// fid is the identity that .gvx_meta records key on. A backend sets it on
	// every successful stat. A listing entry that was not stat-ed has a zero
	// fid.
	fid fileKey
	// fidOK reports that fid is trustworthy on this host: the birth time is a
	// real birth time on Linux, the inode number is not zero on macOS, and
	// FILE_ID_INFO answered on Windows. A volume whose files report false keeps
	// its records by path.
	fidOK bool
	size  int64
	// blocks is the allocation size in 512-byte units.
	blocks int64
	nlink  uint32
	// perm holds the host permission bits. In PermVirtual mode hostfs uses them
	// only as the default virtual mode of entries that have no .gvx_meta
	// record; in PermHost mode hostfs exposes perm, uid, and gid directly.
	perm  uint32
	uid   uint32
	gid   uint32
	atime time.Time
	mtime time.Time
	ctime time.Time
	btime time.Time
}

// hostDirEntry is one name returned by hostRoot.readDir.
type hostDirEntry struct {
	name string
	kind hostKind
	// ino is the host inode number, or zero when the host does not report it
	// during listing.
	ino uint64
}

// errInvalidHostName reports a name that the host file system cannot store
// without changing its meaning, such as a Windows alternate data stream name.
var errInvalidHostName = errors.New("hostfs: name is not representable on the host file system")

// errNameMismatch reports a name that the host resolves only because it folds
// case or accepts a short alias. It wraps fs.ErrNotExist, because the guest
// asked for a name that does not exist. Callers that create names treat it as
// a collision with the stored name.
var errNameMismatch = errors.New("hostfs: the stored name differs from the requested name")

// errHostUnsupported reports an operation that the host file system cannot
// perform, such as a hard link on a volume without hard link support.
var errHostUnsupported = errors.New("hostfs: operation not supported by the host file system")

// errFileTooLarge reports a file size above the largest file that the host
// file system can hold. translateHostError maps it to EFBIG.
var errFileTooLarge = errors.New("hostfs: file size exceeds the host file system limit")
