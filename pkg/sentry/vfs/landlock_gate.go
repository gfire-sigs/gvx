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

package vfs

import (
	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
)

// LandlockOps is a set of the path operations whose access a Landlock domain
// can restrict.
type LandlockOps uint16

// LandlockOps values.
const (
	// LandlockOpOpen is open(2), including O_CREAT and the open of execve(2).
	LandlockOpOpen LandlockOps = 1 << iota

	// LandlockOpMkdir is mkdir(2).
	LandlockOpMkdir

	// LandlockOpMknod is mknod(2), including the socket file that bind(2)
	// creates.
	LandlockOpMknod

	// LandlockOpSymlink is symlink(2).
	LandlockOpSymlink

	// LandlockOpUnlink is unlink(2).
	LandlockOpUnlink

	// LandlockOpRmdir is rmdir(2).
	LandlockOpRmdir

	// LandlockOpLink is link(2).
	LandlockOpLink

	// LandlockOpRename is rename(2).
	LandlockOpRename

	// LandlockOpTruncate is truncate(2), and any other SetStatAt that
	// changes the size of a file.
	LandlockOpTruncate
)

// LandlockCheckingFilesystemImpl is implemented by FilesystemImpls that check
// the access of some path operations against the caller's Landlock domain
// themselves.
//
// VFS refuses, with EACCES, the path operations of a task whose Landlock
// domain handles a right that the operation may need, on filesystems that do
// not declare that operation here; see ResolvingPath.checkLandlockGate. Every
// domain counts as handling LANDLOCK_ACCESS_FS_REFER, so link(2) and rename(2)
// are refused for every task with a domain on filesystems that do not declare
// them.
type LandlockCheckingFilesystemImpl interface {
	// LandlockCheckedOps returns the path operations whose access the
	// filesystem checks against the caller's Landlock domain. It must return
	// the same set every time.
	LandlockCheckedOps() LandlockOps
}

// Filesystem rights that the gated path operations may need. An open needs
// LANDLOCK_ACCESS_FS_TRUNCATE to truncate the file with O_TRUNC, and to give
// the new file description the right to truncate it later (see
// FileDescription.landlockDeniedAccess).
const (
	landlockOpenAccessFS = linux.LANDLOCK_ACCESS_FS_EXECUTE |
		linux.LANDLOCK_ACCESS_FS_WRITE_FILE |
		linux.LANDLOCK_ACCESS_FS_READ_FILE |
		linux.LANDLOCK_ACCESS_FS_READ_DIR |
		linux.LANDLOCK_ACCESS_FS_MAKE_REG |
		linux.LANDLOCK_ACCESS_FS_TRUNCATE
)

// LandlockFileAccessFS is the set of filesystem rights that apply to a file
// that is not a directory. The other rights apply only to directories.
const LandlockFileAccessFS = linux.LANDLOCK_ACCESS_FS_EXECUTE |
	linux.LANDLOCK_ACCESS_FS_WRITE_FILE |
	linux.LANDLOCK_ACCESS_FS_READ_FILE |
	linux.LANDLOCK_ACCESS_FS_TRUNCATE

// landlockAccessFSForFileType returns the filesystem rights that apply to a
// file of mode's type: LandlockFileAccessFS for a file that is not a
// directory, and all rights for a directory (or an unknown/zero file type,
// failing closed).
//
// +checkescape:hard
func landlockAccessFSForFileType(mode linux.FileMode) uint64 {
	if ft := mode.FileType(); ft == linux.ModeDirectory || ft == 0 {
		return ^uint64(0)
	}
	return LandlockFileAccessFS
}

// landlockAccessFSForCreate returns the filesystem right that creating a file
// of mode's type needs. A type that is not a creatable file type needs
// LANDLOCK_ACCESS_FS_MAKE_REG, like a regular file.
//
// +checkescape:hard
func landlockAccessFSForCreate(mode linux.FileMode) uint64 {
	switch mode.FileType() {
	case linux.ModeDirectory:
		return linux.LANDLOCK_ACCESS_FS_MAKE_DIR
	case linux.ModeSymlink:
		return linux.LANDLOCK_ACCESS_FS_MAKE_SYM
	case linux.ModeCharacterDevice:
		return linux.LANDLOCK_ACCESS_FS_MAKE_CHAR
	case linux.ModeBlockDevice:
		return linux.LANDLOCK_ACCESS_FS_MAKE_BLOCK
	case linux.ModeNamedPipe:
		return linux.LANDLOCK_ACCESS_FS_MAKE_FIFO
	case linux.ModeSocket:
		return linux.LANDLOCK_ACCESS_FS_MAKE_SOCK
	default:
		return linux.LANDLOCK_ACCESS_FS_MAKE_REG
	}
}

// landlockAccessFSForRemove returns the filesystem right that removing a file
// of mode's type from its directory needs: LANDLOCK_ACCESS_FS_REMOVE_DIR for a
// directory, and LANDLOCK_ACCESS_FS_REMOVE_FILE for any other file.
//
// +checkescape:hard
func landlockAccessFSForRemove(mode linux.FileMode) uint64 {
	if mode.FileType() == linux.ModeDirectory {
		return linux.LANDLOCK_ACCESS_FS_REMOVE_DIR
	}
	return linux.LANDLOCK_ACCESS_FS_REMOVE_FILE
}

// LandlockFileType returns the file type whose creation right Landlock checks
// for a file of mode's type with device number major:minor: mode's type,
// except ModeRegular for a whiteout, a character device with device number
// 0:0. A whiteout marks a file as absent from an overlay, so creating one, or
// moving or linking one into a directory, needs LANDLOCK_ACCESS_FS_MAKE_REG
// rather than LANDLOCK_ACCESS_FS_MAKE_CHAR, as on Linux since Landlock
// erratum 4.
//
// +checkescape:hard
func LandlockFileType(mode linux.FileMode, major, minor uint32) linux.FileMode {
	ftype := mode.FileType()
	if ftype == linux.ModeCharacterDevice && major == 0 && minor == 0 {
		return linux.ModeRegular
	}
	return ftype
}

// checkLandlockGate returns EACCES if VFS must refuse to hand path operation
// op, which may need the filesystem rights in accessFS, to the filesystem of
// rp.Mount(), and nil otherwise. VFS refuses it if rp's Landlock domain
// handles any right in accessFS, in any layer, and the filesystem does not
// check op's access against Landlock domains itself (see
// LandlockCheckingFilesystemImpl). Every domain counts as handling
// LANDLOCK_ACCESS_FS_REFER, since every domain restricts moving files between
// directories, whatever rights it handles (see
// ResolvingPath.checkLandlockReparent); so link(2) and rename(2), which pass
// REFER, are refused for every caller with a domain on such filesystems.
// Files reached through internal mounts are never refused.
//
// VFS calls checkLandlockGate each time it hands op to a filesystem: for the
// filesystem where path resolution starts, and again for each filesystem that
// resolution moves into as it crosses mounts. For example, with a domain that
// handles READ_FILE, opening a file by path fails on every filesystem that
// does not check opens itself, even beneath a rule that allows reading it.
//
// +checkescape:hard
func (rp *ResolvingPath) checkLandlockGate(op LandlockOps, accessFS uint64) error {
	dom := LandlockDomainOf(rp.creds)
	if dom == nil || (dom.HandledAccessFS()|linux.LANDLOCK_ACCESS_FS_REFER)&accessFS == 0 || rp.mount.IsInternal() || rp.landlockChecksOp(op) {
		return nil
	}
	return linuxerr.EACCES
}

// landlockChecksOp returns true if the filesystem of rp.Mount() checks the
// access of path operation op against Landlock domains itself (see
// LandlockCheckingFilesystemImpl).
//
// +checkescape:hard
func (rp *ResolvingPath) landlockChecksOp(op LandlockOps) bool {
	return rp.mount.fs.landlockCheckedOps&op != 0
}
