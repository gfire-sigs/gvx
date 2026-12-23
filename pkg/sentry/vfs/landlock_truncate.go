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
	"fmt"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
)

// Landlock checks LANDLOCK_ACCESS_FS_TRUNCATE in three places:
//
//   - An open of an existing regular file with O_TRUNC needs it on the file
//     (see ResolvingPath.CheckOpenExistingFile).
//   - truncate(2) needs it on the file (see ResolvingPath.CheckLandlockSetStat).
//   - ftruncate(2) needs it through the file description, which gets it, like
//     its access mode, when the file is opened, from the Landlock domain of
//     the task that opens it (see FileDescription.landlockDeniedAccess).

// landlockFDAccessFS is the set of filesystem rights that a Landlock domain
// decides for a file description when the file is opened, rather than for
// each operation through it. All of them fit in 16 bits.
const landlockFDAccessFS = linux.LANDLOCK_ACCESS_FS_TRUNCATE

// setLandlockDeniedFDAccess records in rp that the FilesystemImpl checked an
// open through rp against rp's Landlock domain, and which of the rights in
// landlockFDAccessFS the new file description must not use: those in denied.
// The domain denies LANDLOCK_ACCESS_FS_TRUNCATE only on a regular file. An
// open of a regular file that is neither writable nor O_TRUNC records
// LANDLOCK_ACCESS_FS_TRUNCATE as denied without checking it; this has no
// effect, because ftruncate(2) refuses a file description that is not
// writable with EINVAL first. The record decides which rights the new file
// description may use (see landlockDeniedFDAccessOf).
//
// +checkescape:hard
func (rp *ResolvingPath) setLandlockDeniedFDAccess(denied uint64) {
	rp.flags |= rpflagsLandlockFDAccessChecked
	rp.landlockDeniedFDAccess = uint16(denied & landlockFDAccessFS)
}

// landlockDeniedFDAccessOf returns the rights in landlockFDAccessFS that the
// file description of an open through rp, by a caller with Landlock domain
// dom, must not use: none if dom is nil or rp.Mount() is an internal mount;
// otherwise, those that dom handles and that the FilesystemImpl either found
// denied on the opened file or did not record (see
// setLandlockDeniedFDAccess).
//
// +checkescape:hard
func (rp *ResolvingPath) landlockDeniedFDAccessOf(dom *LandlockDomain) uint16 {
	if dom == nil || rp.mount.IsInternal() {
		return 0
	}
	handled := uint16(dom.HandledAccessFS() & landlockFDAccessFS)
	if rp.flags&rpflagsLandlockFDAccessChecked == 0 {
		return handled
	}
	return rp.landlockDeniedFDAccess & handled
}

// SetLandlockDeniedAccess sets the rights in landlockFDAccessFS that fd must
// not use (see FileDescription.landlockDeniedAccess) to those in denied, for
// a file description that VirtualFilesystem.OpenAt does not open.
//
// Preconditions: fd is not yet visible to other goroutines.
func (fd *FileDescription) SetLandlockDeniedAccess(denied uint64) {
	fd.landlockDeniedAccess = uint16(denied & landlockFDAccessFS)
}

// CheckParentlessFileOpen checks an open of regular file file that needs the
// rights in reqAccessFS, for a file whose dentry has no parent although the
// file belongs to directory dir (see parentlessDeniedAccessFS). It returns
// EACCES if d denies any of the rights. Otherwise, if the open is writable, it
// returns whether d denies LANDLOCK_ACCESS_FS_TRUNCATE on file, which it finds
// in the same walk. A nil d allows all access, and files reached through
// internal mounts are always allowed.
//
// The walk takes references on the mounts and mount points that it crosses,
// which it treats as CheckAccessFS does with deferred.
//
// Preconditions: file is a dentry of dir.Mount()'s filesystem. The caller
// holds references on file and on dir, if dir.Ok().
func (d *LandlockDomain) CheckParentlessFileOpen(ctx context.Context, file *Dentry, dir VirtualDentry, reqAccessFS uint64, writable bool, deferred *DeferredDecRefs) (bool, error) {
	if d == nil {
		return false, nil
	}
	if file == nil || !dir.Ok() {
		return false, linuxerr.EACCES
	}
	if writable {
		reqAccessFS |= linux.LANDLOCK_ACCESS_FS_TRUNCATE
	}
	denied := d.parentlessDeniedAccessFS(ctx, file, dir, reqAccessFS, deferred)
	if denied&^linux.LANDLOCK_ACCESS_FS_TRUNCATE != 0 {
		return false, linuxerr.EACCES
	}
	return denied&linux.LANDLOCK_ACCESS_FS_TRUNCATE != 0, nil
}

// CheckLandlockSetStat checks the truncation of regular file d, of type
// ftype, reached through rp, against the domain of rp's credentials, if opts
// truncates d for truncate(2): if opts sets STATX_SIZE and NeedWritePerm. The
// truncation needs LANDLOCK_ACCESS_FS_TRUNCATE on d. Non-regular files need no
// right. ftruncate(2) does not set NeedWritePerm: the file description, not
// the caller's domain, decides whether it may truncate the file (see
// FileDescription.SetStat).
//
// Filesystems should make the checks of a size change in this order: file
// type (EISDIR, EINVAL); EROFS for a read-only filesystem, such as an overlay
// without an upper layer; DAC write permission (EACCES); EROFS for a
// read-only mount; running executable (ETXTBSY); then CheckLandlockSetStat;
// and last RLIMIT_FSIZE (EFBIG/SIGXFSZ), before modifying the file.
//
// Preconditions: d is a dentry of rp.Mount()'s filesystem. The caller holds a
// reference on d.
func (rp *ResolvingPath) CheckLandlockSetStat(ctx context.Context, d *Dentry, ftype linux.FileMode, opts *SetStatOptions) error {
	if rp.creds == nil || rp.creds.LandlockDomain == nil {
		return nil
	}
	return rp.checkLandlockSetStat(ctx, d, ftype, opts)
}

// checkLandlockSetStat is not inlined, so that CheckLandlockSetStat is
// inlined into its callers.
//
//go:noinline
func (rp *ResolvingPath) checkLandlockSetStat(ctx context.Context, d *Dentry, ftype linux.FileMode, opts *SetStatOptions) error {
	if !opts.NeedWritePerm || opts.Stat.Mask&linux.STATX_SIZE == 0 {
		return nil
	}
	dom := LandlockDomainOf(rp.creds)
	if dom == nil {
		return nil
	}
	if checkInvariants {
		if ftype.FileType() == 0 {
			panic(fmt.Sprintf("%T.SetStatAt: zero file type", rp.mount.fs.impl))
		}
	}
	if ftype.FileType() != linux.ModeRegular {
		rp.flags |= rpflagsLandlockChecked
		return nil
	}
	return rp.checkLandlock(ctx, dom, d, linux.LANDLOCK_ACCESS_FS_TRUNCATE)
}
