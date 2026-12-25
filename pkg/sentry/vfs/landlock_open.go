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

// landlockAccessFSForOpen returns the filesystem rights that an open with opts
// needs on the file that it opens. isDir is true if that file is a directory.
//
// The rights follow what the resulting file can do. A readable file needs
// LANDLOCK_ACCESS_FS_READ_FILE, or LANDLOCK_ACCESS_FS_READ_DIR for a
// directory, and a writable file needs LANDLOCK_ACCESS_FS_WRITE_FILE. An exec
// open also needs LANDLOCK_ACCESS_FS_EXECUTE. Other flags need nothing more
// here. For example, O_RDONLY|O_TRUNC needs only READ_FILE, and access mode 3,
// whose file can be neither read nor written, needs no right. O_TRUNC needs
// LANDLOCK_ACCESS_FS_TRUNCATE in a later check (see
// ResolvingPath.CheckOpenExistingFile).
//
// +checkescape:hard
func landlockAccessFSForOpen(opts *OpenOptions, isDir bool) uint64 {
	var accessFS uint64
	if MayReadFileWithOpenFlags(opts.Flags) {
		if isDir {
			accessFS |= linux.LANDLOCK_ACCESS_FS_READ_DIR
		} else {
			accessFS |= linux.LANDLOCK_ACCESS_FS_READ_FILE
		}
	}
	if MayWriteFileWithOpenFlags(opts.Flags) {
		accessFS |= linux.LANDLOCK_ACCESS_FS_WRITE_FILE
	}
	if opts.FileExec {
		accessFS |= linux.LANDLOCK_ACCESS_FS_EXECUTE
	}
	return accessFS
}

// CheckOpenExistingFile makes the checks of an open with opts of the existing
// file d, of type ftype, that come after the permission check and before the
// open has any effect. It makes them in this order, and returns the error of
// the first that fails:
//
//  1. The file type checks of CheckOpenFileType: ELOOP and EISDIR.
//  2. For a regular file opened with O_TRUNC: EROFS if rp.Mount() is
//     read-only.
//  3. For an open with write access (O_WRONLY or O_RDWR): ETXTBSY if the file
//     is being executed. Then, for a regular file opened without O_TRUNC,
//     EROFS if rp.Mount() is read-only. If copiesUpForWrite is true, this
//     EROFS check applies to every open of a regular file without O_TRUNC
//     that needs write permission, including access mode 3.
//  4. The Landlock check of the open's access rights (READ_FILE/READ_DIR,
//     WRITE_FILE, EXECUTE), failing with EACCES.
//  5. For an open that needs write permission without write access
//     (O_RDONLY|O_TRUNC, or access mode 3): ETXTBSY if the file is being
//     executed.
//  6. For a regular file opened with O_TRUNC: the Landlock check of
//     LANDLOCK_ACCESS_FS_TRUNCATE on d, which fails with EACCES.
//
// For example, O_WRONLY|O_TRUNC of a running executable on a read-only mount
// fails with EROFS, while O_WRONLY fails with ETXTBSY. Only files whose
// DentryImpl implements WriteCounter can fail with ETXTBSY. O_RDONLY|O_TRUNC
// of a running executable fails with EACCES if the domain denies
// LANDLOCK_ACCESS_FS_READ_FILE, and with ETXTBSY if it only denies
// LANDLOCK_ACCESS_FS_TRUNCATE.
//
// For a regular file, CheckOpenExistingFile also records in rp whether the
// domain denies LANDLOCK_ACCESS_FS_TRUNCATE on d, which VFS applies to the new
// file description (see FileDescription.landlockDeniedAccess). Non-writable,
// non-O_TRUNC opens of a regular file mark truncate denied without walking
// past their read-only rules, because ftruncate(2) rejects non-writable file
// descriptions with EINVAL.
//
// copiesUpForWrite is true if the filesystem copies a regular file up for
// every open that needs write permission, so that such an open writes to
// rp.Mount(). For example, overlay copies a lower regular file up even for an
// ioctl-only open (access mode 3), so that open fails with EROFS on a
// read-only overlay mount, while the same open succeeds on a read-only tmpfs
// mount.
//
// The EROFS checks do not keep rp.Mount() writable after they return, so the
// open must still call Mount.CheckBeginWrite before it writes to the file,
// for example to truncate it.
//
// Preconditions: d is a dentry of rp.Mount()'s filesystem. The caller holds a
// reference on d.
func (rp *ResolvingPath) CheckOpenExistingFile(ctx context.Context, d *Dentry, ftype linux.FileMode, copiesUpForWrite bool, opts *OpenOptions) error {
	if checkInvariants {
		if ftype.FileType() == 0 {
			panic(fmt.Sprintf("%T.OpenAt: zero file type", rp.mount.fs.impl))
		}
	}
	if err := CheckOpenFileType(ftype, opts); err != nil {
		return err
	}
	regular := ftype.FileType() == linux.ModeRegular
	trunc := opts.Flags&linux.O_TRUNC != 0
	writeAccess := MayWriteFileWithOpenFlags(opts.Flags)
	// writePerm includes O_TRUNC and access mode 3.
	writePerm := AccessTypesForOpenFlags(opts).MayWrite()
	if regular && trunc {
		if err := rp.mount.checkWritable(); err != nil {
			return err
		}
	}
	if writeAccess {
		if err := checkWriteCount(d); err != nil {
			return err
		}
	}
	if regular && !trunc && (writeAccess || copiesUpForWrite && writePerm) {
		if err := rp.mount.checkWritable(); err != nil {
			return err
		}
	}
	var truncateDenied bool
	dom := LandlockDomainOf(rp.creds)
	if dom != nil {
		accessFS := landlockAccessFSForOpen(opts, ftype.FileType() == linux.ModeDirectory)
		if regular && (writeAccess || trunc) {
			var err error
			truncateDenied, err = rp.checkLandlockOpenRegular(ctx, dom, d, accessFS)
			if err != nil {
				return err
			}
		} else {
			if dom.deniedAccessFS(ctx, VirtualDentry{mount: rp.mount, dentry: d}, accessFS, &rp.deferred) != 0 {
				return linuxerr.EACCES
			}
			// The file description cannot truncate its file without write
			// access (see setLandlockDeniedFDAccess).
			var denied uint64
			if regular {
				denied = linux.LANDLOCK_ACCESS_FS_TRUNCATE
			}
			rp.setLandlockDeniedFDAccess(denied)
		}
	}
	if !writeAccess && writePerm {
		if err := checkWriteCount(d); err != nil {
			return err
		}
	}
	if regular && trunc && truncateDenied {
		return linuxerr.EACCES
	}
	if dom != nil {
		rp.flags |= rpflagsLandlockChecked
	}
	return nil
}

// checkLandlockOpenRegular checks the rights in accessFS on d, the regular
// file that an open opens or the directory where it creates one, against rp's
// Landlock domain dom, and returns EACCES if dom denies any of them.
// Otherwise, it records in rp whether dom denies LANDLOCK_ACCESS_FS_TRUNCATE
// on d (see ResolvingPath.setLandlockDeniedFDAccess), which it finds in the
// same walk, and returns it.
//
// Preconditions: dom == LandlockDomainOf(rp.Credentials()) != nil. d is a
// dentry of rp.Mount()'s filesystem. The caller holds a reference on d.
func (rp *ResolvingPath) checkLandlockOpenRegular(ctx context.Context, dom *LandlockDomain, d *Dentry, accessFS uint64) (bool, error) {
	denied := dom.deniedAccessFS(ctx, VirtualDentry{mount: rp.mount, dentry: d}, accessFS|linux.LANDLOCK_ACCESS_FS_TRUNCATE, &rp.deferred)
	if denied&^linux.LANDLOCK_ACCESS_FS_TRUNCATE != 0 {
		return false, linuxerr.EACCES
	}
	rp.setLandlockDeniedFDAccess(denied)
	return denied&linux.LANDLOCK_ACCESS_FS_TRUNCATE != 0, nil
}

// checkWriteCount returns ETXTBSY if the file that d represents is being
// executed. Files whose DentryImpl does not implement WriteCounter are never
// being executed.
func checkWriteCount(d *Dentry) error {
	if wc, ok := d.impl.(WriteCounter); ok {
		return wc.WriteCount().CheckWrite()
	}
	return nil
}

// CheckOpenAccessFS returns nil if d allows an open with opts of the existing
// file at vd, and EACCES otherwise. isDir is true if the file is a directory.
// The open needs the rights of landlockAccessFSForOpen, and CheckOpenAccessFS
// walks from vd as CheckAccessFS does, handing the references that the walk
// takes to deferred.
//
// For example, an open with O_RDWR of a file needs
// LANDLOCK_ACCESS_FS_READ_FILE and LANDLOCK_ACCESS_FS_WRITE_FILE, and an open
// with access mode 3 needs no right.
//
// Preconditions: The caller holds a reference on vd.
func (d *LandlockDomain) CheckOpenAccessFS(ctx context.Context, vd VirtualDentry, isDir bool, opts *OpenOptions, deferred *DeferredDecRefs) error {
	if d == nil {
		return nil
	}
	return d.CheckAccessFS(ctx, vd, landlockAccessFSForOpen(opts, isDir), deferred)
}

// CheckLandlockCreateOpen checks an open with opts that creates a regular file
// in directory parent against the Landlock domain of rp's credentials, as
// ResolvingPath.CheckLandlock does. The open needs
// LANDLOCK_ACCESS_FS_MAKE_REG and the rights to open the new file, all on
// parent. It returns EACCES if the domain denies the open. The open does not
// need LANDLOCK_ACCESS_FS_TRUNCATE, even with O_TRUNC, but a writable new file
// description may truncate the new file only if the domain grants it on parent
// (see FileDescription.landlockDeniedAccess).
//
// The check must pass before the file is created, while the name is known to
// be free, so that a denied open creates nothing.
//
// Preconditions: parent is a dentry of rp.Mount()'s filesystem. The caller
// holds a reference on parent.
func (rp *ResolvingPath) CheckLandlockCreateOpen(ctx context.Context, parent *Dentry, opts *OpenOptions) error {
	if rp.creds == nil || rp.creds.LandlockDomain == nil {
		return nil
	}
	return rp.checkLandlockCreateOpen(ctx, parent, opts)
}

// checkLandlockCreateOpen is not inlined, so that CheckLandlockCreateOpen is
// inlined into its callers.
//
//go:noinline
func (rp *ResolvingPath) checkLandlockCreateOpen(ctx context.Context, parent *Dentry, opts *OpenOptions) error {
	dom := LandlockDomainOf(rp.creds)
	if dom == nil {
		return nil
	}
	accessFS := linux.LANDLOCK_ACCESS_FS_MAKE_REG | landlockAccessFSForOpen(opts, false /* isDir */)
	if MayWriteFileWithOpenFlags(opts.Flags) {
		if _, err := rp.checkLandlockOpenRegular(ctx, dom, parent, accessFS); err != nil {
			return err
		}
		rp.flags |= rpflagsLandlockChecked
		return nil
	}
	if err := rp.checkLandlock(ctx, dom, parent, accessFS); err != nil {
		return err
	}
	rp.setLandlockDeniedFDAccess(landlockFDAccessFS)
	return nil
}
