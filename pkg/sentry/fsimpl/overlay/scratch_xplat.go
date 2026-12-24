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

package overlay

import (
	"strings"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/sentry/kernel/auth"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
)

// scratchFilterAccess drops MayWrite on regular files, directories, and
// symlinks when FilesystemOptions.Scratch is enabled because mutations target
// the upper layer. Special files (FIFOs, sockets, devices) keep normal write
// checks because opening them reaches live endpoints directly.
func (d *dentry) scratchFilterAccess(ats vfs.AccessTypes) vfs.AccessTypes {
	if d.fs.opts.Scratch && !linux.FileMode(d.mode.Load()).IsSpecialFile() {
		ats &^= vfs.MayWrite
	}
	return ats
}

// checkBoundEndpointPermissions checks Unix socket connect permissions without
// applying the Scratch write bypass, because connecting reaches the bound
// endpoint on the lower or upper layer rather than copying up.
func (d *dentry) checkBoundEndpointPermissions(creds *auth.Credentials) error {
	return vfs.GenericCheckPermissions(
		creds,
		vfs.MayWrite,
		linux.FileMode(d.mode.Load()),
		d.accessACL.Load(),
		auth.KUID(d.uid.Load()),
		auth.KGID(d.gid.Load()),
	)
}

// checkSetStatPermissions validates metadata permissions, honoring
// FilesystemOptions.Scratch on non-special files for operations that require
// only file write permission (truncate and UTIME_NOW timestamp updates) while
// preserving owner checks (chmod, chown, explicit timestamps) and SGID
// clearing.
func (d *dentry) checkSetStatPermissions(creds *auth.Credentials, opts *vfs.SetStatOptions) error {
	mode := linux.FileMode(d.mode.Load())
	kuid := auth.KUID(d.uid.Load())
	kgid := auth.KGID(d.gid.Load())
	if !d.fs.opts.Scratch || mode.IsSpecialFile() {
		return vfs.CheckSetStatPermissions(creds, opts, mode, d.accessACL.Load(), kuid, kgid)
	}
	checkOpts := *opts
	checkOpts.NeedWritePerm = false
	if checkOpts.Stat.Mask&(linux.STATX_ATIME|linux.STATX_MTIME|linux.STATX_CTIME) != 0 && !vfs.CanActAsOwner(creds, kuid) {
		if (checkOpts.Stat.Mask&linux.STATX_ATIME == 0 || checkOpts.Stat.Atime.Nsec == linux.UTIME_NOW) &&
			(checkOpts.Stat.Mask&linux.STATX_MTIME == 0 || checkOpts.Stat.Mtime.Nsec == linux.UTIME_NOW) &&
			(checkOpts.Stat.Mask&linux.STATX_CTIME == 0 || checkOpts.Stat.Ctime.Nsec == linux.UTIME_NOW) {
			checkOpts.Stat.Mask &^= linux.STATX_ATIME | linux.STATX_MTIME | linux.STATX_CTIME
		}
	}
	if err := vfs.CheckSetStatPermissions(creds, &checkOpts, mode, d.accessACL.Load(), kuid, kgid); err != nil {
		return err
	}
	opts.Stat.Mode = checkOpts.Stat.Mode
	return nil
}

// checkSetStat validates metadata changes and enforces RLIMIT_FSIZE, honoring
// FilesystemOptions.Scratch via checkSetStatPermissions.
func (d *dentry) checkSetStat(ctx context.Context, creds *auth.Credentials, opts *vfs.SetStatOptions) error {
	if err := d.checkSetStatPermissions(creds, opts); err != nil {
		return err
	}
	return vfs.CheckSetStatSizeLimit(ctx, opts)
}

// checkLinkPermissions validates hard-link creation on d. Without Scratch mode,
// it delegates directly to vfs.MayLink. Under Scratch mode, it enforces owner,
// S_IFREG, no S_ISUID, no S_ISGID+S_IXGRP, and MayRead. It relaxes only
// MayWrite before copying up and linking on the upper layer.
func (d *dentry) checkLinkPermissions(creds *auth.Credentials, mode linux.FileMode) error {
	kuid := auth.KUID(d.uid.Load())
	kgid := auth.KGID(d.gid.Load())
	if !d.fs.opts.Scratch {
		return vfs.MayLink(creds, mode, d.accessACL.Load(), kuid, kgid)
	}
	if vfs.CanActAsOwner(creds, kuid) {
		return nil
	}
	const sgidExec = linux.ModeSetGID | linux.ModeGroupExec
	if mode.FileType() != linux.S_IFREG || mode&linux.ModeSetUID != 0 || mode&sgidExec == sgidExec {
		return linuxerr.EPERM
	}
	if err := vfs.GenericCheckPermissions(creds, vfs.MayRead, mode, d.accessACL.Load(), kuid, kgid); err != nil {
		return linuxerr.EPERM
	}
	return nil
}

// scratchClearPrivsOnWriteOpen clears S_ISUID, S_ISGID, and
// security.capability from a copied-up regular file when an unprivileged
// caller opens it for write or truncation under Scratch mode. This closes
// privilege escalation through O_TRUNC, fallocate, and MAP_SHARED writes.
//
// Preconditions:
//   - d.fs.renameMu must be held for reading.
//   - d must be a copied-up regular file and the caller must hold a ref on d.
func (d *dentry) scratchClearPrivsOnWriteOpen(ctx context.Context, creds *auth.Credentials) error {
	if !d.fs.opts.Scratch || !d.isRegularFile() {
		return nil
	}
	d.copyMu.Lock()
	defer d.copyMu.Unlock()
	if !d.upperVD.Ok() {
		return nil
	}
	mode := d.mode.Load()
	kuid := auth.KUID(d.uid.Load())
	kgid := auth.KGID(d.gid.Load())
	vfsObj := d.fs.vfsfs.VirtualFilesystem()
	upperPop := vfs.PathOperation{Root: d.upperVD, Start: d.upperVD}
	// Clear S_ISUID/S_ISGID whenever the caller lacks CAP_FSETID or Scratch
	// bypassed missing DAC write permission. Always strip security.capability,
	// which CAP_FSETID never preserves on Linux (fs/inode.c:file_remove_privs).
	clearSetid := !creds.HasCapabilityOnFile(linux.CAP_FSETID, kuid, kgid) ||
		vfs.GenericCheckPermissions(creds, vfs.MayWrite, linux.FileMode(mode), d.accessACL.Load(), kuid, kgid) != nil
	if clearSetid {
		if cleared := vfs.ClearSUIDAndSGID(mode); cleared != mode {
			if err := vfsObj.SetStatAt(ctx, d.fs.creds, &upperPop, &vfs.SetStatOptions{
				Stat: linux.Statx{
					Mask: linux.STATX_MODE,
					Mode: uint16(cleared &^ linux.S_IFMT),
				},
				ClearPrivs: true,
			}); err != nil {
				return err
			}
			d.mode.Store(cleared)
			return nil
		}
	}
	if err := vfsObj.RemoveXattrAt(ctx, d.fs.creds, &upperPop, linux.XATTR_SECURITY_CAPABILITY); err != nil &&
		!linuxerr.Equals(linuxerr.ENODATA, err) && !linuxerr.Equals(linuxerr.EOPNOTSUPP, err) {
		return err
	}
	return nil
}

// scratchCreateMode strips S_ISGID when creating a regular file inside a
// setgid directory whose group does not belong to the unprivileged caller
// (CVE-2018-13405).
func (d *dentry) scratchCreateMode(creds *auth.Credentials, mode linux.FileMode, sgidSet bool) linux.FileMode {
	if sgidSet && vfs.ShouldClearSGID(creds, mode, creds.FilesystemKUID, auth.KGID(d.gid.Load())) {
		mode &^= linux.S_ISGID
	}
	return mode
}

// scratchUpperCtx attaches the overlay filesystem's mounter credentials for
// upper-layer operations (wrappedFD.SetStat, LinkAt) after overlay validation
// passes under Scratch mode.
func (d *dentry) scratchUpperCtx(ctx context.Context) context.Context {
	if !d.fs.opts.Scratch {
		return ctx
	}
	return auth.ContextWithCredentials(ctx, d.fs.creds)
}

// scratchXattrAllowsWriteBypass reports whether name is in the user.* extended
// attribute namespace on a non-special file, whose file-write check Scratch
// mode relaxes. Privileged namespaces (security.*, trusted.*, system.*) always
// enforce real caller permissions and credentials.
func (d *dentry) scratchXattrAllowsWriteBypass(name string) bool {
	return d.fs.opts.Scratch && !linux.FileMode(d.mode.Load()).IsSpecialFile() && strings.HasPrefix(name, linux.XATTR_USER_PREFIX)
}

func (d *dentry) checkXattrFilePermissions(creds *auth.Credentials, name string, ats vfs.AccessTypes, mode linux.FileMode, kuid auth.KUID, kgid auth.KGID) error {
	if d.scratchXattrAllowsWriteBypass(name) {
		ats &^= vfs.MayWrite
		if ats == 0 {
			return nil
		}
	}
	return vfs.GenericCheckPermissions(creds, ats, mode, d.accessACL.Load(), kuid, kgid)
}

// scratchXattrUpperCreds returns the overlay mounter's credentials for upper
// user.* xattr writes after checkXattrPermissions passes in Scratch mode, so
// the upper layer does not reject mutations on copied-up read-only lower files.
func (d *dentry) scratchXattrUpperCreds(creds *auth.Credentials, name string) *auth.Credentials {
	if d.scratchXattrAllowsWriteBypass(name) {
		return d.fs.creds
	}
	return creds
}
