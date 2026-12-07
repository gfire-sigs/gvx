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
	"z.gfire.dev/gvx/pkg/sentry/kernel/auth"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
)

// scratchFilterAccess drops MayWrite when FilesystemOptions.Scratch is enabled
// because every filesystem mutation targets the private upper layer. Read and
// execute checks remain enforced against the underlying mode, ACL, and owner.
func (d *dentry) scratchFilterAccess(ats vfs.AccessTypes) vfs.AccessTypes {
	if d.fs.opts.Scratch {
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

// checkSetStat validates metadata changes, honoring FilesystemOptions.Scratch
// for operations that require only file write permission (truncate and
// UTIME_NOW timestamp updates) while preserving RLIMIT_FSIZE, owner checks
// (chmod, chown, explicit timestamps), and SGID clearing.
func (d *dentry) checkSetStat(ctx context.Context, creds *auth.Credentials, opts *vfs.SetStatOptions) error {
	mode := linux.FileMode(d.mode.Load())
	kuid := auth.KUID(d.uid.Load())
	kgid := auth.KGID(d.gid.Load())
	if !d.fs.opts.Scratch {
		return vfs.CheckSetStat(ctx, creds, opts, mode, d.accessACL.Load(), kuid, kgid)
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
	if err := vfs.CheckSetStat(ctx, creds, &checkOpts, mode, d.accessACL.Load(), kuid, kgid); err != nil {
		return err
	}
	opts.Stat.Mode = checkOpts.Stat.Mode
	return nil
}

// scratchUpperCtx attaches the overlay filesystem's mounter credentials for
// upper-layer FD operations (such as wrappedFD.SetStat) after checkSetStat has
// validated the caller under Scratch mode.
func (d *dentry) scratchUpperCtx(ctx context.Context) context.Context {
	if !d.fs.opts.Scratch {
		return ctx
	}
	return auth.ContextWithCredentials(ctx, d.fs.creds)
}

// scratchXattrAllowsWriteBypass reports whether name is in the user.* extended
// attribute namespace, whose file-write check Scratch mode relaxes. Privileged
// namespaces (security.*, trusted.*, system.*) always enforce real caller
// permissions and credentials.
func (d *dentry) scratchXattrAllowsWriteBypass(name string) bool {
	return d.fs.opts.Scratch && strings.HasPrefix(name, linux.XATTR_USER_PREFIX)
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
