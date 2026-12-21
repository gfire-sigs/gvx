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

package ext4lite

import (
	"testing"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
)

// TestMissingNameLookupBeforeWriteCheck checks the order of the checks of
// unlink, rmdir, and rename. Linux looks up the name first, so a missing name
// gives ENOENT even in a folder without write permission. The write check
// comes after the lookup and gives EACCES for a name that exists.
func TestMissingNameLookupBeforeWriteCheck(t *testing.T) {
	e := newEnv(t)
	e.mustMkdir("locked")
	e.writeFile("locked/present", []byte("x"))
	e.mustMkdir("locked/subdir")
	if err := e.setStat("locked", linux.Statx{Mask: linux.STATX_MODE, Mode: 0o555}); err != nil {
		t.Fatal(err)
	}
	user := userCreds(1000, 1000)

	err := e.vfsObj.UnlinkAt(e.ctx, user, e.pop("locked/missing"))
	wantErrno(t, "unlink of a missing name", err, linuxerr.ENOENT)
	err = e.vfsObj.UnlinkAt(e.ctx, user, e.pop("locked/present"))
	wantErrno(t, "unlink of an existing name", err, linuxerr.EACCES)

	err = e.vfsObj.RmdirAt(e.ctx, user, e.pop("locked/missing"))
	wantErrno(t, "rmdir of a missing name", err, linuxerr.ENOENT)
	err = e.vfsObj.RmdirAt(e.ctx, user, e.pop("locked/subdir"))
	wantErrno(t, "rmdir of an existing name", err, linuxerr.EACCES)

	err = e.vfsObj.RenameAt(e.ctx, user, e.pop("locked/missing"), e.pop("locked/new"), &vfs.RenameOptions{})
	wantErrno(t, "rename of a missing source", err, linuxerr.ENOENT)
	err = e.vfsObj.RenameAt(e.ctx, user, e.pop("locked/present"), e.pop("locked/moved"), &vfs.RenameOptions{})
	wantErrno(t, "rename of an existing source", err, linuxerr.EACCES)

	// The entries of the folder stay as they were.
	if got := e.readdir("locked"); len(got) != 2 || got[0] != "present" || got[1] != "subdir" {
		t.Fatalf("readdir after the refused calls = %v", got)
	}
}

// TestMissingNameNeedsSearchPermission checks that the search permission of the
// parent comes first. A folder without search permission gives EACCES, even for
// a name that does not exist.
func TestMissingNameNeedsSearchPermission(t *testing.T) {
	e := newEnv(t)
	e.mustMkdir("closed")
	if err := e.setStat("closed", linux.Statx{Mask: linux.STATX_MODE, Mode: 0o600}); err != nil {
		t.Fatal(err)
	}
	user := userCreds(1000, 1000)
	wantErrno(t, "unlink in a folder without search permission", e.vfsObj.UnlinkAt(e.ctx, user, e.pop("closed/missing")), linuxerr.EACCES)
	wantErrno(t, "rmdir in a folder without search permission", e.vfsObj.RmdirAt(e.ctx, user, e.pop("closed/missing")), linuxerr.EACCES)
	wantErrno(t, "rename in a folder without search permission", e.vfsObj.RenameAt(e.ctx, user, e.pop("closed/missing"), e.pop("closed/new"), &vfs.RenameOptions{}), linuxerr.EACCES)
}

// TestMissingNameWithWritePermission checks that a caller with write permission
// keeps the present results: ENOENT for a missing name, and success for an
// existing name.
func TestMissingNameWithWritePermission(t *testing.T) {
	e := newEnv(t)
	e.mustMkdir("open")
	e.writeFile("open/present", []byte("x"))
	e.mustMkdir("open/subdir")
	if err := e.setStat("open", linux.Statx{Mask: linux.STATX_MODE, Mode: 0o777}); err != nil {
		t.Fatal(err)
	}
	user := userCreds(1000, 1000)
	wantErrno(t, "unlink of a missing name", e.vfsObj.UnlinkAt(e.ctx, user, e.pop("open/missing")), linuxerr.ENOENT)
	wantErrno(t, "rmdir of a missing name", e.vfsObj.RmdirAt(e.ctx, user, e.pop("open/missing")), linuxerr.ENOENT)
	wantErrno(t, "rename of a missing source", e.vfsObj.RenameAt(e.ctx, user, e.pop("open/missing"), e.pop("open/new"), &vfs.RenameOptions{}), linuxerr.ENOENT)
	if err := e.vfsObj.UnlinkAt(e.ctx, user, e.pop("open/present")); err != nil {
		t.Fatalf("unlink of an existing name: %v", err)
	}
	if err := e.vfsObj.RmdirAt(e.ctx, user, e.pop("open/subdir")); err != nil {
		t.Fatalf("rmdir of an existing name: %v", err)
	}
}

// TestMissingNameDotNamesUnlinkEISDIRAndRmdirEINVAL checks that unlink of "."
// gives EISDIR and that rmdir of "." gives EINVAL, before any write check, as
// Linux does.
func TestMissingNameDotNamesUnlinkEISDIRAndRmdirEINVAL(t *testing.T) {
	e := newEnv(t)
	e.mustMkdir("locked")
	if err := e.setStat("locked", linux.Statx{Mask: linux.STATX_MODE, Mode: 0o555}); err != nil {
		t.Fatal(err)
	}
	user := userCreds(1000, 1000)
	wantErrno(t, "unlink of dot", e.vfsObj.UnlinkAt(e.ctx, user, e.pop("locked/.")), linuxerr.EISDIR)
	wantErrno(t, "rmdir of dot", e.vfsObj.RmdirAt(e.ctx, user, e.pop("locked/.")), linuxerr.EINVAL)
}

// TestMissingNameReadOnlyVolumeGivesEROFS checks that a read-only volume gives
// EROFS before ENOENT, as Linux does for unlink and rmdir.
func TestMissingNameReadOnlyVolumeGivesEROFS(t *testing.T) {
	e := newEnv(t)
	e.mustMkdir("locked")
	if err := e.setStat("locked", linux.Statx{Mask: linux.STATX_MODE, Mode: 0o555}); err != nil {
		t.Fatal(err)
	}
	e.unmount()
	ro := openEnv(t, e.path, VolumeOptions{ReadOnly: true}, vfs.MountOptions{})
	user := userCreds(1000, 1000)
	wantErrno(t, "unlink of a missing name", ro.vfsObj.UnlinkAt(ro.ctx, user, ro.pop("locked/missing")), linuxerr.EROFS)
	wantErrno(t, "rmdir of a missing name", ro.vfsObj.RmdirAt(ro.ctx, user, ro.pop("locked/missing")), linuxerr.EROFS)
	wantErrno(t, "unlink of a missing name by root", ro.unlink("locked/missing"), linuxerr.EROFS)
	wantErrno(t, "rename of a missing source", ro.vfsObj.RenameAt(ro.ctx, user, ro.pop("locked/missing"), ro.pop("locked/new"), &vfs.RenameOptions{}), linuxerr.EROFS)
}

// TestUnlinkWithTrailingSlashReturnsENOTDIRWithoutWritePermission verifies that a trailing slash
// gives ENOTDIR for a file, and EISDIR for a directory, before the write permission test.
func TestUnlinkWithTrailingSlashReturnsENOTDIRWithoutWritePermission(t *testing.T) {
	e := newEnv(t)
	e.mustMkdir("locked")
	e.writeFile("locked/file", []byte("x"))
	e.mustMkdir("locked/sub")
	if err := e.setStat("locked", linux.Statx{Mask: linux.STATX_MODE, Mode: 0o555}); err != nil {
		t.Fatal(err)
	}
	user := userCreds(1000, 1000)
	wantErrno(t, "unlink of a file with a trailing slash", e.vfsObj.UnlinkAt(e.ctx, user, e.pop("locked/file/")), linuxerr.ENOTDIR)
	wantErrno(t, "unlink of a directory with a trailing slash", e.vfsObj.UnlinkAt(e.ctx, user, e.pop("locked/sub/")), linuxerr.EISDIR)
}
