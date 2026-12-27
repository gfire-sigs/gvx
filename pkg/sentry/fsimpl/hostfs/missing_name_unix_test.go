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

//go:build !windows

package hostfs

import (
	"os"
	"testing"

	gvcontext "z.gfire.dev/gvx/pkg/context"
	gverrors "z.gfire.dev/gvx/pkg/errors"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/sentry/kernel/auth"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
)

// missingNameGuestUID is the guest user of the missing-name tests. The host
// entries belong to the test process, so this user is "other" for each of them.
func missingNameGuestUID() auth.KUID {
	uid := 65534
	if os.Getuid() == uid || os.Getgid() == uid {
		uid = 65533
	}
	return auth.KUID(uid)
}

// newMissingNameEnv creates the test tree on the host, before the first guest
// lookup, so that no cached metadata is stale. The directory dir has the mode
// dirMode, and it holds the file file and the directory sub. The sticky
// directory tmp holds the file tfile. The host process owns every entry, so a
// dirMode that denies the owner a right also makes the host refuse the call,
// and the test then cannot show the guest check alone. Use 0o755 for a caller
// without write permission, and 0o700 for a caller without search permission.
// The guest user is "other", so it gets no right of the owner.
func newMissingNameEnv(t *testing.T, dirMode os.FileMode) *env {
	t.Helper()
	e := newEnv(t)
	mustHostMkdir(t, e.host("dir"))
	mustHostWrite(t, e.host("dir/file"))
	mustHostMkdir(t, e.host("dir/sub"))
	mustHostMkdir(t, e.host("tmp"))
	mustHostWrite(t, e.host("tmp/tfile"))
	if err := os.Chmod(e.host("tmp"), os.ModeSticky|0o777); err != nil {
		t.Fatalf("chmod tmp: %v", err)
	}
	// The directories wdir and udir are writable for every user. The file own
	// lies in udir.
	mustHostMkdir(t, e.host("wdir"))
	mustHostMkdir(t, e.host("udir"))
	mustHostWrite(t, e.host("udir/own"))
	for _, p := range []string{"wdir", "udir"} {
		if err := os.Chmod(e.host(p), 0o777); err != nil {
			t.Fatalf("chmod %s: %v", p, err)
		}
	}
	if err := os.Chmod(e.host("dir"), dirMode); err != nil {
		t.Fatalf("chmod dir: %v", err)
	}
	// Restore the mode before the cleanup of the temporary directory, which
	// cannot remove entries from a directory without search permission.
	t.Cleanup(func() {
		if err := os.Chmod(e.host("dir"), 0o755); err != nil {
			t.Errorf("restore dir mode: %v", err)
		}
	})
	return e
}

func mustHostMkdir(t *testing.T, p string) {
	t.Helper()
	if err := os.Mkdir(p, 0o755); err != nil {
		t.Fatalf("Mkdir(%s): %v", p, err)
	}
}

func mustHostWrite(t *testing.T, p string) {
	t.Helper()
	if err := os.WriteFile(p, []byte("data"), 0o644); err != nil {
		t.Fatalf("WriteFile(%s): %v", p, err)
	}
}

// newReadOnlyEnv mounts the workspace of e read-only at the VFS level. The
// mount gives EROFS before the lookup of a name, so the workspace stays
// unchanged.
func newReadOnlyEnv(t *testing.T, e *env) *env {
	t.Helper()
	ctx := gvcontext.Background()
	mntns, err := e.vfsObj.NewMountNamespace(ctx, e.creds, "", Name, &vfs.MountOptions{
		ReadOnly: true,
		GetFilesystemOptions: vfs.GetFilesystemOptions{
			InternalData: InternalFilesystemOptions{Workspace: e.ws},
		},
	}, nil)
	if err != nil {
		t.Fatalf("NewMountNamespace(read-only hostfs): %v", err)
	}
	t.Cleanup(func() { mntns.DecRef(ctx) })
	ro := *e
	ro.ctx = cookieContext{vfs.WithMountNamespace(ctx, mntns)}
	ro.root = mntns.Root(ro.ctx)
	t.Cleanup(func() { ro.root.DecRef(ro.ctx) })
	return &ro
}

func unlinkWith(e *env, creds *auth.Credentials, p string) error {
	return e.vfsObj.UnlinkAt(e.ctx, creds, e.pop(p))
}

func rmdirWith(e *env, creds *auth.Credentials, p string) error {
	return e.vfsObj.RmdirAt(e.ctx, creds, e.pop(p))
}

func renameWith(e *env, creds *auth.Credentials, oldPath, newPath string) error {
	return e.vfsObj.RenameAt(e.ctx, creds, e.pop(oldPath), e.pop(newPath), &vfs.RenameOptions{})
}

// wantMissingNameErrno fails the test when err is not want.
func wantMissingNameErrno(t *testing.T, what string, err error, want *gverrors.Error) {
	t.Helper()
	if !linuxerr.Equals(want, err) {
		t.Errorf("%s = %v, want %v", what, err, want)
	}
}

// TestMissingNameReturnsENOENTWithoutWritePermission verifies that unlink, rmdir,
// and rename give ENOENT for a missing name in a directory that the caller can
// search but not write. An existing name still gives EACCES.
func TestMissingNameReturnsENOENTWithoutWritePermission(t *testing.T) {
	e := newMissingNameEnv(t, 0o755)
	user := e.userCreds(missingNameGuestUID())
	wantMissingNameErrno(t, "unlink of a missing name", unlinkWith(e, user, "dir/missing"), linuxerr.ENOENT)
	wantMissingNameErrno(t, "rmdir of a missing name", rmdirWith(e, user, "dir/missing"), linuxerr.ENOENT)
	wantMissingNameErrno(t, "rename of a missing name", renameWith(e, user, "dir/missing", "dir/other"), linuxerr.ENOENT)

	wantMissingNameErrno(t, "unlink of an existing file", unlinkWith(e, user, "dir/file"), linuxerr.EACCES)
	wantMissingNameErrno(t, "rmdir of an existing directory", rmdirWith(e, user, "dir/sub"), linuxerr.EACCES)
	wantMissingNameErrno(t, "rename of an existing file", renameWith(e, user, "dir/file", "dir/moved"), linuxerr.EACCES)
	if _, err := e.stat("dir/file"); err != nil {
		t.Errorf("dir/file after the refused operations: %v", err)
	}
}

// TestMissingNameWithoutSearchPermissionReturnsEACCES verifies that a caller
// without search permission on the directory gives EACCES, even for a missing
// name. The host owner keeps search permission, so the host lookup succeeds,
// and only the guest check can refuse the call.
func TestMissingNameWithoutSearchPermissionReturnsEACCES(t *testing.T) {
	e := newMissingNameEnv(t, 0o700)
	user := e.userCreds(missingNameGuestUID())
	wantMissingNameErrno(t, "unlink of a missing name", unlinkWith(e, user, "dir/missing"), linuxerr.EACCES)
	wantMissingNameErrno(t, "rmdir of a missing name", rmdirWith(e, user, "dir/missing"), linuxerr.EACCES)
	wantMissingNameErrno(t, "rename of a missing name", renameWith(e, user, "dir/missing", "dir/other"), linuxerr.EACCES)
	wantMissingNameErrno(t, "unlink of an existing file", unlinkWith(e, user, "dir/file"), linuxerr.EACCES)
}

// TestWritePermissionKeepsDeleteOutcomes verifies the outcomes of a caller that
// can write the directory. A missing name gives ENOENT, the type tests give
// ENOTDIR and EISDIR, the sticky bit gives EPERM, and a valid request succeeds.
func TestWritePermissionKeepsDeleteOutcomes(t *testing.T) {
	e := newMissingNameEnv(t, 0o777)
	user := e.userCreds(missingNameGuestUID())
	wantMissingNameErrno(t, "unlink of a missing name", unlinkWith(e, user, "dir/missing"), linuxerr.ENOENT)
	wantMissingNameErrno(t, "rmdir of a missing name", rmdirWith(e, user, "dir/missing"), linuxerr.ENOENT)
	wantMissingNameErrno(t, "rename of a missing name", renameWith(e, user, "dir/missing", "dir/other"), linuxerr.ENOENT)
	wantMissingNameErrno(t, "rmdir of a file", rmdirWith(e, user, "dir/file"), linuxerr.ENOTDIR)
	wantMissingNameErrno(t, "unlink of a directory", unlinkWith(e, user, "dir/sub"), linuxerr.EISDIR)
	wantMissingNameErrno(t, "unlink in a sticky directory", unlinkWith(e, user, "tmp/tfile"), linuxerr.EPERM)

	if err := unlinkWith(e, user, "dir/file"); err != nil {
		t.Errorf("unlink of an existing file = %v, want success", err)
	}
	if err := rmdirWith(e, user, "dir/sub"); err != nil {
		t.Errorf("rmdir of an empty directory = %v, want success", err)
	}
}

// TestReadOnlyMountReturnsEROFSBeforeENOENT verifies that a read-only mount gives
// EROFS before the lookup of the name, as Linux does, even for a caller without
// write permission on the root and for a missing name.
func TestReadOnlyMountReturnsEROFSBeforeENOENT(t *testing.T) {
	e := newEnv(t)
	ro := newReadOnlyEnv(t, e)
	user := ro.userCreds(missingNameGuestUID())
	wantMissingNameErrno(t, "unlink of a missing name", unlinkWith(ro, user, "missing"), linuxerr.EROFS)
	wantMissingNameErrno(t, "rmdir of a missing name", rmdirWith(ro, user, "missing"), linuxerr.EROFS)
	wantMissingNameErrno(t, "rename of a missing name", renameWith(ro, user, "missing", "other"), linuxerr.EROFS)
}

// TestRenameOfExistingNameNeedsWriteOnBothFolders verifies that rename gives
// EACCES for an existing name when the caller cannot write the source folder,
// and when the caller cannot write the destination folder. The two folders
// differ, so the write test of each folder runs. A rename between two folders
// that the caller can write succeeds.
func TestRenameOfExistingNameNeedsWriteOnBothFolders(t *testing.T) {
	e := newMissingNameEnv(t, 0o755)
	user := e.userCreds(missingNameGuestUID())
	wantMissingNameErrno(t, "rename out of a folder without write permission", renameWith(e, user, "dir/file", "wdir/moved"), linuxerr.EACCES)
	wantMissingNameErrno(t, "rename into a folder without write permission", renameWith(e, user, "udir/own", "dir/moved"), linuxerr.EACCES)
	for _, p := range []string{"dir/file", "udir/own"} {
		if _, err := e.stat(p); err != nil {
			t.Errorf("%s after the refused rename: %v", p, err)
		}
	}
	if err := renameWith(e, user, "udir/own", "wdir/own"); err != nil {
		t.Errorf("rename between two writable folders = %v, want success", err)
	}
}

// TestUnlinkWithTrailingSlashReturnsENOTDIRWithoutWritePermission verifies that
// a trailing slash after a file gives ENOTDIR before the write permission test,
// as Linux does. A trailing slash after a directory gives EISDIR.
func TestUnlinkWithTrailingSlashReturnsENOTDIRWithoutWritePermission(t *testing.T) {
	e := newMissingNameEnv(t, 0o755)
	user := e.userCreds(missingNameGuestUID())
	wantMissingNameErrno(t, "unlink of a file with a trailing slash", unlinkWith(e, user, "dir/file/"), linuxerr.ENOTDIR)
	wantMissingNameErrno(t, "unlink of a directory with a trailing slash", unlinkWith(e, user, "dir/sub/"), linuxerr.EISDIR)
}
