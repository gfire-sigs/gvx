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
	"testing"

	"z.gfire.dev/gvx/pkg/abi/linux"
	gvcontext "z.gfire.dev/gvx/pkg/context"
	gverrors "z.gfire.dev/gvx/pkg/errors"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/fspath"
	"z.gfire.dev/gvx/pkg/sentry/fsimpl/tmpfs"
	"z.gfire.dev/gvx/pkg/sentry/kernel/auth"
	"z.gfire.dev/gvx/pkg/sentry/uniqueid"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
)

// missingNameUID owns the directory of the write tests. It is a user, not root.
const missingNameUID = auth.KUID(1000)

// missingNameOverlay is an overlay mount of a lower layer that holds the test
// tree. The upper layer starts empty, so a mutation copies up first.
type missingNameOverlay struct {
	t     *testing.T
	ctx   gvcontext.Context
	vfs   *vfs.VirtualFilesystem
	admin *auth.Credentials
	user  *auth.Credentials
	lower vfs.VirtualDentry
	root  vfs.VirtualDentry
}

// newMissingNameOverlay builds the test tree in the lower layer and mounts the
// overlay on it. The directory dir has the owner dirUID and the mode dirPerm.
// The directory dir holds the file file and the directory sub. The sticky
// directory tmp holds the file tfile, and root owns both.
func newMissingNameOverlay(t *testing.T, dirUID auth.KUID, dirPerm uint16, readOnly bool) *missingNameOverlay {
	t.Helper()
	mf := newSavableMemoryFile(t)
	admin := auth.NewRootCredentials(auth.NewRootUserNamespace())
	ctx, _ := newSavableOverlayContext(t, mf, admin)
	// Rename generates an inotify cookie, which the context must supply.
	ctx = gvcontext.WithValues(ctx, map[any]any{uniqueid.CtxInotifyCookie: uint32(1)})

	vfsObj := &vfs.VirtualFilesystem{}
	if err := vfsObj.Init(ctx); err != nil {
		t.Fatalf("VirtualFilesystem.Init: %v", err)
	}
	t.Cleanup(func() { vfsObj.Release(ctx) })
	vfsObj.MustRegisterFilesystemType(tmpfs.Name, tmpfs.FilesystemType{}, &vfs.RegisterFilesystemTypeOptions{AllowUserMount: true})
	vfsObj.MustRegisterFilesystemType(Name, FilesystemType{}, &vfs.RegisterFilesystemTypeOptions{AllowUserMount: true})

	lowerRoot := mountDisconnectedRoot(t, ctx, vfsObj, admin, tmpfs.Name, &vfs.MountOptions{})
	upperRoot := mountDisconnectedRoot(t, ctx, vfsObj, admin, tmpfs.Name, &vfs.MountOptions{})
	lowerRef := lowerRoot
	lowerRef.IncRef()
	upperRef := upperRoot
	upperRef.IncRef()
	m := &missingNameOverlay{
		t:     t,
		ctx:   ctx,
		vfs:   vfsObj,
		admin: admin,
		user:  auth.NewUserCredentials(missingNameUID, auth.KGID(missingNameUID), nil, nil, auth.NewRootUserNamespace()),
		lower: lowerRoot,
	}
	m.buildTree(dirUID, dirPerm)

	// A mount namespace in the context lets unlink and rmdir release the mount.
	mntns, err := vfsObj.NewMountNamespace(ctx, admin, "", Name, &vfs.MountOptions{
		ReadOnly: readOnly,
		GetFilesystemOptions: vfs.GetFilesystemOptions{
			InternalData: FilesystemOptions{
				UpperRoot:   upperRef,
				LowerRoots:  []vfs.VirtualDentry{lowerRef},
				DirDevMajor: 254,
				DirDevMinor: 9,
			},
		},
	}, nil)
	if err != nil {
		lowerRef.DecRef(ctx)
		upperRef.DecRef(ctx)
		t.Fatalf("NewMountNamespace(overlay): %v", err)
	}
	t.Cleanup(func() { mntns.DecRef(ctx) })
	m.ctx = vfs.WithMountNamespace(ctx, mntns)
	m.root = mntns.Root(m.ctx)
	t.Cleanup(func() { m.root.DecRef(m.ctx) })
	t.Cleanup(func() { lowerRoot.DecRef(ctx) })
	t.Cleanup(func() { upperRoot.DecRef(ctx) })
	return m
}

// buildTree creates the test tree in the lower layer. Root creates each
// entry, and the owner and the mode of dir are set last. The directory wdir
// is writable for the user. The directory udir is writable for the user and
// holds the file own, which the user owns.
func (m *missingNameOverlay) buildTree(dirUID auth.KUID, dirPerm uint16) {
	m.t.Helper()
	m.mkdir("dir", 0, 0o755)
	m.create("dir/file", 0, 0o644)
	m.mkdir("dir/sub", 0, 0o755)
	m.chmod("dir", dirUID, dirPerm)
	m.mkdir("tmp", 0, 0o1777)
	m.create("tmp/tfile", 0, 0o644)
	m.mkdir("wdir", missingNameUID, 0o755)
	m.mkdir("udir", missingNameUID, 0o755)
	m.create("udir/own", missingNameUID, 0o644)
}

func (m *missingNameOverlay) pop(p string) *vfs.PathOperation {
	return &vfs.PathOperation{Root: m.lower, Start: m.lower, Path: fspath.Parse(p)}
}

func (m *missingNameOverlay) mkdir(p string, uid auth.KUID, perm uint16) {
	m.t.Helper()
	if err := m.vfs.MkdirAt(m.ctx, m.admin, m.pop(p), &vfs.MkdirOptions{Mode: 0o755}); err != nil {
		m.t.Fatalf("MkdirAt(%s): %v", p, err)
	}
	m.chmod(p, uid, perm)
}

func (m *missingNameOverlay) create(p string, uid auth.KUID, perm uint16) {
	m.t.Helper()
	fd, err := m.vfs.OpenAt(m.ctx, m.admin, m.pop(p), &vfs.OpenOptions{Flags: linux.O_CREAT | linux.O_WRONLY, Mode: 0o600})
	if err != nil {
		m.t.Fatalf("OpenAt(%s): %v", p, err)
	}
	fd.DecRef(m.ctx)
	m.chmod(p, uid, perm)
}

// chmod sets the owner and the permission bits of p in the lower layer.
func (m *missingNameOverlay) chmod(p string, uid auth.KUID, perm uint16) {
	m.t.Helper()
	stat := linux.Statx{Mask: linux.STATX_UID | linux.STATX_GID | linux.STATX_MODE, UID: uint32(uid), GID: uint32(uid), Mode: perm}
	if err := m.vfs.SetStatAt(m.ctx, m.admin, m.pop(p), &vfs.SetStatOptions{Stat: stat}); err != nil {
		m.t.Fatalf("SetStatAt(%s): %v", p, err)
	}
}

// overlayPop names p under the root of the overlay mount.
func (m *missingNameOverlay) overlayPop(p string) *vfs.PathOperation {
	return &vfs.PathOperation{Root: m.root, Start: m.root, Path: fspath.Parse(p)}
}

func (m *missingNameOverlay) unlink(creds *auth.Credentials, p string) error {
	return m.vfs.UnlinkAt(m.ctx, creds, m.overlayPop(p))
}

func (m *missingNameOverlay) rmdir(creds *auth.Credentials, p string) error {
	return m.vfs.RmdirAt(m.ctx, creds, m.overlayPop(p))
}

func (m *missingNameOverlay) rename(creds *auth.Credentials, oldPath, newPath string) error {
	return m.vfs.RenameAt(m.ctx, creds, m.overlayPop(oldPath), m.overlayPop(newPath), &vfs.RenameOptions{})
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
	m := newMissingNameOverlay(t, auth.RootKUID, 0o555, false)
	user := m.user
	wantMissingNameErrno(t, "unlink of a missing name", m.unlink(user, "dir/missing"), linuxerr.ENOENT)
	wantMissingNameErrno(t, "rmdir of a missing name", m.rmdir(user, "dir/missing"), linuxerr.ENOENT)
	wantMissingNameErrno(t, "rename of a missing name", m.rename(user, "dir/missing", "dir/other"), linuxerr.ENOENT)

	wantMissingNameErrno(t, "unlink of an existing file", m.unlink(user, "dir/file"), linuxerr.EACCES)
	wantMissingNameErrno(t, "rmdir of an existing directory", m.rmdir(user, "dir/sub"), linuxerr.EACCES)
	wantMissingNameErrno(t, "rename of an existing file", m.rename(user, "dir/file", "dir/moved"), linuxerr.EACCES)
	if _, err := m.vfs.StatAt(m.ctx, m.admin, m.overlayPop("dir/file"), &vfs.StatOptions{Mask: linux.STATX_TYPE}); err != nil {
		t.Errorf("dir/file after the refused operations: %v", err)
	}
}

// TestMissingNameWithoutSearchPermissionReturnsEACCES verifies that a caller
// without search permission on the directory gives EACCES, even for a missing
// name. The lookup does not run before the search permission test.
func TestMissingNameWithoutSearchPermissionReturnsEACCES(t *testing.T) {
	m := newMissingNameOverlay(t, auth.RootKUID, 0o000, false)
	user := m.user
	wantMissingNameErrno(t, "unlink of a missing name", m.unlink(user, "dir/missing"), linuxerr.EACCES)
	wantMissingNameErrno(t, "rmdir of a missing name", m.rmdir(user, "dir/missing"), linuxerr.EACCES)
	wantMissingNameErrno(t, "rename of a missing name", m.rename(user, "dir/missing", "dir/other"), linuxerr.EACCES)
	wantMissingNameErrno(t, "unlink of an existing file", m.unlink(user, "dir/file"), linuxerr.EACCES)
}

// TestWritePermissionKeepsDeleteOutcomes verifies the outcomes of a caller that
// can write the directory. A missing name gives ENOENT, the type tests give
// ENOTDIR and EISDIR, the sticky bit gives EPERM, and a valid request succeeds.
func TestWritePermissionKeepsDeleteOutcomes(t *testing.T) {
	m := newMissingNameOverlay(t, missingNameUID, 0o755, false)
	user := m.user
	wantMissingNameErrno(t, "unlink of a missing name", m.unlink(user, "dir/missing"), linuxerr.ENOENT)
	wantMissingNameErrno(t, "rmdir of a missing name", m.rmdir(user, "dir/missing"), linuxerr.ENOENT)
	wantMissingNameErrno(t, "rename of a missing name", m.rename(user, "dir/missing", "dir/other"), linuxerr.ENOENT)
	wantMissingNameErrno(t, "rmdir of a file", m.rmdir(user, "dir/file"), linuxerr.ENOTDIR)
	wantMissingNameErrno(t, "unlink of a directory", m.unlink(user, "dir/sub"), linuxerr.EISDIR)
	wantMissingNameErrno(t, "unlink in a sticky directory", m.unlink(user, "tmp/tfile"), linuxerr.EPERM)

	if err := m.unlink(user, "dir/file"); err != nil {
		t.Errorf("unlink of an existing file = %v, want success", err)
	}
	if err := m.rmdir(user, "dir/sub"); err != nil {
		t.Errorf("rmdir of an empty directory = %v, want success", err)
	}
}

// TestReadOnlyMountReturnsEROFSBeforeENOENT verifies that a read-only mount gives
// EROFS before the lookup of the name, as Linux does, even for a caller without
// write permission and for a missing name.
func TestReadOnlyMountReturnsEROFSBeforeENOENT(t *testing.T) {
	m := newMissingNameOverlay(t, auth.RootKUID, 0o555, true)
	user := m.user
	wantMissingNameErrno(t, "unlink of a missing name", m.unlink(user, "dir/missing"), linuxerr.EROFS)
	wantMissingNameErrno(t, "rmdir of a missing name", m.rmdir(user, "dir/missing"), linuxerr.EROFS)
	wantMissingNameErrno(t, "rename of a missing name", m.rename(user, "dir/missing", "dir/other"), linuxerr.EROFS)
	wantMissingNameErrno(t, "unlink of an existing file", m.unlink(user, "dir/file"), linuxerr.EROFS)
}

// TestRenameOfExistingNameNeedsWriteOnBothFolders verifies that rename gives
// EACCES for an existing name when the caller cannot write the source folder,
// and when the caller cannot write the destination folder. The two folders
// differ, so the write test of each folder runs. A rename between two folders
// that the caller can write succeeds.
func TestRenameOfExistingNameNeedsWriteOnBothFolders(t *testing.T) {
	m := newMissingNameOverlay(t, auth.RootKUID, 0o555, false)
	user := m.user
	wantMissingNameErrno(t, "rename out of a folder without write permission", m.rename(user, "dir/file", "wdir/moved"), linuxerr.EACCES)
	wantMissingNameErrno(t, "rename into a folder without write permission", m.rename(user, "udir/own", "dir/moved"), linuxerr.EACCES)
	for _, p := range []string{"dir/file", "udir/own"} {
		if _, err := m.vfs.StatAt(m.ctx, m.admin, m.overlayPop(p), &vfs.StatOptions{Mask: linux.STATX_TYPE}); err != nil {
			t.Errorf("%s after the refused rename: %v", p, err)
		}
	}
	if err := m.rename(user, "udir/own", "wdir/own"); err != nil {
		t.Errorf("rename between two writable folders = %v, want success", err)
	}
}

// TestUnlinkWithTrailingSlashReturnsENOTDIRWithoutWritePermission verifies that
// a trailing slash after a file gives ENOTDIR before the write permission test,
// as Linux does. A trailing slash after a directory gives EISDIR.
func TestUnlinkWithTrailingSlashReturnsENOTDIRWithoutWritePermission(t *testing.T) {
	m := newMissingNameOverlay(t, auth.RootKUID, 0o555, false)
	wantMissingNameErrno(t, "unlink of a file with a trailing slash", m.unlink(m.user, "dir/file/"), linuxerr.ENOTDIR)
	wantMissingNameErrno(t, "unlink of a directory with a trailing slash", m.unlink(m.user, "dir/sub/"), linuxerr.EISDIR)
}

// TestReadOnlyMountGivesDotNameErrnoBeforeEROFS verifies that unlink of "." gives EISDIR, and
// that rmdir of "." gives EINVAL, on a read-only mount. unlink(2) and rmdir(2) give these errors,
// so the dot names give their errno before the read-only test.
func TestReadOnlyMountGivesDotNameErrnoBeforeEROFS(t *testing.T) {
	m := newMissingNameOverlay(t, auth.RootKUID, 0o555, true)
	user := m.user
	wantMissingNameErrno(t, "unlink of dot", m.unlink(user, "dir/."), linuxerr.EISDIR)
	wantMissingNameErrno(t, "rmdir of dot", m.rmdir(user, "dir/."), linuxerr.EINVAL)
	wantMissingNameErrno(t, "rmdir of dot-dot", m.rmdir(user, "dir/.."), linuxerr.ENOTEMPTY)
}
