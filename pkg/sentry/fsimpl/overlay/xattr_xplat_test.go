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
	"testing"

	"z.gfire.dev/gvx/pkg/abi/linux"
	gvcontext "z.gfire.dev/gvx/pkg/context"
	gverrors "z.gfire.dev/gvx/pkg/errors"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/fspath"
	"z.gfire.dev/gvx/pkg/sentry/fsimpl/tmpfs"
	"z.gfire.dev/gvx/pkg/sentry/kernel/auth"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
)

// selinuxOverlay is an overlay mount whose lower and upper layers are tmpfs.
type selinuxOverlay struct {
	t     *testing.T
	ctx   gvcontext.Context
	vfs   *vfs.VirtualFilesystem
	creds *auth.Credentials
	lower vfs.VirtualDentry
	root  vfs.VirtualDentry
}

func newSELinuxOverlay(t *testing.T) *selinuxOverlay {
	t.Helper()
	mf := newSavableMemoryFile(t)
	creds := auth.NewRootCredentials(auth.NewRootUserNamespace())
	ctx, _ := newSavableOverlayContext(t, mf, creds)

	vfsObj := &vfs.VirtualFilesystem{}
	if err := vfsObj.Init(ctx); err != nil {
		t.Fatalf("VirtualFilesystem.Init: %v", err)
	}
	t.Cleanup(func() { vfsObj.Release(ctx) })
	vfsObj.MustRegisterFilesystemType(tmpfs.Name, tmpfs.FilesystemType{}, &vfs.RegisterFilesystemTypeOptions{AllowUserMount: true})
	vfsObj.MustRegisterFilesystemType(Name, FilesystemType{}, &vfs.RegisterFilesystemTypeOptions{AllowUserMount: true})

	lowerRoot := mountDisconnectedRoot(t, ctx, vfsObj, creds, tmpfs.Name, &vfs.MountOptions{})
	upperRoot := mountDisconnectedRoot(t, ctx, vfsObj, creds, tmpfs.Name, &vfs.MountOptions{})
	lowerRef := lowerRoot
	lowerRef.IncRef()
	upperRef := upperRoot
	upperRef.IncRef()
	ovlMnt, err := vfsObj.MountDisconnected(ctx, creds, "", Name, &vfs.MountOptions{
		GetFilesystemOptions: vfs.GetFilesystemOptions{
			InternalData: FilesystemOptions{
				UpperRoot:   upperRef,
				LowerRoots:  []vfs.VirtualDentry{lowerRef},
				DirDevMajor: 254,
				DirDevMinor: 9,
			},
		},
	})
	if err != nil {
		lowerRef.DecRef(ctx)
		upperRef.DecRef(ctx)
		t.Fatalf("MountDisconnected(overlay): %v", err)
	}
	t.Cleanup(func() { ovlMnt.DecRef(ctx) })
	root := vfs.MakeVirtualDentry(ovlMnt, ovlMnt.Root())
	root.IncRef()
	t.Cleanup(func() { root.DecRef(ctx) })
	t.Cleanup(func() { lowerRoot.DecRef(ctx) })
	t.Cleanup(func() { upperRoot.DecRef(ctx) })
	return &selinuxOverlay{t: t, ctx: ctx, vfs: vfsObj, creds: creds, lower: lowerRoot, root: root}
}

func (o *selinuxOverlay) pop(vd vfs.VirtualDentry, p string) *vfs.PathOperation {
	return &vfs.PathOperation{Root: vd, Start: vd, Path: fspath.Parse(p)}
}

// selinuxOwnerUID is the user that owns the files of the tests.
const selinuxOwnerUID = auth.KUID(1000)

// create makes a regular file in vd owned by selinuxOwnerUID with the given permission bits.
func (o *selinuxOverlay) create(vd vfs.VirtualDentry, p string, perm uint16) {
	o.t.Helper()
	fd, err := o.vfs.OpenAt(o.ctx, o.creds, o.pop(vd, p), &vfs.OpenOptions{Flags: linux.O_CREAT | linux.O_WRONLY, Mode: 0o600})
	if err != nil {
		o.t.Fatalf("OpenAt(%s): %v", p, err)
	}
	fd.DecRef(o.ctx)
	stat := linux.Statx{Mask: linux.STATX_UID | linux.STATX_GID | linux.STATX_MODE, UID: uint32(selinuxOwnerUID), GID: uint32(selinuxOwnerUID), Mode: perm}
	if err := o.vfs.SetStatAt(o.ctx, o.creds, o.pop(vd, p), &vfs.SetStatOptions{Stat: stat}); err != nil {
		o.t.Fatalf("SetStatAt(%s): %v", p, err)
	}
}

func (o *selinuxOverlay) setAs(creds *auth.Credentials, vd vfs.VirtualDentry, p, name, value string) error {
	return o.vfs.SetXattrAt(o.ctx, creds, o.pop(vd, p), &vfs.SetXattrOptions{Name: name, Value: value})
}

func (o *selinuxOverlay) getAs(creds *auth.Credentials, vd vfs.VirtualDentry, p, name string) (string, error) {
	return o.vfs.GetXattrAt(o.ctx, creds, o.pop(vd, p), &vfs.GetXattrOptions{Name: name, Size: 1 << 16})
}

func wantOverlaySELinuxErrno(t *testing.T, what string, err error, want *gverrors.Error) {
	t.Helper()
	if !linuxerr.Equals(want, err) {
		t.Fatalf("%s = %v, want %v", what, err, want)
	}
}

// TestSELinuxXattrOverlayOwnerSetsLabel checks that the owner sets security.selinux on a
// file that exists only in the lower layer. The set copies the file up first.
func TestSELinuxXattrOverlayOwnerSetsLabel(t *testing.T) {
	o := newSELinuxOverlay(t)
	owner := auth.NewUserCredentials(selinuxOwnerUID, 1000, nil, nil, auth.NewRootUserNamespace())
	o.create(o.lower, "f", 0o644)
	o.create(o.lower, "g", 0o644)

	const label = "system_u:object_r:etc_t:s0"
	if err := o.setAs(owner, o.root, "f", "security.selinux", label); err != nil {
		t.Fatalf("owner sets security.selinux through overlay: %v", err)
	}
	if got, err := o.getAs(owner, o.root, "f", "security.selinux"); err != nil || got != label {
		t.Fatalf("owner reads security.selinux through overlay = (%q, %v), want %q", got, err, label)
	}
	longLabel := strings.Repeat("l", 255)
	if err := o.setAs(owner, o.root, "g", "security.selinux", longLabel); err != nil {
		t.Fatalf("owner sets a 255-byte security.selinux: %v", err)
	}
	if got, err := o.getAs(owner, o.root, "g", "security.selinux"); err != nil || got != longLabel {
		t.Fatalf("owner reads the 255-byte security.selinux = (%d bytes, %v)", len(got), err)
	}
}

// TestSELinuxXattrOverlayReadBackAfterCopyUp checks that a label set in the lower layer
// survives a copy-up that another attribute triggers.
func TestSELinuxXattrOverlayReadBackAfterCopyUp(t *testing.T) {
	o := newSELinuxOverlay(t)
	owner := auth.NewUserCredentials(selinuxOwnerUID, 1000, nil, nil, auth.NewRootUserNamespace())
	o.create(o.lower, "h", 0o644)

	const label = "lower-label"
	if err := o.setAs(owner, o.lower, "h", "security.selinux", label); err != nil {
		t.Fatalf("owner sets security.selinux in the lower layer: %v", err)
	}
	if err := o.setAs(owner, o.root, "h", "user.touch", "1"); err != nil {
		t.Fatalf("owner sets user.touch through overlay: %v", err)
	}
	if got, err := o.getAs(owner, o.root, "h", "security.selinux"); err != nil || got != label {
		t.Fatalf("security.selinux after copy-up = (%q, %v), want %q", got, err, label)
	}
}

// TestSELinuxXattrOverlayDenied checks the callers that may not set security.selinux through overlay.
func TestSELinuxXattrOverlayDenied(t *testing.T) {
	o := newSELinuxOverlay(t)
	owner := auth.NewUserCredentials(selinuxOwnerUID, 1000, nil, nil, auth.NewRootUserNamespace())
	other := auth.NewUserCredentials(3000, 3000, nil, nil, auth.NewRootUserNamespace())
	o.create(o.root, "open", 0o666)
	o.create(o.root, "shut", 0o644)

	wantOverlaySELinuxErrno(t, "other user sets security.selinux on mode 0666", o.setAs(other, o.root, "open", "security.selinux", "x"), linuxerr.EPERM)
	wantOverlaySELinuxErrno(t, "other user sets security.selinux on mode 0644", o.setAs(other, o.root, "shut", "security.selinux", "x"), linuxerr.EACCES)
	wantOverlaySELinuxErrno(t, "owner sets security.foo", o.setAs(owner, o.root, "open", "security.foo", "x"), linuxerr.EOPNOTSUPP)
}
