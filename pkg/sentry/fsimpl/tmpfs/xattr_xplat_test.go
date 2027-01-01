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

package tmpfs

import (
	"os"
	"slices"
	"strings"
	"testing"

	"z.gfire.dev/gvx/pkg/abi/linux"
	gvcontext "z.gfire.dev/gvx/pkg/context"
	gverrors "z.gfire.dev/gvx/pkg/errors"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/fspath"
	"z.gfire.dev/gvx/pkg/memutil"
	"z.gfire.dev/gvx/pkg/sentry/kernel/auth"
	"z.gfire.dev/gvx/pkg/sentry/ktime"
	"z.gfire.dev/gvx/pkg/sentry/limits"
	"z.gfire.dev/gvx/pkg/sentry/pgalloc"
	"z.gfire.dev/gvx/pkg/sentry/uniqueid"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
)

type selinuxIDProvider struct {
	next uint64
}

func (p *selinuxIDProvider) UniqueID() uint64 {
	p.next++
	return p.next
}

// tmpfsTestMount is a disconnected tmpfs mount for tests.
type tmpfsTestMount struct {
	t     *testing.T
	ctx   gvcontext.Context
	vfs   *vfs.VirtualFilesystem
	root  vfs.VirtualDentry
	creds *auth.Credentials
}

func newSELinuxTmpfs(t *testing.T) *tmpfsTestMount {
	t.Helper()
	return newTmpfsTestMount(t, vfs.GetFilesystemOptions{})
}

func newTmpfsTestMemoryFile(t *testing.T, opts pgalloc.MemoryFileOpts) *pgalloc.MemoryFile {
	t.Helper()
	const name = "tmpfs-test"
	memFD, err := memutil.CreateMemFD(name, 0)
	if err != nil {
		t.Fatalf("CreateMemFD: %v", err)
	}
	// This fixture has no kernel memory accountant.
	opts.DisableMemoryAccounting = true
	mf, err := pgalloc.NewMemoryFile(os.NewFile(uintptr(memFD), name), opts)
	if err != nil {
		t.Fatalf("NewMemoryFile: %v", err)
	}
	t.Cleanup(mf.Destroy)
	return mf
}

func newTmpfsTestMount(t *testing.T, opts vfs.GetFilesystemOptions) *tmpfsTestMount {
	t.Helper()
	tmpfsOpts, _ := opts.InternalData.(FilesystemOpts)
	mf := tmpfsOpts.MemoryFile
	if mf == nil {
		mf = newTmpfsTestMemoryFile(t, pgalloc.MemoryFileOpts{})
	}
	ls, err := limits.NewLinuxLimitSet()
	if err != nil {
		t.Fatalf("NewLinuxLimitSet: %v", err)
	}
	clock := &ktime.SyntheticClock{}
	clock.Store(ktime.FromNanoseconds(1_700_000_000_000_000_000))
	creds := auth.NewRootCredentials(auth.NewRootUserNamespace())
	ctx := gvcontext.WithValues(gvcontext.Background(), map[any]any{
		pgalloc.CtxMemoryFile:              mf,
		ktime.CtxRealtimeClock:             clock,
		limits.CtxLimits:                   ls,
		auth.CtxCredentials:                creds,
		uniqueid.CtxGlobalUniqueID:         uint64(1),
		uniqueid.CtxGlobalUniqueIDProvider: &selinuxIDProvider{},
	})

	vfsObj := &vfs.VirtualFilesystem{}
	if err := vfsObj.Init(ctx); err != nil {
		t.Fatalf("VirtualFilesystem.Init: %v", err)
	}
	t.Cleanup(func() { vfsObj.Release(ctx) })
	vfsObj.MustRegisterFilesystemType(Name, FilesystemType{}, &vfs.RegisterFilesystemTypeOptions{AllowUserMount: true})
	mnt, err := vfsObj.MountDisconnected(ctx, creds, "", Name, &vfs.MountOptions{GetFilesystemOptions: opts})
	if err != nil {
		t.Fatalf("MountDisconnected(tmpfs): %v", err)
	}
	t.Cleanup(func() { mnt.DecRef(ctx) })
	root := vfs.MakeVirtualDentry(mnt, mnt.Root())
	root.IncRef()
	t.Cleanup(func() { root.DecRef(ctx) })
	return &tmpfsTestMount{t: t, ctx: ctx, vfs: vfsObj, root: root, creds: creds}
}

func (f *tmpfsTestMount) pop(p string) *vfs.PathOperation {
	return &vfs.PathOperation{Root: f.root, Start: f.root, Path: fspath.Parse(p)}
}

// selinuxOwnerUID is the user that owns the files of the tests.
const selinuxOwnerUID = auth.KUID(1000)

// create makes a regular file owned by selinuxOwnerUID with the given permission bits.
func (f *tmpfsTestMount) create(p string, perm uint16) {
	f.t.Helper()
	fd, err := f.vfs.OpenAt(f.ctx, f.creds, f.pop(p), &vfs.OpenOptions{Flags: linux.O_CREAT | linux.O_WRONLY, Mode: 0o600})
	if err != nil {
		f.t.Fatalf("OpenAt(%s): %v", p, err)
	}
	fd.DecRef(f.ctx)
	stat := linux.Statx{Mask: linux.STATX_UID | linux.STATX_GID | linux.STATX_MODE, UID: uint32(selinuxOwnerUID), GID: uint32(selinuxOwnerUID), Mode: perm}
	if err := f.vfs.SetStatAt(f.ctx, f.creds, f.pop(p), &vfs.SetStatOptions{Stat: stat}); err != nil {
		f.t.Fatalf("SetStatAt(%s): %v", p, err)
	}
}

func (f *tmpfsTestMount) setAs(creds *auth.Credentials, p, name, value string) error {
	return f.vfs.SetXattrAt(f.ctx, creds, f.pop(p), &vfs.SetXattrOptions{Name: name, Value: value})
}

// getLabelAs returns the security.selinux attribute of p as creds.
func (f *tmpfsTestMount) getLabelAs(creds *auth.Credentials, p string) (string, error) {
	return f.vfs.GetXattrAt(f.ctx, creds, f.pop(p), &vfs.GetXattrOptions{Name: "security.selinux", Size: 1 << 16})
}

func (f *tmpfsTestMount) listAs(creds *auth.Credentials, p string) ([]string, error) {
	names, err := f.vfs.ListXattrAt(f.ctx, creds, f.pop(p), 1<<16)
	slices.Sort(names)
	return names, err
}

func (f *tmpfsTestMount) removeAs(creds *auth.Credentials, p, name string) error {
	return f.vfs.RemoveXattrAt(f.ctx, creds, f.pop(p), name)
}

func wantSELinuxErrno(t *testing.T, what string, err error, want *gverrors.Error) {
	t.Helper()
	if !linuxerr.Equals(want, err) {
		t.Fatalf("%s = %v, want %v", what, err, want)
	}
}

// TestSELinuxXattrOwnerAndCapFowner checks that the owner and a CAP_FOWNER caller
// may set, read, list, and remove security.selinux on tmpfs.
func TestSELinuxXattrOwnerAndCapFowner(t *testing.T) {
	f := newSELinuxTmpfs(t)
	owner := auth.NewUserCredentials(selinuxOwnerUID, 1000, nil, nil, auth.NewRootUserNamespace())
	fowner := auth.NewUserCredentials(2000, 2000, nil, &auth.TaskCapabilities{
		PermittedCaps: auth.CapabilitySetOf(linux.CAP_FOWNER),
		EffectiveCaps: auth.CapabilitySetOf(linux.CAP_FOWNER),
	}, auth.NewRootUserNamespace())
	f.create("f", 0o644)
	f.create("g", 0o644)
	// A caller with only CAP_FOWNER also needs write permission on the file,
	// so the file that it labels is writable by others.
	f.create("h", 0o666)

	const label = "system_u:object_r:etc_t:s0"
	longLabel := strings.Repeat("l", 255)
	if err := f.setAs(owner, "f", "security.selinux", label); err != nil {
		t.Fatalf("owner sets security.selinux: %v", err)
	}
	if got, err := f.getLabelAs(owner, "f"); err != nil || got != label {
		t.Fatalf("owner reads security.selinux = (%q, %v), want %q", got, err, label)
	}
	if names, err := f.listAs(owner, "f"); err != nil || !slices.Equal(names, []string{"security.selinux"}) {
		t.Fatalf("owner lists %v (%v), want security.selinux", names, err)
	}
	if err := f.setAs(owner, "g", "security.selinux", longLabel); err != nil {
		t.Fatalf("owner sets a 255-byte security.selinux: %v", err)
	}
	if got, err := f.getLabelAs(owner, "g"); err != nil || got != longLabel {
		t.Fatalf("owner reads the 255-byte security.selinux = (%d bytes, %v)", len(got), err)
	}
	if err := f.setAs(fowner, "h", "security.selinux", label+"2"); err != nil {
		t.Fatalf("CAP_FOWNER sets security.selinux: %v", err)
	}
	if got, err := f.getLabelAs(fowner, "h"); err != nil || got != label+"2" {
		t.Fatalf("CAP_FOWNER reads security.selinux = (%q, %v)", got, err)
	}
	if err := f.vfs.RemoveXattrAt(f.ctx, owner, f.pop("f"), "security.selinux"); err != nil {
		t.Fatalf("owner removes security.selinux: %v", err)
	}
	_, err := f.getLabelAs(owner, "f")
	wantSELinuxErrno(t, "read after the owner removes security.selinux", err, linuxerr.ENODATA)
}

// TestSELinuxXattrDenied checks the callers that may not set security.selinux on tmpfs.
func TestSELinuxXattrDenied(t *testing.T) {
	f := newSELinuxTmpfs(t)
	owner := auth.NewUserCredentials(selinuxOwnerUID, 1000, nil, nil, auth.NewRootUserNamespace())
	other := auth.NewUserCredentials(3000, 3000, nil, nil, auth.NewRootUserNamespace())
	f.create("open", 0o666)
	f.create("shut", 0o644)

	wantSELinuxErrno(t, "other user sets security.selinux on mode 0666", f.setAs(other, "open", "security.selinux", "x"), linuxerr.EPERM)
	wantSELinuxErrno(t, "other user sets security.selinux on mode 0644", f.setAs(other, "shut", "security.selinux", "x"), linuxerr.EACCES)
	wantSELinuxErrno(t, "owner sets security.foo", f.setAs(owner, "open", "security.foo", "x"), linuxerr.EOPNOTSUPP)

	if err := f.setAs(owner, "open", "security.selinux", "ctx"); err != nil {
		t.Fatalf("owner sets security.selinux: %v", err)
	}
	wantSELinuxErrno(t, "other user overwrites security.selinux", f.setAs(other, "open", "security.selinux", "no"), linuxerr.EPERM)
	if got, err := f.getLabelAs(owner, "open"); err != nil || got != "ctx" {
		t.Fatalf("owner reads security.selinux after a denied write = (%q, %v), want ctx", got, err)
	}
	wantSELinuxErrno(t, "other user removes security.selinux on mode 0666", f.removeAs(other, "open", "security.selinux"), linuxerr.EPERM)
	if names, err := f.listAs(other, "open"); err != nil || !slices.Contains(names, "security.selinux") {
		t.Fatalf("another user lists %v (%v), want security.selinux", names, err)
	}
	if got, err := f.getLabelAs(owner, "open"); err != nil || got != "ctx" {
		t.Fatalf("security.selinux after a denied remove = (%q, %v), want ctx", got, err)
	}
}
