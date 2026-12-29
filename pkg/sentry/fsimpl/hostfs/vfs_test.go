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

package hostfs

import (
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"testing"

	"z.gfire.dev/gvx/pkg/abi/linux"
	gvcontext "z.gfire.dev/gvx/pkg/context"
	gverrors "z.gfire.dev/gvx/pkg/errors"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/fspath"
	"z.gfire.dev/gvx/pkg/sentry/kernel/auth"
	"z.gfire.dev/gvx/pkg/sentry/limits"
	"z.gfire.dev/gvx/pkg/sentry/uniqueid"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
	"z.gfire.dev/gvx/pkg/usermem"
)

// env is a hostfs mount driven through the VFS layer, the way the guest
// kernel drives it.
type env struct {
	t      *testing.T
	ctx    gvcontext.Context
	creds  *auth.Credentials
	vfsObj *vfs.VirtualFilesystem
	root   vfs.VirtualDentry
	ws     *Workspace
	dir    string
	done   bool
}

func newEnv(t *testing.T) *env {
	t.Helper()
	return newEnvOpts(t, workspaceOptions{coalesce: defaultCoalesceWindow})
}

func newEnvOpts(t *testing.T, opts workspaceOptions) *env {
	t.Helper()
	dir := t.TempDir()
	// Resolve symlinks such as /var -> /private/var, so that path comparisons
	// with host-side results hold.
	dir, err := filepath.EvalSymlinks(dir)
	if err != nil {
		t.Fatalf("EvalSymlinks: %v", err)
	}
	if runtime.GOOS != "windows" {
		if err := os.Chmod(dir, 0o755); err != nil {
			t.Fatalf("Chmod: %v", err)
		}
	}
	ws, err := openWorkspace(dir, false, opts)
	if err != nil {
		t.Fatalf("openWorkspace: %v", err)
	}
	e := mountEnv(t, ws, dir)
	t.Cleanup(func() {
		if e.done {
			return
		}
		e.root.DecRef(e.ctx)
		if err := ws.Close(); err != nil {
			t.Errorf("Workspace.Close: %v", err)
		}
	})
	return e
}

func mountEnv(t *testing.T, ws *Workspace, dir string) *env {
	t.Helper()
	ctx := gvcontext.Background()
	creds := auth.NewRootCredentials(auth.NewRootUserNamespace())
	vfsObj := &vfs.VirtualFilesystem{}
	if err := vfsObj.Init(ctx); err != nil {
		t.Fatalf("vfsObj.Init: %v", err)
	}
	vfsObj.MustRegisterFilesystemType(Name, FilesystemType{}, &vfs.RegisterFilesystemTypeOptions{AllowUserMount: true})
	mntns, err := vfsObj.NewMountNamespace(ctx, creds, "", Name, &vfs.MountOptions{
		GetFilesystemOptions: vfs.GetFilesystemOptions{
			InternalData: InternalFilesystemOptions{Workspace: ws},
		},
	}, nil)
	if err != nil {
		t.Fatalf("NewMountNamespace: %v", err)
	}
	root := mntns.Root(ctx)
	e := &env{
		t:      t,
		ctx:    cookieContext{vfs.WithMountNamespace(ctx, mntns)},
		creds:  creds,
		vfsObj: vfsObj,
		root:   root,
		ws:     ws,
		dir:    dir,
	}
	// The mount namespace outlives the test body; the cleanup of the caller
	// drops the root reference, and this drops the namespace.
	t.Cleanup(func() {
		if e.done {
			return
		}
		mntns.DecRef(ctx)
	})
	return e
}

// cookieContext supplies the inotify cookie and the resource limits that the
// kernel task context normally supplies.
type cookieContext struct {
	gvcontext.Context
}

var (
	testLimits = limits.NewLimitSet()
	testCreds  = auth.NewRootCredentials(auth.NewRootUserNamespace())
)

// Value implements context.Context.Value.
func (c cookieContext) Value(key any) any {
	switch key {
	case uniqueid.CtxInotifyCookie:
		return uint32(1)
	case limits.CtxLimits:
		return testLimits
	case auth.CtxCredentials:
		return testCreds
	}
	return c.Context.Value(key)
}

// pop names a path without following a final symbolic link, as creation,
// deletion, and rename require.
func (e *env) pop(p string) *vfs.PathOperation {
	return &vfs.PathOperation{Root: e.root, Start: e.root, Path: fspath.Parse(p)}
}

// fpop names a path and follows a final symbolic link.
func (e *env) fpop(p string) *vfs.PathOperation {
	pop := e.pop(p)
	pop.FollowFinalSymlink = true
	return pop
}

func (e *env) host(p string) string {
	return filepath.Join(e.dir, filepath.FromSlash(p))
}

func (e *env) mkdir(p string) error {
	return e.vfsObj.MkdirAt(e.ctx, e.creds, e.pop(p), &vfs.MkdirOptions{Mode: 0o755})
}

func (e *env) mustMkdir(p string) {
	e.t.Helper()
	if err := e.mkdir(p); err != nil {
		e.t.Fatalf("mkdir %q: %v", p, err)
	}
}

func (e *env) open(p string, flags uint32, mode linux.FileMode) (*vfs.FileDescription, error) {
	return e.vfsObj.OpenAt(e.ctx, e.creds, e.fpop(p), &vfs.OpenOptions{Flags: flags, Mode: mode})
}

func (e *env) mustOpen(p string, flags uint32) *vfs.FileDescription {
	e.t.Helper()
	fd, err := e.open(p, flags, 0o644)
	if err != nil {
		e.t.Fatalf("open %q: %v", p, err)
	}
	return fd
}

func (e *env) writeFile(p string, data []byte) {
	e.t.Helper()
	fd := e.mustOpen(p, linux.O_CREAT|linux.O_WRONLY|linux.O_TRUNC)
	defer fd.DecRef(e.ctx)
	if n, err := fd.Write(e.ctx, usermem.BytesIOSequence(data), vfs.WriteOptions{}); err != nil || int(n) != len(data) {
		e.t.Fatalf("write %q = (%d, %v), want %d bytes", p, n, err, len(data))
	}
}

func (e *env) readAll(fd *vfs.FileDescription) []byte {
	e.t.Helper()
	var out []byte
	buf := make([]byte, 4096)
	for off := int64(0); ; {
		n, err := fd.PRead(e.ctx, usermem.BytesIOSequence(buf), off, vfs.ReadOptions{})
		out = append(out, buf[:n]...)
		off += n
		if errors.Is(err, io.EOF) || (err == nil && n == 0) {
			return out
		}
		if err != nil {
			e.t.Fatalf("read: %v", err)
		}
	}
}

func (e *env) readFile(p string) []byte {
	e.t.Helper()
	fd := e.mustOpen(p, linux.O_RDONLY)
	defer fd.DecRef(e.ctx)
	return e.readAll(fd)
}

func (e *env) stat(p string) (linux.Statx, error) {
	return e.vfsObj.StatAt(e.ctx, e.creds, e.fpop(p), &vfs.StatOptions{Mask: linux.STATX_BASIC_STATS})
}

func (e *env) mustStat(p string) linux.Statx {
	e.t.Helper()
	st, err := e.stat(p)
	if err != nil {
		e.t.Fatalf("stat %q: %v", p, err)
	}
	return st
}

func (e *env) lstat(p string) (linux.Statx, error) {
	return e.vfsObj.StatAt(e.ctx, e.creds, e.pop(p), &vfs.StatOptions{Mask: linux.STATX_BASIC_STATS})
}

func (e *env) unlink(p string) error {
	return e.vfsObj.UnlinkAt(e.ctx, e.creds, e.pop(p))
}

func (e *env) rename(oldPath, newPath string) error {
	return e.vfsObj.RenameAt(e.ctx, e.creds, e.pop(oldPath), e.pop(newPath), &vfs.RenameOptions{})
}

func (e *env) link(oldPath, newPath string) error {
	return e.vfsObj.LinkAt(e.ctx, e.creds, e.pop(oldPath), e.pop(newPath))
}

func (e *env) readdir(p string) []string {
	e.t.Helper()
	fd := e.mustOpen(p, linux.O_RDONLY|linux.O_DIRECTORY)
	defer fd.DecRef(e.ctx)
	var names []string
	err := fd.IterDirents(e.ctx, vfs.IterDirentsCallbackFunc(func(d vfs.Dirent) error {
		if d.Name != "." && d.Name != ".." {
			names = append(names, d.Name)
		}
		return nil
	}))
	if err != nil {
		e.t.Fatalf("readdir %q: %v", p, err)
	}
	sort.Strings(names)
	return names
}

func wantErrno(t *testing.T, what string, err error, want *gverrors.Error) {
	t.Helper()
	if !linuxerr.Equals(want, err) {
		t.Fatalf("%s = %v, want %v", what, err, want)
	}
}

func (e *env) setMountReadOnly(ro bool) error {
	set, clr := &vfs.MountOptions{ReadOnly: ro}, &vfs.MountOptions{ReadOnly: !ro}
	return e.vfsObj.SetMountAttrAt(e.ctx, e.creds, e.pop("/"), set, clr, 0, false)
}

func (e *env) raceMountReadOnly(t *testing.T, mutate func() (*vfs.FileDescription, error)) bool {
	t.Helper()
	start := make(chan struct{})
	remount := make(chan error, 1)
	go func() {
		<-start
		remount <- e.setMountReadOnly(true)
	}()
	close(start)
	fd, err := mutate()
	roErr := <-remount
	// Keep writable descriptions open until the competing remount returns.
	if fd != nil {
		writable := fd.IsWritable()
		fd.DecRef(e.ctx)
		if writable && roErr == nil {
			t.Fatal("read-only remount succeeded while a writable description was open")
		}
	}
	if roErr != nil {
		wantErrno(t, "racing read-only remount", roErr, linuxerr.EBUSY)
	}
	if err != nil {
		wantErrno(t, "racing mutation", err, linuxerr.EROFS)
		if roErr != nil {
			t.Fatalf("mutation returned EROFS, but remount failed: %v", roErr)
		}
	}
	return err == nil
}

func (e *env) checkMountRaceTarget(t *testing.T, path string, want linux.Statx) {
	t.Helper()
	if want.Mode == 0 {
		_, err := e.stat(path)
		wantErrno(t, "stat after mutation", err, linuxerr.ENOENT)
		// In particular, a failed open must not leave a new file on the
		// host, even if the guest lookup still has a negative entry.
		if _, err := os.Lstat(e.host(path)); !os.IsNotExist(err) {
			t.Fatalf("host target exists or could not be checked: %v", err)
		}
		return
	}
	got := e.mustStat(path)
	if got.Mode != want.Mode || (want.Mode&linux.S_IFMT == linux.S_IFREG && got.Size != want.Size) {
		t.Fatalf("target mode=%#o size=%d, want mode=%#o size=%d", got.Mode, got.Size, want.Mode, want.Size)
	}
}

const mountRaceTarget = "target"

type mountRaceCase struct {
	name          string
	flags         uint32
	mutate        func(*env) error
	before, after linux.Statx
}

func TestMountSetattrReadOnlyRace(t *testing.T) {
	const path = mountRaceTarget
	empty := linux.Statx{Mode: linux.S_IFREG | 0o644}
	original := linux.Statx{Mode: linux.S_IFREG | 0o644, Size: 4}
	tests := []mountRaceCase{
		{name: "MkdirAt", mutate: func(e *env) error { return e.mkdir(path) }, after: linux.Statx{Mode: linux.S_IFDIR | 0o755}},
		{name: "OpenAt(O_CREAT|O_WRONLY)", flags: linux.O_CREAT | linux.O_WRONLY, after: empty},
		{name: "OpenAt(O_CREAT|O_RDONLY)", flags: linux.O_CREAT | linux.O_RDONLY, after: empty},
		{name: "OpenAt(O_RDONLY|O_TRUNC)", flags: linux.O_RDONLY | linux.O_TRUNC, before: original, after: empty},
		{name: "OpenAt(O_WRONLY|O_TRUNC)", flags: linux.O_WRONLY | linux.O_TRUNC, before: original, after: empty},
		{name: "SetStatAt", before: original, after: linux.Statx{Mode: linux.S_IFREG | 0o600, Size: 4}, mutate: func(e *env) error {
			return e.vfsObj.SetStatAt(e.ctx, e.creds, e.fpop(path), &vfs.SetStatOptions{Stat: linux.Statx{Mask: linux.STATX_MODE, Mode: 0o600}})
		}},
		{name: "UnlinkAt", mutate: func(e *env) error { return e.unlink(path) }, before: original},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			newEnv(t).checkMountRaceCase(t, tc)
		})
	}
}

func (e *env) checkMountRaceCase(t *testing.T, tc mountRaceCase) {
	t.Helper()
	mutate := func() (*vfs.FileDescription, error) {
		if tc.mutate != nil {
			return nil, tc.mutate(e)
		}
		return e.open(mountRaceTarget, tc.flags, 0o644)
	}
	for i := range 26 {
		if tc.before.Mode != 0 {
			e.writeFile(mountRaceTarget, []byte("data"))
		}
		want := tc.before
		if e.tryMountMutation(t, i, mutate) {
			want = tc.after
		}
		e.checkMountRaceTarget(t, mountRaceTarget, want)
		if err := e.setMountReadOnly(false); err != nil {
			t.Fatal(err)
		}
		e.removeMountRaceTarget(t, mountRaceTarget, want.Mode)
	}
}

func (e *env) tryMountMutation(t *testing.T, iteration int, mutate func() (*vfs.FileDescription, error)) bool {
	t.Helper()
	// Check both ordered outcomes before racing the two operations.
	applied := iteration != 0
	if iteration < 2 {
		if err := e.setMountReadOnly(!applied); err != nil {
			t.Fatal(err)
		}
		fd, err := mutate()
		if fd != nil {
			fd.DecRef(e.ctx)
		}
		if applied {
			if err != nil {
				t.Fatalf("mutation before read-only remount: %v", err)
			}
		} else {
			wantErrno(t, "mutation after read-only remount", err, linuxerr.EROFS)
		}
	} else {
		applied = e.raceMountReadOnly(t, mutate)
	}
	if err := e.setMountReadOnly(true); err != nil {
		t.Fatalf("read-only remount after closing all descriptions: %v", err)
	}
	return applied
}

func (e *env) removeMountRaceTarget(t *testing.T, path string, mode uint16) {
	t.Helper()
	var err error
	switch mode & linux.S_IFMT {
	case linux.S_IFDIR:
		err = e.vfsObj.RmdirAt(e.ctx, e.creds, e.pop(path))
	case linux.S_IFREG:
		err = e.unlink(path)
	}
	if err != nil {
		t.Fatalf("remove race target: %v", err)
	}
}

// pauseMountRaceRelease stops a create after fs.mu is released but before
// finishCreate initializes the file description.
type pauseMountRaceRelease struct {
	*vfs.Mount
	unlocked, resume chan struct{}
}

func (p pauseMountRaceRelease) DecRef(ctx gvcontext.Context) {
	close(p.unlocked)
	<-p.resume
	p.Mount.DecRef(ctx)
}

func TestMountSetattrDuringCreateFDInit(t *testing.T) {
	for _, tc := range []struct {
		name  string
		flags uint32
	}{
		{"lookup-first", linux.O_CREAT | linux.O_WRONLY},
		{"lookup-first-readonly", linux.O_CREAT | linux.O_RDONLY},
		{"create-first", linux.O_CREAT | linux.O_EXCL | linux.O_WRONLY},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newEnv(t)
			if tc.flags&linux.O_EXCL != 0 && !e.ws.plainNames() {
				t.Skip("workspace requires lookup before create")
			}
			e.checkCreateWriterHandoff(t, tc.flags)
		})
	}
}

func (e *env) checkCreateWriterHandoff(t *testing.T, flags uint32) {
	t.Helper()
	const path = "target"
	fs := e.root.Mount().Filesystem().Impl().(*filesystem)
	pause := pauseMountRaceRelease{e.root.Mount(), make(chan struct{}), make(chan struct{})}
	pause.IncRef()
	fs.mu.Lock()
	fs.pending = append(fs.pending, pause)
	// Leave the reference for the OpenAt unlock to drop.
	fs.mu.Unlock()

	done := make(chan error, 1)
	go func() {
		fd, err := e.open(path, flags, 0o644)
		if fd != nil {
			fd.DecRef(e.ctx)
		}
		done <- err
	}()
	select {
	case <-pause.unlocked:
	case err := <-done:
		close(pause.resume)
		t.Fatalf("open completed before the create handoff: %v", err)
	}
	roErr := e.setMountReadOnly(true)
	close(pause.resume)
	openErr := <-done
	wantErrno(t, "remount before file description init", roErr, linuxerr.EBUSY)
	if openErr != nil {
		t.Fatalf("open after create handoff: %v", openErr)
	}
	if err := e.setMountReadOnly(true); err != nil {
		t.Fatalf("read-only remount after create closes: %v", err)
	}
	e.checkMountRaceTarget(t, path, linux.Statx{Mode: linux.S_IFREG | 0o644})
}

func TestDeleteWithoutMountNamespacePreservesHostEntries(t *testing.T) {
	e := newEnv(t)
	e.mustMkdir("empty")
	e.writeFile("file", []byte("data"))
	ctx := cookieContext{gvcontext.Background()}
	if err := e.vfsObj.RmdirAt(ctx, e.creds, e.pop("empty")); !linuxerr.Equals(linuxerr.EINVAL, err) {
		t.Fatalf("rmdir without namespace: got %v, want EINVAL", err)
	}
	if err := e.vfsObj.UnlinkAt(ctx, e.creds, e.pop("file")); !linuxerr.Equals(linuxerr.EINVAL, err) {
		t.Fatalf("unlink without namespace: got %v, want EINVAL", err)
	}
	if st, err := os.Stat(e.host("empty")); err != nil || !st.IsDir() {
		t.Fatalf("host directory after refused rmdir: %v, %v", st, err)
	}
	if data, err := os.ReadFile(e.host("file")); err != nil || string(data) != "data" {
		t.Fatalf("host file after refused unlink: %q, %v", data, err)
	}
}

func TestEnvSmoke(t *testing.T) {
	e := newEnv(t)
	e.mustMkdir("sub")
	e.writeFile("sub/a.txt", []byte("hello"))
	if got := e.readFile("sub/a.txt"); !bytes.Equal(got, []byte("hello")) {
		t.Fatalf("read = %q", got)
	}
	raw, err := os.ReadFile(e.host("sub/a.txt"))
	if err != nil || string(raw) != "hello" {
		t.Fatalf("host content = (%q, %v)", raw, err)
	}
	if got := e.readdir("sub"); len(got) != 1 || got[0] != "a.txt" {
		t.Fatalf("readdir = %v", got)
	}
}

func TestGetDentryAtCheckReadable(t *testing.T) {
	e := newEnv(t)
	e.writeFile("secret", []byte("top-secret"))
	if err := e.vfsObj.SetStatAt(e.ctx, e.creds, e.fpop("secret"), &vfs.SetStatOptions{
		Stat: linux.Statx{Mask: linux.STATX_MODE | linux.STATX_UID | linux.STATX_GID, Mode: 0o600, UID: 0, GID: 0},
	}); err != nil {
		t.Fatalf("SetStatAt(secret): %v", err)
	}
	e.writeFile("public", []byte("hello"))
	if err := e.vfsObj.SetStatAt(e.ctx, e.creds, e.fpop("public"), &vfs.SetStatOptions{
		Stat: linux.Statx{Mask: linux.STATX_MODE | linux.STATX_UID | linux.STATX_GID, Mode: 0o644, UID: 0, GID: 0},
	}); err != nil {
		t.Fatalf("SetStatAt(public): %v", err)
	}

	unpriv := auth.NewUserCredentials(1000, 1000, nil, nil, e.creds.UserNamespace)

	if vd, err := e.vfsObj.GetDentryAt(e.ctx, unpriv, e.fpop("secret"), &vfs.GetDentryOptions{CheckReadable: true}); !linuxerr.Equals(linuxerr.EACCES, err) {
		if err == nil {
			vd.DecRef(e.ctx)
		}
		t.Fatalf("GetDentryAt(secret, CheckReadable=true) = %v, want EACCES", err)
	}
	if vd, err := e.vfsObj.GetDentryAt(e.ctx, unpriv, e.fpop("secret"), &vfs.GetDentryOptions{}); err != nil {
		t.Fatalf("GetDentryAt(secret, CheckReadable=false) = %v, want nil", err)
	} else {
		vd.DecRef(e.ctx)
	}
	if vd, err := e.vfsObj.GetDentryAt(e.ctx, unpriv, e.fpop("public"), &vfs.GetDentryOptions{CheckReadable: true}); err != nil {
		t.Fatalf("GetDentryAt(public, CheckReadable=true) = %v, want nil", err)
	} else {
		vd.DecRef(e.ctx)
	}
}
