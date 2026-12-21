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

package gvx

import (
	"bytes"
	"errors"
	"io"
	"strings"
	"testing"

	"z.gfire.dev/gvx/pkg/abi/linux"
	gvcontext "z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/gvx/tuning"
	"z.gfire.dev/gvx/pkg/oci"
	"z.gfire.dev/gvx/pkg/sentry/fsimpl/overlay"
	"z.gfire.dev/gvx/pkg/sentry/fsimpl/tmpfs"
	"z.gfire.dev/gvx/pkg/sentry/kernel/auth"
	"z.gfire.dev/gvx/pkg/sentry/ktime"
	"z.gfire.dev/gvx/pkg/sentry/limits"
	"z.gfire.dev/gvx/pkg/sentry/pgalloc"
	"z.gfire.dev/gvx/pkg/sentry/uniqueid"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
	"z.gfire.dev/gvx/pkg/usermem"
)

type testVolUIDProvider struct{ next uint64 }

func (p *testVolUIDProvider) UniqueID() uint64 {
	p.next++
	return p.next
}

func newTestImageVolumeVFS(t *testing.T) (gvcontext.Context, *vfs.VirtualFilesystem, *auth.Credentials, vfs.VirtualDentry, vfs.VirtualDentry, *vfs.MountNamespace) {
	t.Helper()
	mf, err := createKernelMemoryFile(0, 0, false)
	if err != nil {
		t.Fatalf("createKernelMemoryFile: %v", err)
	}
	t.Cleanup(mf.Destroy)
	clock := &ktime.SyntheticClock{}
	clock.Store(ktime.FromNanoseconds(1_700_000_000_000_000_000))
	creds := auth.NewRootCredentials(auth.NewRootUserNamespace())
	sctx := gvcontext.WithValues(gvcontext.Background(), map[any]any{
		pgalloc.CtxMemoryFile:              mf,
		ktime.CtxRealtimeClock:             clock,
		auth.CtxCredentials:                creds,
		limits.CtxLimits:                   limits.NewLimitSet(),
		uniqueid.CtxGlobalUniqueID:         uint64(1),
		uniqueid.CtxGlobalUniqueIDProvider: &testVolUIDProvider{},
	})
	vfsObj := &vfs.VirtualFilesystem{}
	if err := vfsObj.Init(sctx); err != nil {
		t.Fatalf("vfs.Init: %v", err)
	}
	if err := registerKernelVFS(vfsObj, nil, false); err != nil {
		t.Fatalf("registerKernelVFS: %v", err)
	}

	lowerFS, lowerRoot, err := tmpfs.FilesystemType{}.GetFilesystem(sctx, vfsObj, creds, "", memoryTmpfsOptions(0))
	if err != nil {
		t.Fatalf("create lower tmpfs: %v", err)
	}
	lowerMnt := vfsObj.NewDisconnectedMount(lowerFS, lowerRoot, &vfs.MountOptions{})
	lowerFS.DecRef(sctx)
	lowerVD := vfs.MakeVirtualDentry(lowerMnt, lowerRoot)
	t.Cleanup(func() { lowerVD.DecRef(sctx) })

	upperFS, upperRoot, err := tmpfs.FilesystemType{}.GetFilesystem(sctx, vfsObj, creds, "", memoryTmpfsOptions(0))
	if err != nil {
		t.Fatalf("create upper tmpfs: %v", err)
	}
	upperMnt := vfsObj.NewDisconnectedMount(upperFS, upperRoot, &vfs.MountOptions{})
	upperFS.DecRef(sctx)
	upperVD := vfs.MakeVirtualDentry(upperMnt, upperRoot)
	t.Cleanup(func() { upperVD.DecRef(sctx) })

	mntns, err := vfsObj.NewMountNamespace(sctx, creds, "overlay", "overlay", &vfs.MountOptions{
		GetFilesystemOptions: vfs.GetFilesystemOptions{
			InternalData: overlay.FilesystemOptions{
				UpperRoot:  upperVD,
				LowerRoots: []vfs.VirtualDentry{lowerVD},
			},
		},
	}, nil)
	if err != nil {
		t.Fatalf("NewMountNamespace(overlay): %v", err)
	}
	t.Cleanup(func() { mntns.DecRef(sctx) })
	root := mntns.Root(sctx)
	t.Cleanup(func() { root.DecRef(sctx) })
	return sctx, vfsObj, creds, lowerVD, root, mntns
}

func TestMountImageVolumesPopulatesContentsAndSupportsNestedOverlay(t *testing.T) {
	sctx, vfsObj, creds, lowerVD, root, mntns := newTestImageVolumeVFS(t)

	// Verify /proc/filesystems lists overlay (AllowUserList: true).
	var fsBuf bytes.Buffer
	vfsObj.GenerateProcFilesystems(&fsBuf)
	if !strings.Contains(fsBuf.String(), "nodev\toverlay\n") {
		t.Fatalf("/proc/filesystems missing nodev overlay:\n%s", fsBuf.String())
	}

	// Populate lower layer with a pre-existing volume directory containing
	// special mode bits, read-only dir, custom mtime/uid/gid, FIFO, hardlink,
	// symlink, non-dir path, and dangling symlinks.
	wantMtime := linux.StatxTimestamp{Sec: 1_650_000_000, Nsec: 123456}
	if err := vfsEnsureDirAll(sctx, vfsObj, creds, lowerVD, "/var/lib/docker/seed/rodir", 0o755); err != nil {
		t.Fatalf("mkdir seed: %v", err)
	}
	if err := vfsWriteFile(sctx, vfsObj, creds, lowerVD, "/var/lib/docker/seed/rodir/in.txt", []byte("inside-ro"), 0o444); err != nil {
		t.Fatalf("write in.txt: %v", err)
	}
	if err := vfsObj.SetStatAt(sctx, creds, &vfs.PathOperation{Root: lowerVD, Start: lowerVD, Path: makeFPath("/var/lib/docker/seed/rodir")}, &vfs.SetStatOptions{
		Stat: linux.Statx{Mask: linux.STATX_MODE | linux.STATX_MTIME, Mode: 0o555, Mtime: wantMtime},
	}); err != nil {
		t.Fatalf("setstat rodir: %v", err)
	}
	if err := vfsWriteFile(sctx, vfsObj, creds, lowerVD, "/var/lib/docker/seed/hello.txt", []byte("from-image"), 0o640); err != nil {
		t.Fatalf("write seed file: %v", err)
	}
	if err := vfsObj.SetStatAt(sctx, creds, &vfs.PathOperation{Root: lowerVD, Start: lowerVD, Path: makeFPath("/var/lib/docker/seed/hello.txt")}, &vfs.SetStatOptions{
		Stat: linux.Statx{Mask: linux.STATX_MODE | linux.STATX_UID | linux.STATX_GID | linux.STATX_MTIME, Mode: 0o4755, UID: 999, GID: 998, Mtime: wantMtime},
	}); err != nil {
		t.Fatalf("setstat seed file: %v", err)
	}
	if err := vfsObj.LinkAt(sctx, creds,
		&vfs.PathOperation{Root: lowerVD, Start: lowerVD, Path: makeFPath("/var/lib/docker/seed/hello.txt")},
		&vfs.PathOperation{Root: lowerVD, Start: lowerVD, Path: makeFPath("/var/lib/docker/seed/hard.txt")},
	); err != nil {
		t.Fatalf("link hard.txt: %v", err)
	}
	if err := vfsObj.SymlinkAt(sctx, creds,
		&vfs.PathOperation{Root: lowerVD, Start: lowerVD, Path: makeFPath("/var/lib/docker/seed/sym")},
		"hello.txt",
	); err != nil {
		t.Fatalf("symlink: %v", err)
	}
	if err := vfsObj.MknodAt(sctx, creds, &vfs.PathOperation{Root: lowerVD, Start: lowerVD, Path: makeFPath("/var/lib/docker/seed/pipe")}, &vfs.MknodOptions{
		Mode: linux.S_IFIFO | 0o660,
	}); err != nil {
		t.Fatalf("mknod fifo: %v", err)
	}
	if err := vfsObj.SetStatAt(sctx, creds, &vfs.PathOperation{Root: lowerVD, Start: lowerVD, Path: makeFPath("/var/lib/docker")}, &vfs.SetStatOptions{
		Stat: linux.Statx{Mask: linux.STATX_MODE | linux.STATX_UID | linux.STATX_GID | linux.STATX_MTIME, Mode: 0o2710, UID: 100, GID: 200, Mtime: wantMtime},
	}); err != nil {
		t.Fatalf("setstat /var/lib/docker: %v", err)
	}
	if err := vfsWriteFile(sctx, vfsObj, creds, lowerVD, "/regular-file", []byte("keep-me"), 0o644); err != nil {
		t.Fatalf("write /regular-file: %v", err)
	}
	if err := vfsObj.SymlinkAt(sctx, creds,
		&vfs.PathOperation{Root: lowerVD, Start: lowerVD, Path: makeFPath("/dangling-vol")},
		"/does-not-exist",
	); err != nil {
		t.Fatalf("dangling symlink: %v", err)
	}

	sb := &Sandbox{
		resolvedImg: &oci.ResolvedImage{
			Config: oci.RuntimeConfig{
				Volumes: map[string]struct{}{
					"/var/lib/docker":    {},
					"/new-empty-vol":     {},
					"/user-overridden":   {},
					"/user-parent/child": {},
					"/regular-file":      {},
					"/dangling-vol":      {},
					"/proc/bad":          {},
					"/dev/shm/bad":       {},
				},
			},
		},
		mounts: []sandboxMount{
			{Mount: Mount{Kind: MountTmpfs, GuestPath: "/user-overridden"}},
			{Mount: Mount{Kind: MountTmpfs, GuestPath: "/user-parent"}},
		},
	}

	if err := sb.mountImageVolumes(sctx, vfsObj, creds, root); err != nil {
		t.Fatalf("mountImageVolumes: %v", err)
	}

	// 1. /var/lib/docker is now a tmpfs mount with copied contents and metadata.
	dockerPop := vfs.PathOperation{Root: root, Start: root, Path: makeFPath("/var/lib/docker")}
	dockerVD, err := vfsObj.GetDentryAt(sctx, creds, &dockerPop, &vfs.GetDentryOptions{})
	if err != nil {
		t.Fatalf("GetDentryAt(/var/lib/docker): %v", err)
	}
	if gotFS := dockerVD.Mount().Filesystem().FilesystemType().Name(); gotFS != "tmpfs" {
		dockerVD.DecRef(sctx)
		t.Fatalf("/var/lib/docker fs = %q, want tmpfs", gotFS)
	}
	dockerVD.DecRef(sctx)

	dockerSt, err := vfsObj.StatAt(sctx, creds, &dockerPop, &vfs.StatOptions{
		Mask: linux.STATX_MODE | linux.STATX_UID | linux.STATX_GID | linux.STATX_MTIME,
	})
	if err != nil {
		t.Fatalf("StatAt(/var/lib/docker): %v", err)
	}
	if dockerSt.Mode&0o7777 != 0o2710 || dockerSt.UID != 100 || dockerSt.GID != 200 || dockerSt.Mtime != wantMtime {
		t.Errorf("/var/lib/docker stat = mode %#o uid %d gid %d mtime %+v, want 02710 100 200 %+v",
			dockerSt.Mode&0o7777, dockerSt.UID, dockerSt.GID, dockerSt.Mtime, wantMtime)
	}

	// Seed file contents, setuid bit, ownership, mtime, hardlink, symlink, rodir, and FIFO preserved.
	fd, err := vfsObj.OpenAt(sctx, creds, &vfs.PathOperation{Root: root, Start: root, Path: makeFPath("/var/lib/docker/seed/hello.txt")}, &vfs.OpenOptions{Flags: linux.O_RDONLY})
	if err != nil {
		t.Fatalf("open seed file: %v", err)
	}
	buf := make([]byte, 32)
	n, rerr := fd.Read(sctx, usermem.BytesIOSequence(buf), vfs.ReadOptions{})
	fd.DecRef(sctx)
	if rerr != nil && rerr != io.EOF {
		t.Fatalf("read seed file: %v", rerr)
	}
	if string(buf[:n]) != "from-image" {
		t.Errorf("seed file = %q, want %q", string(buf[:n]), "from-image")
	}
	helloSt, err := vfsObj.StatAt(sctx, creds, &vfs.PathOperation{Root: root, Start: root, Path: makeFPath("/var/lib/docker/seed/hello.txt")}, &vfs.StatOptions{
		Mask: linux.STATX_MODE | linux.STATX_UID | linux.STATX_GID | linux.STATX_MTIME | linux.STATX_INO | linux.STATX_NLINK,
	})
	if err != nil {
		t.Fatalf("stat hello.txt: %v", err)
	}
	hardSt, err := vfsObj.StatAt(sctx, creds, &vfs.PathOperation{Root: root, Start: root, Path: makeFPath("/var/lib/docker/seed/hard.txt")}, &vfs.StatOptions{
		Mask: linux.STATX_INO | linux.STATX_NLINK,
	})
	if err != nil {
		t.Fatalf("stat hard.txt: %v", err)
	}
	if helloSt.UID != 999 || helloSt.GID != 998 || helloSt.Mode&0o7777 != 0o4755 || helloSt.Mtime != wantMtime {
		t.Errorf("hello.txt metadata = mode %#o uid %d gid %d mtime %+v, want 04755 999 998 %+v",
			helloSt.Mode&0o7777, helloSt.UID, helloSt.GID, helloSt.Mtime, wantMtime)
	}
	if helloSt.Ino != hardSt.Ino || hardSt.Nlink != 2 {
		t.Errorf("hardlink broken: hello ino=%d hard ino=%d nlink=%d", helloSt.Ino, hardSt.Ino, hardSt.Nlink)
	}
	roSt, err := vfsObj.StatAt(sctx, creds, &vfs.PathOperation{Root: root, Start: root, Path: makeFPath("/var/lib/docker/seed/rodir")}, &vfs.StatOptions{
		Mask: linux.STATX_MODE | linux.STATX_MTIME,
	})
	if err != nil || roSt.Mode&0o7777 != 0o555 || roSt.Mtime != wantMtime {
		t.Errorf("rodir = (%#o, %+v, %v), want 0555 %+v", roSt.Mode&0o7777, roSt.Mtime, err, wantMtime)
	}
	pipeSt, err := vfsObj.StatAt(sctx, creds, &vfs.PathOperation{Root: root, Start: root, Path: makeFPath("/var/lib/docker/seed/pipe")}, &vfs.StatOptions{
		Mask: linux.STATX_TYPE | linux.STATX_MODE,
	})
	if err != nil || pipeSt.Mode&linux.S_IFMT != linux.S_IFIFO || pipeSt.Mode&0o7777 != 0o660 {
		t.Errorf("pipe = (%#o, %v), want S_IFIFO|0660", pipeSt.Mode, err)
	}
	target, err := vfsObj.ReadlinkAt(sctx, creds, &vfs.PathOperation{Root: root, Start: root, Path: makeFPath("/var/lib/docker/seed/sym")})
	if err != nil || target != "hello.txt" {
		t.Errorf("symlink target = (%q, %v), want (%q, nil)", target, err, "hello.txt")
	}

	// 2. Nested overlay mount with upperdir inside /var/lib/docker succeeds.
	for _, dir := range []string{"/var/lib/docker/l", "/var/lib/docker/u", "/var/lib/docker/w", "/var/lib/docker/m"} {
		if err := vfsEnsureDirAll(sctx, vfsObj, creds, root, dir, 0o755); err != nil {
			t.Fatalf("mkdir %s: %v", dir, err)
		}
	}
	mountCtx := vfs.WithMountNamespace(vfs.WithRoot(sctx, root), mntns)
	nestedPop := vfs.PathOperation{Root: root, Start: root, Path: makeFPath("/var/lib/docker/m")}
	if _, err := vfsObj.MountAt(mountCtx, creds, "overlay", &nestedPop, "overlay", &vfs.MountOptions{
		GetFilesystemOptions: vfs.GetFilesystemOptions{
			Data: "lowerdir=/var/lib/docker/l,upperdir=/var/lib/docker/u,workdir=/var/lib/docker/w,index=off,redirect_dir=nofollow,volatile",
		},
	}); err != nil {
		t.Fatalf("nested overlay mount inside auto-mounted /var/lib/docker failed: %v", err)
	}

	// 3. Missing declared volume created as mode 0755 tmpfs.
	emptyPop := vfs.PathOperation{Root: root, Start: root, Path: makeFPath("/new-empty-vol")}
	emptyVD, err := vfsObj.GetDentryAt(sctx, creds, &emptyPop, &vfs.GetDentryOptions{})
	if err != nil {
		t.Fatalf("GetDentryAt(/new-empty-vol): %v", err)
	}
	if gotFS := emptyVD.Mount().Filesystem().FilesystemType().Name(); gotFS != "tmpfs" {
		emptyVD.DecRef(sctx)
		t.Fatalf("/new-empty-vol fs = %q, want tmpfs", gotFS)
	}
	emptyVD.DecRef(sctx)

	// 4. User-overridden, reserved, and non-directory paths were not auto-mounted.
	for _, skipped := range []string{"/user-overridden", "/user-parent/child", "/proc/bad", "/dev/shm/bad"} {
		if _, err := vfsObj.StatAt(sctx, creds, &vfs.PathOperation{Root: root, Start: root, Path: makeFPath(skipped)}, &vfs.StatOptions{Mask: linux.STATX_TYPE}); err == nil {
			t.Errorf("skipped path %s was unexpectedly created/mounted", skipped)
		}
	}
	regSt, err := vfsObj.StatAt(sctx, creds, &vfs.PathOperation{Root: root, Start: root, Path: makeFPath("/regular-file")}, &vfs.StatOptions{Mask: linux.STATX_TYPE})
	if err != nil || regSt.Mode&linux.S_IFMT != linux.S_IFREG {
		t.Errorf("/regular-file = (%#o, %v), want preserved regular file", regSt.Mode, err)
	}
}

func TestMountImageVolumesRejectsSymlinkEscapesLoopsAndDanglingIntermediates(t *testing.T) {
	sctx, vfsObj, creds, lowerVD, root, _ := newTestImageVolumeVFS(t)

	// Mount distinct kernel submounts (/proc, /dev, /dev/pts) so cross-mount
	// symlink targets match production boot order. Use tmpfs for /proc because
	// this unit harness builds VFS without a full kernel.Kernel.
	for _, dir := range []string{"/proc", "/dev", "/data", "/real-vol", "/var"} {
		if err := vfsEnsureDirAll(sctx, vfsObj, creds, lowerVD, dir, 0o755); err != nil {
			t.Fatalf("mkdir %s: %v", dir, err)
		}
	}
	subMounts := make(map[string]*vfs.Mount)
	for _, sub := range []struct{ path, fs string }{
		{"/proc", "tmpfs"},
		{"/dev", "devtmpfs"},
	} {
		pop := vfs.PathOperation{Root: root, Start: root, Path: makeFPath(sub.path)}
		mnt, err := vfsObj.MountAt(sctx, creds, "", &pop, sub.fs, &vfs.MountOptions{
			GetFilesystemOptions: vfs.GetFilesystemOptions{InternalMount: true},
		})
		if err != nil {
			t.Fatalf("mount %s: %v", sub.path, err)
		}
		subMounts[sub.path] = mnt
	}
	if err := vfsEnsureDirAll(sctx, vfsObj, creds, root, "/dev/pts", 0o755); err != nil {
		t.Fatalf("mkdir /dev/pts: %v", err)
	}
	devptsMnt, err := vfsObj.MountAt(sctx, creds, "", &vfs.PathOperation{Root: root, Start: root, Path: makeFPath("/dev/pts")}, "devpts", &vfs.MountOptions{
		GetFilesystemOptions: vfs.GetFilesystemOptions{InternalMount: true},
	})
	if err != nil {
		t.Fatalf("mount /dev/pts: %v", err)
	}
	subMounts["/dev/pts"] = devptsMnt

	// Plant hostile / quirky symlinks inside the image layer.
	for _, link := range []struct{ name, target string }{
		{"/to-root", "/"},
		{"/to-proc", "/proc"},
		{"/to-dev", "/dev"},
		{"/to-dev-pts", "/dev/pts"},
		{"/to-user", "/data"},
		{"/alias-vol", "/real-vol"},
		{"/var/run", "/missing-run"}, // intermediate dangling symlink
		{"/loop", "/loop"},           // symlink loop (ELOOP)
	} {
		if err := vfsObj.SymlinkAt(sctx, creds, &vfs.PathOperation{Root: lowerVD, Start: lowerVD, Path: makeFPath(link.name)}, link.target); err != nil {
			t.Fatalf("symlink %s -> %s: %v", link.name, link.target, err)
		}
	}
	if err := vfsWriteFile(sctx, vfsObj, creds, lowerVD, "/real-vol/tag", []byte("once"), 0o644); err != nil {
		t.Fatalf("write /real-vol/tag: %v", err)
	}

	sb := &Sandbox{
		resolvedImg: &oci.ResolvedImage{
			Config: oci.RuntimeConfig{
				Volumes: map[string]struct{}{
					"/to-root":       {},
					"/to-proc":       {},
					"/to-dev":        {},
					"/to-dev/newdir": {},
					"/to-dev-pts":    {},
					"/to-user":       {},
					"/to-user/sub":   {},
					"/real-vol":      {},
					"/alias-vol":     {},
					"/var/run/app":   {},
					"/loop":          {},
					"/loop/sub":      {},
				},
			},
		},
		mounts: []sandboxMount{
			{Mount: Mount{Kind: MountTmpfs, GuestPath: "/data"}},
		},
	}

	if err := sb.mountImageVolumes(sctx, vfsObj, creds, root); err != nil {
		t.Fatalf("mountImageVolumes failed on hostile/dangling symlinks: %v", err)
	}

	// Marking root read-only (ReadOnlyRoot) must remain effective on "/" and
	// kernel submounts must keep their real filesystem types.
	if err := vfsObj.SetMountReadOnly(root.Mount(), true); err != nil {
		t.Fatalf("SetMountReadOnly: %v", err)
	}
	rootCheck, err := vfsObj.GetDentryAt(sctx, creds, &vfs.PathOperation{Root: root, Start: root, Path: makeFPath("/")}, &vfs.GetDentryOptions{})
	if err != nil {
		t.Fatalf("GetDentryAt(/): %v", err)
	}
	if rootCheck.Mount() != root.Mount() || !rootCheck.Mount().ReadOnly() {
		rootCheck.DecRef(sctx)
		t.Fatal("root mount was overmounted or lost read-only status")
	}
	rootCheck.DecRef(sctx)

	for _, want := range []struct{ path, fs string }{
		{"/proc", "tmpfs"},
		{"/dev", "dev"},
		{"/dev/pts", "devpts"},
		{"/data", "overlay"}, // not pre-mounted with hidden tmpfs before user mounts run
		{"/real-vol", "tmpfs"},
	} {
		vd, err := vfsObj.GetDentryAt(sctx, creds, &vfs.PathOperation{Root: root, Start: root, Path: makeFPath(want.path)}, &vfs.GetDentryOptions{})
		if err != nil {
			t.Fatalf("GetDentryAt(%s): %v", want.path, err)
		}
		got := vd.Mount().Filesystem().FilesystemType().Name()
		if origMnt, ok := subMounts[want.path]; ok && vd.Mount() != origMnt {
			t.Errorf("%s mount was replaced by an image volume", want.path)
		}
		vd.DecRef(sctx)
		if got != want.fs {
			t.Errorf("%s fs = %q, want %q", want.path, got, want.fs)
		}
	}
	if _, err := vfsObj.StatAt(sctx, creds, &vfs.PathOperation{Root: root, Start: root, Path: makeFPath("/dev/newdir")}, &vfs.StatOptions{Mask: linux.STATX_TYPE}); err == nil {
		t.Error("/dev/newdir was created via symlink escape /to-dev/newdir")
	}
	// /real-vol stays writable even with ReadOnlyRoot.
	if err := vfsWriteFile(sctx, vfsObj, creds, root, "/real-vol/writable", []byte("ok"), 0o644); err != nil {
		t.Errorf("write to /real-vol under ReadOnlyRoot failed: %v", err)
	}
}

func TestMountImageVolumesNestedVolumesAvoidDuplicationAndEnforceBudget(t *testing.T) {
	sctx, vfsObj, creds, lowerVD, root, _ := newTestImageVolumeVFS(t)

	// Create /nest/top.txt (100 bytes) and /nest/child/deep.txt (200 bytes).
	if err := vfsEnsureDirAll(sctx, vfsObj, creds, lowerVD, "/nest/child", 0o755); err != nil {
		t.Fatalf("mkdir /nest/child: %v", err)
	}
	if err := vfsWriteFile(sctx, vfsObj, creds, lowerVD, "/nest/top.txt", bytes.Repeat([]byte("a"), 100), 0o644); err != nil {
		t.Fatalf("write top.txt: %v", err)
	}
	if err := vfsWriteFile(sctx, vfsObj, creds, lowerVD, "/nest/child/deep.txt", bytes.Repeat([]byte("b"), 200), 0o644); err != nil {
		t.Fatalf("write deep.txt: %v", err)
	}

	childMounts := map[string]struct{}{
		"/nest":       {},
		"/nest/child": {},
	}
	budget := imageVolumeCopyBudget{maxEntries: 100, maxBytes: 350} // 100 + 200 = 300 <= 350; duplicating deep.txt would be 500 > 350!
	buf := make([]byte, 4096)

	sb := &Sandbox{}
	tNest, ok, err := sb.resolveImageVolumeTarget(sctx, vfsObj, creds, root, "/nest")
	if err != nil || !ok {
		t.Fatalf("resolve /nest: ok=%v err=%v", ok, err)
	}
	tChild, ok, err := sb.resolveImageVolumeTarget(sctx, vfsObj, creds, root, "/nest/child")
	if err != nil || !ok {
		t.Fatalf("resolve /nest/child: ok=%v err=%v", ok, err)
	}

	shared := imageVolumeCopy{tmpfsOpts: memoryTmpfsOptions(0), childMounts: childMounts, budget: &budget, buf: buf}
	nestVD, err := prepareImageVolumeTmpfs(sctx, vfsObj, creds, root, tNest, shared)
	if err != nil {
		t.Fatalf("prepare /nest: %v", err)
	}
	defer nestVD.DecRef(sctx)
	childVD, err := prepareImageVolumeTmpfs(sctx, vfsObj, creds, root, tChild, shared)
	if err != nil {
		t.Fatalf("prepare /nest/child: %v", err)
	}
	defer childVD.DecRef(sctx)

	if budget.bytes != 300 {
		t.Fatalf("copied bytes across nested volumes = %d, want 300 (no shadowed duplication)", budget.bytes)
	}
	// Verify /nest's tmpfs has empty /child directory (deep.txt was NOT copied into /nest).
	if _, err := vfsObj.StatAt(sctx, creds, &vfs.PathOperation{Root: nestVD, Start: nestVD, Path: makeFPath("/child/deep.txt")}, &vfs.StatOptions{Mask: linux.STATX_TYPE}); !linuxerr.Equals(linuxerr.ENOENT, err) {
		t.Errorf("/child/deep.txt in parent tmpfs = %v, want ENOENT", err)
	}
	// Verify /nest/child's tmpfs has /deep.txt.
	if _, err := vfsObj.StatAt(sctx, creds, &vfs.PathOperation{Root: childVD, Start: childVD, Path: makeFPath("/deep.txt")}, &vfs.StatOptions{Mask: linux.STATX_TYPE}); err != nil {
		t.Errorf("/deep.txt missing in child tmpfs: %v", err)
	}

	// Verify budget exhaustion fails closed with ENOSPC.
	tinyBudget := imageVolumeCopyBudget{maxEntries: 100, maxBytes: 50}
	shared.budget = &tinyBudget
	if vd, err := prepareImageVolumeTmpfs(sctx, vfsObj, creds, root, tNest, shared); err == nil {
		vd.DecRef(sctx)
		t.Fatal("prepareImageVolumeTmpfs exceeded tiny byte budget without error")
	} else if !errors.Is(err, linuxerr.ENOSPC) {
		t.Errorf("budget error = %v, want ENOSPC", err)
	}
}

func TestMountImageVolumesFollowsTunables(t *testing.T) {
	t.Run("max_count", func(t *testing.T) {
		sctx, vfsObj, creds, _, root, _ := newTestImageVolumeVFS(t)
		tuned, err := tuning.Values{}.WithInt(tuning.FSImageVolumeMaxCount, 2)
		if err != nil {
			t.Fatal(err)
		}
		sb := &Sandbox{
			cfg: Config{Tuning: tuned},
			resolvedImg: &oci.ResolvedImage{
				Config: oci.RuntimeConfig{
					Volumes: map[string]struct{}{
						"/v1": {},
						"/v2": {},
						"/v3": {},
					},
				},
			},
		}
		err = sb.mountImageVolumes(sctx, vfsObj, creds, root)
		if !errors.Is(err, linuxerr.ENOSPC) || !strings.Contains(err.Error(), "fs.image_volume.max_count") {
			t.Fatalf("mountImageVolumes(3 vols, max=2) = %v, want ENOSPC naming fs.image_volume.max_count", err)
		}

		// Raising fs.image_volume.max_count allows all three volumes to mount.
		tuned, err = tuning.Values{}.WithInt(tuning.FSImageVolumeMaxCount, 3)
		if err != nil {
			t.Fatal(err)
		}
		sb.cfg.Tuning = tuned
		if err := sb.mountImageVolumes(sctx, vfsObj, creds, root); err != nil {
			t.Fatalf("mountImageVolumes(3 vols, max=3): %v", err)
		}
	})

	t.Run("max_copy_bytes", func(t *testing.T) {
		sctx, vfsObj, creds, lowerVD, root, _ := newTestImageVolumeVFS(t)
		if err := vfsEnsureDirAll(sctx, vfsObj, creds, lowerVD, "/seed", 0o755); err != nil {
			t.Fatal(err)
		}
		if err := vfsWriteFile(sctx, vfsObj, creds, lowerVD, "/seed/blob", bytes.Repeat([]byte("z"), 2048), 0o644); err != nil {
			t.Fatal(err)
		}

		small, err := tuning.Values{}.WithSize(tuning.FSImageVolumeMaxCopyBytes, 1024)
		if err != nil {
			t.Fatal(err)
		}
		// Lowering fs.image_volume.max_copy_bytes below the 16 MiB memory floor
		// keeps the lowered limit even when --memory is configured.
		sb := &Sandbox{
			cfg: Config{
				Tuning:    small,
				Resources: Resources{MemoryBytes: 512 << 20},
			},
			resolvedImg: &oci.ResolvedImage{
				Config: oci.RuntimeConfig{Volumes: map[string]struct{}{"/seed": {}}},
			},
		}
		err = sb.mountImageVolumes(sctx, vfsObj, creds, root)
		if !errors.Is(err, linuxerr.ENOSPC) || !strings.Contains(err.Error(), "fs.image_volume.max_copy_bytes") {
			t.Fatalf("mountImageVolumes(2KiB, max=1KiB, mem=512MiB) = %v, want ENOSPC naming fs.image_volume.max_copy_bytes", err)
		}

		large, err := tuning.Values{}.WithSize(tuning.FSImageVolumeMaxCopyBytes, 4096)
		if err != nil {
			t.Fatal(err)
		}
		sb.cfg.Tuning = large
		if err := sb.mountImageVolumes(sctx, vfsObj, creds, root); err != nil {
			t.Fatalf("mountImageVolumes(2KiB, max=4KiB): %v", err)
		}
		// Runtime writes to the mounted tmpfs are not bounded by the boot copy budget.
		if err := vfsWriteFile(sctx, vfsObj, creds, root, "/seed/runtime", bytes.Repeat([]byte("r"), 16384), 0o644); err != nil {
			t.Fatalf("runtime write exceeding boot copy budget failed: %v", err)
		}
	})

	t.Run("max_copy_entries", func(t *testing.T) {
		sctx, vfsObj, creds, lowerVD, root, _ := newTestImageVolumeVFS(t)
		if err := vfsEnsureDirAll(sctx, vfsObj, creds, lowerVD, "/many", 0o755); err != nil {
			t.Fatal(err)
		}
		for _, name := range []string{"/many/a", "/many/b", "/many/c"} {
			if err := vfsWriteFile(sctx, vfsObj, creds, lowerVD, name, []byte("x"), 0o644); err != nil {
				t.Fatal(err)
			}
		}

		small, err := tuning.Values{}.WithInt(tuning.FSImageVolumeMaxCopyEntries, 2)
		if err != nil {
			t.Fatal(err)
		}
		sb := &Sandbox{
			cfg: Config{Tuning: small},
			resolvedImg: &oci.ResolvedImage{
				Config: oci.RuntimeConfig{Volumes: map[string]struct{}{"/many": {}}},
			},
		}
		err = sb.mountImageVolumes(sctx, vfsObj, creds, root)
		if !errors.Is(err, linuxerr.ENOSPC) || !strings.Contains(err.Error(), "fs.image_volume.max_copy_entries") {
			t.Fatalf("mountImageVolumes(3 files, max=2) = %v, want ENOSPC naming fs.image_volume.max_copy_entries", err)
		}

		large, err := tuning.Values{}.WithInt(tuning.FSImageVolumeMaxCopyEntries, 10)
		if err != nil {
			t.Fatal(err)
		}
		sb.cfg.Tuning = large
		if err := sb.mountImageVolumes(sctx, vfsObj, creds, root); err != nil {
			t.Fatalf("mountImageVolumes(3 files, max=10): %v", err)
		}
	})

	t.Run("memory_limit_caps_copy_bytes", func(t *testing.T) {
		raised, err := tuning.Values{}.WithSize(tuning.FSImageVolumeMaxCopyBytes, 2<<30)
		if err != nil {
			t.Fatal(err)
		}
		sbNoMem := &Sandbox{cfg: Config{Tuning: raised}}
		if got := sbNoMem.newImageVolumeCopyBudget().maxBytes; got != 2<<30 {
			t.Fatalf("copy budget without --memory = %d, want 2GiB", got)
		}
		sbWithMem := &Sandbox{cfg: Config{
			Tuning:    raised,
			Resources: Resources{MemoryBytes: 512 << 20},
		}}
		memBudget := sbWithMem.newImageVolumeCopyBudget()
		if memBudget.maxBytes != 256<<20 || !memBudget.cappedByMemory {
			t.Fatalf("copy budget with --memory 512m = (%d, capped=%v), want (256MiB, true)", memBudget.maxBytes, memBudget.cappedByMemory)
		}
		if err := memBudget.takeBytes((256 << 20) + 1); !errors.Is(err, linuxerr.ENOSPC) || !strings.Contains(err.Error(), "--memory") {
			t.Fatalf("capped takeBytes error = %v, want ENOSPC naming --memory", err)
		}

		// Small --memory clamps at the 16 MiB floor and still reports --memory on ENOSPC.
		sbTinyMem := &Sandbox{cfg: Config{
			Resources: Resources{MemoryBytes: 16 << 20},
		}}
		tinyBudget := sbTinyMem.newImageVolumeCopyBudget()
		if tinyBudget.maxBytes != imageVolumeMinBudgetBytes || !tinyBudget.cappedByMemory {
			t.Fatalf("copy budget with --memory 16m = (%d, capped=%v), want (%d, true)", tinyBudget.maxBytes, tinyBudget.cappedByMemory, imageVolumeMinBudgetBytes)
		}
		if err := tinyBudget.takeBytes(imageVolumeMinBudgetBytes + 1); !errors.Is(err, linuxerr.ENOSPC) || !strings.Contains(err.Error(), "--memory") {
			t.Fatalf("tiny-memory takeBytes error = %v, want ENOSPC naming --memory", err)
		}
	})
}
