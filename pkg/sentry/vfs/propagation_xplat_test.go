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

package vfs_test

import (
	"bytes"
	"os"
	"strings"
	"testing"

	"z.gfire.dev/gvx/pkg/abi/linux"
	gvcontext "z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/fspath"
	"z.gfire.dev/gvx/pkg/memutil"
	"z.gfire.dev/gvx/pkg/refs"
	"z.gfire.dev/gvx/pkg/sentry/fsimpl/nsfs"
	"z.gfire.dev/gvx/pkg/sentry/fsimpl/overlay"
	"z.gfire.dev/gvx/pkg/sentry/fsimpl/tmpfs"
	"z.gfire.dev/gvx/pkg/sentry/kernel/auth"
	"z.gfire.dev/gvx/pkg/sentry/ktime"
	"z.gfire.dev/gvx/pkg/sentry/pgalloc"
	"z.gfire.dev/gvx/pkg/sentry/uniqueid"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
)

type propTestUIDProvider struct {
	next uint64
}

func (p *propTestUIDProvider) UniqueID() uint64 {
	p.next++
	return p.next
}

type propTestEnv struct {
	t      *testing.T
	ctx    gvcontext.Context
	creds  *auth.Credentials
	vfsObj *vfs.VirtualFilesystem
	mntns  *vfs.MountNamespace
	root   vfs.VirtualDentry
}

func newPropTestEnv(t *testing.T) *propTestEnv {
	t.Helper()

	memFD, err := memutil.CreateMemFD("vfs-prop-test", 0)
	if err != nil {
		t.Fatalf("CreateMemFD: %v", err)
	}
	mf, err := pgalloc.NewMemoryFile(os.NewFile(uintptr(memFD), "vfs-prop-test"), pgalloc.MemoryFileOpts{})
	if err != nil {
		t.Fatalf("NewMemoryFile: %v", err)
	}
	t.Cleanup(mf.Destroy)

	creds := auth.NewRootCredentials(auth.NewRootUserNamespace())
	clock := &ktime.SyntheticClock{}
	clock.Store(ktime.FromNanoseconds(1_700_000_000_000_000_000))
	baseCtx := gvcontext.WithValues(gvcontext.Background(), map[any]any{
		pgalloc.CtxMemoryFile:              mf,
		ktime.CtxRealtimeClock:             clock,
		auth.CtxCredentials:                creds,
		uniqueid.CtxGlobalUniqueID:         uint64(1),
		uniqueid.CtxGlobalUniqueIDProvider: &propTestUIDProvider{},
	})

	vfsObj := &vfs.VirtualFilesystem{}
	if err := vfsObj.Init(baseCtx); err != nil {
		t.Fatalf("VirtualFilesystem.Init: %v", err)
	}
	vfsObj.MustRegisterFilesystemType(tmpfs.Name, tmpfs.FilesystemType{}, &vfs.RegisterFilesystemTypeOptions{
		AllowUserMount: true,
	})
	vfsObj.MustRegisterFilesystemType(overlay.Name, overlay.FilesystemType{}, &vfs.RegisterFilesystemTypeOptions{
		AllowUserMount: true,
	})

	mntns, err := vfsObj.NewMountNamespace(baseCtx, creds, "", tmpfs.Name, &vfs.MountOptions{}, nil)
	if err != nil {
		t.Fatalf("NewMountNamespace: %v", err)
	}
	root := mntns.Root(baseCtx)
	ctx := vfs.WithRoot(vfs.WithMountNamespace(baseCtx, mntns), root)
	t.Cleanup(func() {
		root.DecRef(ctx)
		mntns.DecRef(ctx)
		vfsObj.Release(baseCtx)
	})

	return &propTestEnv{
		t:      t,
		ctx:    ctx,
		creds:  creds,
		vfsObj: vfsObj,
		mntns:  mntns,
		root:   root,
	}
}

func (e *propTestEnv) pop(p string) *vfs.PathOperation {
	return &vfs.PathOperation{
		Root:               e.root,
		Start:              e.root,
		Path:               fspath.Parse(p),
		FollowFinalSymlink: true,
	}
}

func (e *propTestEnv) popNoFollow(p string) *vfs.PathOperation {
	return &vfs.PathOperation{
		Root:               e.root,
		Start:              e.root,
		Path:               fspath.Parse(p),
		FollowFinalSymlink: false,
	}
}

func (e *propTestEnv) mkdirAll(paths ...string) {
	e.t.Helper()
	for _, p := range paths {
		if err := e.vfsObj.MkdirAt(e.ctx, e.creds, e.popNoFollow(p), &vfs.MkdirOptions{Mode: 0o755}); err != nil {
			e.t.Fatalf("MkdirAt(%q): %v", p, err)
		}
	}
}

func (e *propTestEnv) mountInfo() string {
	e.t.Helper()
	var buf bytes.Buffer
	if err := e.vfsObj.GenerateProcMountInfo(e.ctx, e.root, &buf); err != nil {
		e.t.Fatalf("GenerateProcMountInfo: %v", err)
	}
	return buf.String()
}

func (e *propTestEnv) hasMountAt(mountpoint string) bool {
	e.t.Helper()
	for line := range strings.SplitSeq(e.mountInfo(), "\n") {
		fields := strings.Fields(line)
		if len(fields) >= 5 && fields[4] == mountpoint {
			return true
		}
	}
	return false
}

func (e *propTestEnv) mountTmpfs(target string) {
	e.t.Helper()
	if _, err := e.vfsObj.MountAt(e.ctx, e.creds, "", e.pop(target), tmpfs.Name, &vfs.MountOptions{}); err != nil {
		e.t.Fatalf("MountAt(tmpfs, %q): %v", target, err)
	}
}

func (e *propTestEnv) bindMount(src, dst string) {
	e.t.Helper()
	if err := e.vfsObj.BindAt(e.ctx, e.creds, e.pop(src), e.pop(dst), false); err != nil {
		e.t.Fatalf("BindAt(%q -> %q): %v", src, dst, err)
	}
}

func (e *propTestEnv) setProp(target string, flag uint32) {
	e.t.Helper()
	if err := e.vfsObj.SetMountPropagationAt(e.ctx, e.creds, e.pop(target), flag); err != nil {
		e.t.Fatalf("SetMountPropagationAt(%q, %#x): %v", target, flag, err)
	}
}

func TestUmountPropagatedSharedPeerOverlaySucceeds(t *testing.T) {
	e := newPropTestEnv(t)
	e.mkdirAll("/var", "/var/lib", "/var/lib/docker", "/tmp", "/tmp/snapmount")

	// Mount /var/lib/docker as MS_SHARED, mirroring docker:dind.
	e.mountTmpfs("/var/lib/docker")
	e.setProp("/var/lib/docker", linux.MS_SHARED)
	e.mkdirAll("/var/lib/docker/snap", "/var/lib/docker/snap/fs")

	// Bind-mount the snapshot directory into /tmp; it inherits /var/lib/docker's peer group.
	e.bindMount("/var/lib/docker/snap/fs", "/tmp/snapmount")

	// Perform the userxattr-check overlay mount inside the bind mount.
	e.mkdirAll(
		"/tmp/snapmount/check",
		"/tmp/snapmount/check/lower1",
		"/tmp/snapmount/check/lower2",
		"/tmp/snapmount/check/upper",
		"/tmp/snapmount/check/work",
		"/tmp/snapmount/check/merged",
	)
	ovlOpts := &vfs.MountOptions{
		ReadOnly: true,
		GetFilesystemOptions: vfs.GetFilesystemOptions{
			Data: "lowerdir=/tmp/snapmount/check/lower2:/tmp/snapmount/check/lower1,upperdir=/tmp/snapmount/check/upper,workdir=/tmp/snapmount/check/work,userxattr",
		},
	}
	if _, err := e.vfsObj.MountAt(e.ctx, e.creds, "overlay", e.pop("/tmp/snapmount/check/merged"), overlay.Name, ovlOpts); err != nil {
		t.Fatalf("MountAt(overlay): %v", err)
	}

	const (
		tmpMerged    = "/tmp/snapmount/check/merged"
		dockerMerged = "/var/lib/docker/snap/fs/check/merged"
	)
	if !e.hasMountAt(tmpMerged) || !e.hasMountAt(dockerMerged) {
		t.Fatalf("expected propagated overlay mounts at %q and %q, mountinfo:\n%s", tmpMerged, dockerMerged, e.mountInfo())
	}

	// Eager umount (flags=0) must unmount both the target and its propagated peer.
	if err := e.vfsObj.UmountAt(e.ctx, e.creds, e.pop(tmpMerged), &vfs.UmountOptions{}); err != nil {
		t.Fatalf("UmountAt(%q, 0) = %v, want nil", tmpMerged, err)
	}
	if e.hasMountAt(tmpMerged) || e.hasMountAt(dockerMerged) {
		t.Fatalf("overlay mounts leaked after umount, mountinfo:\n%s", e.mountInfo())
	}

	for _, dir := range []string{
		"/tmp/snapmount/check/merged",
		"/tmp/snapmount/check/work/work",
		"/tmp/snapmount/check/work",
		"/tmp/snapmount/check/upper",
		"/tmp/snapmount/check/lower2",
		"/tmp/snapmount/check/lower1",
		"/tmp/snapmount/check",
	} {
		if err := e.vfsObj.RmdirAt(e.ctx, e.creds, e.popNoFollow(dir)); err != nil {
			t.Fatalf("RmdirAt(%q): %v", dir, err)
		}
	}
	if err := e.vfsObj.UmountAt(e.ctx, e.creds, e.pop("/tmp/snapmount"), &vfs.UmountOptions{}); err != nil {
		t.Fatalf("UmountAt(/tmp/snapmount, 0) = %v, want nil", err)
	}
	if err := e.vfsObj.RmdirAt(e.ctx, e.creds, e.popNoFollow("/tmp/snapmount")); err != nil {
		t.Fatalf("RmdirAt(/tmp/snapmount): %v", err)
	}
}

func TestUmountPropagatedFollowerMountSucceeds(t *testing.T) {
	e := newPropTestEnv(t)
	e.mkdirAll("/leader", "/follower")

	e.mountTmpfs("/leader")
	e.setProp("/leader", linux.MS_SHARED)
	e.bindMount("/leader", "/follower")
	e.setProp("/follower", linux.MS_SLAVE)
	e.mkdirAll("/leader/sub")

	e.mountTmpfs("/leader/sub")
	if !e.hasMountAt("/leader/sub") || !e.hasMountAt("/follower/sub") {
		t.Fatalf("expected propagated mount at /follower/sub, mountinfo:\n%s", e.mountInfo())
	}

	if err := e.vfsObj.UmountAt(e.ctx, e.creds, e.pop("/leader/sub"), &vfs.UmountOptions{}); err != nil {
		t.Fatalf("UmountAt(/leader/sub, 0) = %v, want nil", err)
	}
	if e.hasMountAt("/leader/sub") || e.hasMountAt("/follower/sub") {
		t.Fatalf("mounts remained after umount, mountinfo:\n%s", e.mountInfo())
	}
}

func TestUmountPropagatedPeerReturnsEBUSYWhenPeerHeld(t *testing.T) {
	e := newPropTestEnv(t)
	e.mkdirAll("/peer1", "/peer2")

	e.mountTmpfs("/peer1")
	e.setProp("/peer1", linux.MS_SHARED)
	e.bindMount("/peer1", "/peer2")
	e.mkdirAll("/peer1/sub")

	e.mountTmpfs("/peer1/sub")
	held, err := e.vfsObj.GetDentryAt(e.ctx, e.creds, e.pop("/peer2/sub"), &vfs.GetDentryOptions{})
	if err != nil {
		t.Fatalf("GetDentryAt(/peer2/sub): %v", err)
	}

	err = e.vfsObj.UmountAt(e.ctx, e.creds, e.pop("/peer1/sub"), &vfs.UmountOptions{})
	if !linuxerr.Equals(linuxerr.EBUSY, err) {
		held.DecRef(e.ctx)
		t.Fatalf("UmountAt(/peer1/sub) while /peer2/sub held = %v, want EBUSY", err)
	}

	held.DecRef(e.ctx)
	if err := e.vfsObj.UmountAt(e.ctx, e.creds, e.pop("/peer1/sub"), &vfs.UmountOptions{}); err != nil {
		t.Fatalf("UmountAt(/peer1/sub) after releasing /peer2/sub = %v, want nil", err)
	}
	if e.hasMountAt("/peer1/sub") || e.hasMountAt("/peer2/sub") {
		t.Fatalf("mounts remained after umount, mountinfo:\n%s", e.mountInfo())
	}
}

func (e *propTestEnv) countMountsAt(mountpoint string) int {
	e.t.Helper()
	count := 0
	for line := range strings.SplitSeq(e.mountInfo(), "\n") {
		fields := strings.Fields(line)
		if len(fields) >= 5 && fields[4] == mountpoint {
			count++
		}
	}
	return count
}

func TestUmountPropagatedFollowerCoveredByMount(t *testing.T) {
	for _, holdUnderCover := range []bool{false, true} {
		name := "idle_covered_follower"
		if holdUnderCover {
			name = "busy_covered_follower"
		}
		t.Run(name, func(t *testing.T) {
			e := newPropTestEnv(t)
			e.mkdirAll("/leader", "/follower")

			e.mountTmpfs("/leader")
			e.setProp("/leader", linux.MS_SHARED)
			e.bindMount("/leader", "/follower")
			e.setProp("/follower", linux.MS_SLAVE)
			e.mkdirAll("/leader/sub")

			// Propagates M1 to /follower/sub.
			e.mountTmpfs("/leader/sub")
			var held vfs.VirtualDentry
			if holdUnderCover {
				var err error
				held, err = e.vfsObj.GetDentryAt(e.ctx, e.creds, e.pop("/follower/sub"), &vfs.GetDentryOptions{})
				if err != nil {
					t.Fatalf("GetDentryAt(/follower/sub): %v", err)
				}
			}

			// Cover /follower/sub with M2 (does not propagate back to /leader).
			e.mountTmpfs("/follower/sub")
			e.mkdirAll("/follower/sub/cover_marker")

			err := e.vfsObj.UmountAt(e.ctx, e.creds, e.pop("/leader/sub"), &vfs.UmountOptions{})
			if holdUnderCover {
				if !linuxerr.Equals(linuxerr.EBUSY, err) {
					held.DecRef(e.ctx)
					t.Fatalf("UmountAt(/leader/sub) with held covered follower = %v, want EBUSY", err)
				}
				held.DecRef(e.ctx)
				if err := e.vfsObj.UmountAt(e.ctx, e.creds, e.pop("/leader/sub"), &vfs.UmountOptions{}); err != nil {
					t.Fatalf("UmountAt(/leader/sub) after releasing covered follower = %v, want nil", err)
				}
			} else if err != nil {
				t.Fatalf("UmountAt(/leader/sub) with idle covered follower = %v, want nil", err)
			}

			if e.hasMountAt("/leader/sub") {
				t.Fatalf("/leader/sub remained mounted after umount, mountinfo:\n%s", e.mountInfo())
			}
			// Only the reparented covering mount M2 must remain at /follower/sub.
			if got := e.countMountsAt("/follower/sub"); got != 1 {
				t.Fatalf("mounts at /follower/sub = %d, want 1; mountinfo:\n%s", got, e.mountInfo())
			}
			if _, err := e.vfsObj.StatAt(e.ctx, e.creds, e.pop("/follower/sub/cover_marker"), &vfs.StatOptions{}); err != nil {
				t.Fatalf("covering mount marker missing at /follower/sub/cover_marker: %v", err)
			}
		})
	}
}

func TestUmountPropagatedFollowerWithNonCoveringSubmountIsSkipped(t *testing.T) {
	e := newPropTestEnv(t)
	e.mkdirAll("/leader", "/follower")

	e.mountTmpfs("/leader")
	e.setProp("/leader", linux.MS_SHARED)
	e.bindMount("/leader", "/follower")
	e.setProp("/follower", linux.MS_SLAVE)
	e.mkdirAll("/leader/sub")

	e.mountTmpfs("/leader/sub")
	e.mkdirAll("/follower/sub/nested")
	e.mountTmpfs("/follower/sub/nested")

	// Hold a reference on /follower/sub; because /follower/sub has a non-covering
	// submount, propagateUmount keeps it mounted so UmountAt(/leader/sub) succeeds.
	held, err := e.vfsObj.GetDentryAt(e.ctx, e.creds, e.pop("/follower/sub"), &vfs.GetDentryOptions{})
	if err != nil {
		t.Fatalf("GetDentryAt(/follower/sub): %v", err)
	}
	defer held.DecRef(e.ctx)

	if err := e.vfsObj.UmountAt(e.ctx, e.creds, e.pop("/leader/sub"), &vfs.UmountOptions{}); err != nil {
		t.Fatalf("UmountAt(/leader/sub, 0) with non-covering follower submount = %v, want nil", err)
	}
	if e.hasMountAt("/leader/sub") {
		t.Fatalf("/leader/sub remained mounted after umount, mountinfo:\n%s", e.mountInfo())
	}
	if !e.hasMountAt("/follower/sub") || !e.hasMountAt("/follower/sub/nested") {
		t.Fatalf("follower mount with non-covering submount was unexpectedly unmounted, mountinfo:\n%s", e.mountInfo())
	}
}

func TestSetMountAttrPropagationAndReadOnly(t *testing.T) {
	e := newPropTestEnv(t)
	e.mkdirAll("/data")
	e.mountTmpfs("/data")
	ro, empty := &vfs.MountOptions{ReadOnly: true}, &vfs.MountOptions{}
	if err := e.vfsObj.SetMountAttrAt(e.ctx, e.creds, e.pop("/data"), ro, empty, linux.MS_SHARED, false); err != nil {
		t.Fatal(err)
	}
	var mounts bytes.Buffer
	if err := e.vfsObj.GenerateProcMounts(e.ctx, e.root, &mounts); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(mounts.String(), "none /data tmpfs ro") || !strings.Contains(e.mountInfo(), " shared:") {
		t.Fatalf("expected a read-only shared mount: %s\n%s", &mounts, e.mountInfo())
	}
	if err := e.vfsObj.MkdirAt(e.ctx, e.creds, e.popNoFollow("/data/a"), &vfs.MkdirOptions{Mode: 0755}); !linuxerr.Equals(linuxerr.EROFS, err) {
		t.Fatalf("mkdir on read-only mount: got %v, want EROFS", err)
	}
	if err := e.vfsObj.SetMountAttrAt(e.ctx, e.creds, e.pop("/data"), empty, ro, linux.MS_PRIVATE, false); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(e.mountInfo(), " shared:") {
		t.Fatalf("mount stayed shared: %s", e.mountInfo())
	}
	e.mkdirAll("/data/a")
}

type mountNamespaceInodes struct{ mnt *vfs.Mount }

func (g mountNamespaceInodes) GetNamespaceInode(ctx gvcontext.Context, ns vfs.Namespace) refs.TryRefCounter {
	return nsfs.NewInode(ctx, g.mnt, ns)
}

func TestSetMountAttrRecursiveRollback(t *testing.T) {
	e := newPropTestEnv(t)
	e.mkdirAll("/tree")
	e.mountTmpfs("/tree")
	e.mkdirAll("/tree/sub")
	e.mountTmpfs("/tree/sub")
	fd, err := e.vfsObj.OpenAt(e.ctx, e.creds, e.pop("/tree/sub/busy"), &vfs.OpenOptions{Flags: linux.O_CREAT | linux.O_WRONLY, Mode: 0600})
	if err != nil {
		t.Fatal(err)
	}
	share := func() error {
		return e.vfsObj.SetMountAttrAt(e.ctx, e.creds, e.pop("/tree"), &vfs.MountOptions{ReadOnly: true}, &vfs.MountOptions{}, linux.MS_SHARED, true)
	}
	err = share()
	fd.DecRef(e.ctx)
	if !linuxerr.Equals(linuxerr.EBUSY, err) || strings.Contains(e.mountInfo(), " shared:") {
		t.Fatalf("busy subtree: got %v, want EBUSY and no shared mounts: %s", err, e.mountInfo())
	}
	e.mkdirAll("/tree/after-rollback")
	if err := share(); err != nil {
		t.Fatal(err)
	}
	if strings.Count(e.mountInfo(), " shared:") != 2 {
		t.Fatalf("expected both mounts to be shared: %s", e.mountInfo())
	}
}

func TestSetMountAttrDetachedOwner(t *testing.T) {
	e := newPropTestEnv(t)
	child, err := e.creds.NewChildUserNamespace()
	if err != nil {
		t.Fatal(err)
	}
	fs, err := nsfs.NewFilesystem(e.vfsObj)
	if err != nil {
		t.Fatal(err)
	}
	defer fs.DecRef(e.ctx)
	mnt := e.vfsObj.NewDisconnectedMount(fs, nil, &vfs.MountOptions{})
	defer mnt.DecRef(e.ctx)
	ns, err := e.vfsObj.CloneTreeToAnonNS(e.ctx, e.mntns, e.root, mountNamespaceInodes{mnt}, false)
	if err != nil {
		t.Fatal(err)
	}
	defer ns.DecRef(e.ctx)
	root := ns.Root(e.ctx)
	defer root.DecRef(e.ctx)
	pop := &vfs.PathOperation{Root: e.root, Start: root, Path: fspath.Parse(".")}
	set := &vfs.MountOptions{ReadOnly: true}
	if err := e.vfsObj.SetMountAttrAt(e.ctx, auth.NewRootCredentials(child), pop, set, &vfs.MountOptions{}, linux.MS_SHARED, false); !linuxerr.Equals(linuxerr.EPERM, err) {
		t.Fatalf("child changing detached mount: got %v, want EPERM", err)
	}
	if root.Mount().ReadOnly() {
		t.Fatal("denied change left detached mount read-only")
	}
	if err := e.vfsObj.SetMountAttrAt(e.ctx, e.creds, pop, set, &vfs.MountOptions{}, 0, false); err != nil {
		t.Fatalf("owner changing detached mount: %v", err)
	}
}

func TestSetMountAttrCannotUnlockInheritedReadOnly(t *testing.T) {
	e := newPropTestEnv(t)
	ro, empty := &vfs.MountOptions{ReadOnly: true}, &vfs.MountOptions{}
	if err := e.vfsObj.SetMountAttrAt(e.ctx, e.creds, e.pop("/"), ro, empty, 0, false); err != nil {
		t.Fatal(err)
	}
	child, err := e.creds.NewChildUserNamespace()
	if err != nil {
		t.Fatal(err)
	}
	fs, err := nsfs.NewFilesystem(e.vfsObj)
	if err != nil {
		t.Fatal(err)
	}
	defer fs.DecRef(e.ctx)
	mnt := e.vfsObj.NewDisconnectedMount(fs, nil, empty)
	defer mnt.DecRef(e.ctx)
	var root, cwd vfs.VirtualDentry
	ns, err := e.vfsObj.CloneMountNamespace(e.ctx, child, e.mntns, &root, &cwd, mountNamespaceInodes{mnt})
	if err != nil {
		t.Fatal(err)
	}
	defer ns.DecRef(e.ctx)
	root = ns.Root(e.ctx)
	defer root.DecRef(e.ctx)
	ctx := vfs.WithRoot(vfs.WithMountNamespace(e.ctx, ns), root)
	pop := &vfs.PathOperation{Root: root, Start: root, Path: fspath.Parse("/")}
	if err := e.vfsObj.SetMountAttrAt(ctx, auth.NewRootCredentials(child), pop, empty, ro, 0, false); !linuxerr.Equals(linuxerr.EPERM, err) {
		t.Fatalf("clearing inherited read-only flag: got %v, want EPERM", err)
	}
}

func TestUmountTargetMountReturnsEBUSYWhenHeld(t *testing.T) {
	e := newPropTestEnv(t)
	e.mkdirAll("/solo")
	e.mountTmpfs("/solo")
	if err := e.vfsObj.SetMountAttrAt(e.ctx, e.creds, e.pop("/solo"), &vfs.MountOptions{ReadOnly: true}, &vfs.MountOptions{}, 0, false); err != nil {
		t.Fatal(err)
	}

	held, err := e.vfsObj.GetDentryAt(e.ctx, e.creds, e.pop("/solo"), &vfs.GetDentryOptions{})
	if err != nil {
		t.Fatalf("GetDentryAt(/solo): %v", err)
	}
	err = e.vfsObj.UmountAt(e.ctx, e.creds, e.pop("/solo"), &vfs.UmountOptions{})
	if !linuxerr.Equals(linuxerr.EBUSY, err) {
		held.DecRef(e.ctx)
		t.Fatalf("UmountAt(/solo) while held = %v, want EBUSY", err)
	}
	held.DecRef(e.ctx)
	if err := e.vfsObj.UmountAt(e.ctx, e.creds, e.pop("/solo"), &vfs.UmountOptions{}); err != nil {
		t.Fatalf("UmountAt(/solo) after release = %v, want nil", err)
	}
}
