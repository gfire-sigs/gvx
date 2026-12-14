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
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"

	"z.gfire.dev/gvx/pkg/abi/linux"
	gvcontext "z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/fspath"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/memutil"
	"z.gfire.dev/gvx/pkg/sentry/arch"
	"z.gfire.dev/gvx/pkg/sentry/fsimpl/hostfs"
	"z.gfire.dev/gvx/pkg/sentry/fsimpl/overlay"
	"z.gfire.dev/gvx/pkg/sentry/fsimpl/tmpfs"
	"z.gfire.dev/gvx/pkg/sentry/kernel/auth"
	"z.gfire.dev/gvx/pkg/sentry/ktime"
	"z.gfire.dev/gvx/pkg/sentry/limits"
	"z.gfire.dev/gvx/pkg/sentry/memmap"
	"z.gfire.dev/gvx/pkg/sentry/mm"
	"z.gfire.dev/gvx/pkg/sentry/pgalloc"
	"z.gfire.dev/gvx/pkg/sentry/platform"
	"z.gfire.dev/gvx/pkg/sentry/uniqueid"
	"z.gfire.dev/gvx/pkg/sentry/usage"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
	"z.gfire.dev/gvx/pkg/usermem"
)

type mmTestPlatform struct{ platform.Platform }

func (mmTestPlatform) SupportsAddressSpaceIO() bool  { return false }
func (mmTestPlatform) MinUserAddress() hostarch.Addr { return hostarch.Addr(hostarch.PageSize) }
func (mmTestPlatform) MaxUserAddress() hostarch.Addr { return 0x0000_7fff_ffff_f000 }
func (mmTestPlatform) MapUnit() uint64               { return 0 }
func (mmTestPlatform) NewAddressSpace(platform.AddressSpaceOptions) (platform.AddressSpace, error) {
	return mmTestAddressSpace{}, nil
}

type mmTestAddressSpace struct{ platform.AddressSpace }

func (mmTestAddressSpace) Release()                    {}
func (mmTestAddressSpace) Unmap(hostarch.Addr, uint64) {}
func (mmTestAddressSpace) PreFork()                    {}
func (mmTestAddressSpace) PostFork()                   {}
func (mmTestAddressSpace) MapFile(hostarch.Addr, memmap.File, memmap.FileRange, hostarch.AccessType, bool) error {
	return nil
}

type mmTestContext struct {
	gvcontext.Context
	mf     *pgalloc.MemoryFile
	ls     *limits.LimitSet
	clock  *ktime.SyntheticClock
	nextID *atomic.Uint64
}

func (c mmTestContext) Value(key any) any {
	switch key {
	case pgalloc.CtxMemoryFile:
		return c.mf
	case limits.CtxLimits:
		return c.ls
	case ktime.CtxRealtimeClock:
		return c.clock
	case uniqueid.CtxGlobalUniqueID:
		return c.nextID.Add(1)
	case uniqueid.CtxGlobalUniqueIDProvider:
		return c
	default:
		return c.Context.Value(key)
	}
}

func (c mmTestContext) UniqueID() uint64 { return c.nextID.Add(1) }

func newMMTestMemoryFile(t *testing.T) *pgalloc.MemoryFile {
	t.Helper()
	fd, err := memutil.CreateMemFD("gvx-mm-hostfs-test", 0)
	if err != nil {
		t.Fatalf("CreateMemFD: %v", err)
	}
	mf, err := pgalloc.NewMemoryFile(os.NewFile(uintptr(fd), "gvx-mm-hostfs-test"), pgalloc.MemoryFileOpts{
		Accounting: usage.NewMemoryLocked(),
	})
	if err != nil {
		t.Fatalf("NewMemoryFile: %v", err)
	}
	t.Cleanup(mf.Destroy)
	return mf
}

func newTestMM(t *testing.T, mf *pgalloc.MemoryFile, ls *limits.LimitSet) *mm.MemoryManager {
	t.Helper()
	m, err := mm.NewMemoryManager(mmTestPlatform{}, mf)
	if err != nil {
		t.Fatalf("NewMemoryManager: %v", err)
	}
	if _, err := m.SetMmapLayout(arch.New(arch.Host), ls); err != nil {
		t.Fatalf("SetMmapLayout: %v", err)
	}
	return m
}

func mapFileIntoMM(t *testing.T, ctx gvcontext.Context, m *mm.MemoryManager, fd *vfs.FileDescription, length uint64, private bool, perms hostarch.AccessType) hostarch.Addr {
	t.Helper()
	opts := memmap.MMapOpts{
		Length:   length,
		Offset:   0,
		Perms:    perms,
		MaxPerms: perms,
		Private:  private,
	}
	if err := fd.ConfigureMMap(ctx, &opts); err != nil {
		t.Fatalf("ConfigureMMap: %v", err)
	}
	defer func() {
		if opts.MappingIdentity != nil {
			opts.MappingIdentity.DecRef(ctx)
		}
	}()
	addr, err := m.MMap(ctx, opts)
	if err != nil {
		t.Fatalf("mm.MMap: %v", err)
	}
	return addr
}

// TestHostFSMMSplitMProtectMRemapForkAndOverlay drives a real mm.MemoryManager
// against hostfs and overlay mounts across split VMA unmaps, mremap, and fork.
func TestHostFSMMSplitMProtectMRemapForkAndOverlay(t *testing.T) {
	hostDir := t.TempDir()
	page := uint64(hostarch.PageSize)
	total := 4 * page
	libBytes := bytes.Repeat([]byte("SHARED-LIB-ELF!!"), int(total)/16)
	if err := os.WriteFile(filepath.Join(hostDir, "libtorch.so"), libBytes, 0o644); err != nil {
		t.Fatalf("WriteFile(libtorch.so): %v", err)
	}
	sharedBytes := bytes.Repeat([]byte("S"), int(total))
	if err := os.WriteFile(filepath.Join(hostDir, "shared.dat"), sharedBytes, 0o644); err != nil {
		t.Fatalf("WriteFile(shared.dat): %v", err)
	}

	ws, err := hostfs.OpenWorkspace(hostDir, false)
	if err != nil {
		t.Fatalf("OpenWorkspace: %v", err)
	}
	defer func() { _ = ws.Close() }()

	mf := newMMTestMemoryFile(t)
	ws.SetChunkMemory(&memoryFileChunks{MemoryFile: mf})

	ls := limits.NewLimitSet()
	clock := &ktime.SyntheticClock{}
	clock.Store(ktime.FromNanoseconds(1_700_000_000_000_000_000))
	baseCtx := mmTestContext{
		Context: gvcontext.Background(),
		mf:      mf,
		ls:      ls,
		clock:   clock,
		nextID:  new(atomic.Uint64),
	}
	creds := auth.NewRootCredentials(auth.NewRootUserNamespace())

	vfsObj := &vfs.VirtualFilesystem{}
	if err := vfsObj.Init(baseCtx); err != nil {
		t.Fatalf("vfsObj.Init: %v", err)
	}
	defer vfsObj.Release(baseCtx)
	vfsObj.MustRegisterFilesystemType(hostfs.Name, hostfs.FilesystemType{}, &vfs.RegisterFilesystemTypeOptions{AllowUserMount: true})
	vfsObj.MustRegisterFilesystemType(tmpfs.Name, tmpfs.FilesystemType{}, &vfs.RegisterFilesystemTypeOptions{AllowUserMount: true})
	vfsObj.MustRegisterFilesystemType(overlay.Name, overlay.FilesystemType{}, &vfs.RegisterFilesystemTypeOptions{AllowUserMount: true})

	mntns, err := vfsObj.NewMountNamespace(baseCtx, creds, "", hostfs.Name, &vfs.MountOptions{
		GetFilesystemOptions: vfs.GetFilesystemOptions{
			InternalData: hostfs.InternalFilesystemOptions{Workspace: ws},
		},
	}, nil)
	if err != nil {
		t.Fatalf("NewMountNamespace: %v", err)
	}
	defer mntns.DecRef(baseCtx)
	root := mntns.Root(baseCtx)
	defer root.DecRef(baseCtx)
	ctx := mmTestContext{
		Context: vfs.WithMountNamespace(baseCtx, mntns),
		mf:      mf,
		ls:      ls,
		clock:   clock,
		nextID:  baseCtx.nextID,
	}

	pop := func(p string) *vfs.PathOperation {
		return &vfs.PathOperation{Root: root, Start: root, Path: fspath.Parse(p), FollowFinalSymlink: true}
	}

	// Scenario 1: Two processes map libtorch.so and close FDs. Process 2 splits
	// its VMA with MAP_FIXED and MProtect (just like ld.so), remaps, and exits.
	// Process 1 and a forked Process 3 must still read all pages without SIGBUS.
	mm1 := newTestMM(t, mf, ls)
	defer mm1.DecUsers(ctx)
	fd1, err := vfsObj.OpenAt(ctx, creds, pop("libtorch.so"), &vfs.OpenOptions{Flags: linux.O_RDONLY})
	if err != nil {
		t.Fatalf("OpenAt 1: %v", err)
	}
	addr1 := mapFileIntoMM(t, ctx, mm1, fd1, total, true, hostarch.Read)
	fd1.DecRef(ctx)

	mm2 := newTestMM(t, mf, ls)
	fd2, err := vfsObj.OpenAt(ctx, creds, pop("libtorch.so"), &vfs.OpenOptions{Flags: linux.O_RDONLY})
	if err != nil {
		t.Fatalf("OpenAt 2: %v", err)
	}
	addr2 := mapFileIntoMM(t, ctx, mm2, fd2, total, true, hostarch.Read)
	fd2.DecRef(ctx)

	// Split mm2's 4-page VMA into 4 segments via MProtect and MAP_FIXED overlay.
	if err := mm2.MProtect(addr2+hostarch.Addr(page), page, hostarch.NoAccess, false); err != nil {
		t.Fatalf("mm2.MProtect: %v", err)
	}
	if _, err := mm2.MMap(ctx, memmap.MMapOpts{
		Addr:     addr2 + hostarch.Addr(2*page),
		Fixed:    true,
		Unmap:    true,
		Length:   page,
		Private:  true,
		Perms:    hostarch.ReadWrite,
		MaxPerms: hostarch.ReadWrite,
	}); err != nil {
		t.Fatalf("mm2.MMap(MAP_FIXED): %v", err)
	}
	// Exit process 2: triggers multiple RemoveMapping calls for one AddMapping.
	mm2.DecUsers(ctx)

	// Fork process 1 into process 3 (calls AddMapping without ConfigureMMap).
	mm3, err := mm1.Fork(ctx)
	if err != nil {
		t.Fatalf("mm1.Fork: %v", err)
	}
	defer mm3.DecUsers(ctx)

	for name, procMM := range map[string]*mm.MemoryManager{"proc1": mm1, "proc3": mm3} {
		got := make([]byte, len(libBytes))
		if _, err := procMM.CopyIn(ctx, addr1, got, usermem.IOOpts{}); err != nil {
			t.Fatalf("%s CopyIn after proc2 split-unmap exit: %v", name, err)
		}
		if !bytes.Equal(got, libBytes) {
			t.Fatalf("%s mapped bytes mismatch", name)
		}
	}

	// Scenario 2: Shared writable mapping split by MUnmap and MRemap shrink must
	// keep cached chunks dirty and persist subsequent stores to already-faulted
	// pages when synced.
	mmW := newTestMM(t, mf, ls)
	defer mmW.DecUsers(ctx)
	fdW, err := vfsObj.OpenAt(ctx, creds, pop("shared.dat"), &vfs.OpenOptions{Flags: linux.O_RDWR})
	if err != nil {
		t.Fatalf("OpenAt(shared.dat): %v", err)
	}
	addrW := mapFileIntoMM(t, ctx, mmW, fdW, total, false, hostarch.ReadWrite)
	// Fault page 1 into mmW's PMA table before splitting the VMA so a later store
	// hits the existing PMA without calling Translate again.
	const initial = "INITIAL-PAGE-ONE"
	if _, err := mmW.CopyOut(ctx, addrW+hostarch.Addr(page), []byte(initial), usermem.IOOpts{}); err != nil {
		fdW.DecRef(ctx)
		t.Fatalf("initial mmW.CopyOut: %v", err)
	}
	// Unmap page 0 and shrink from 3 pages to 2 pages via MRemap.
	if err := mmW.MUnmap(ctx, addrW, page); err != nil {
		fdW.DecRef(ctx)
		t.Fatalf("mmW.MUnmap: %v", err)
	}
	shrunkAddr, err := mmW.MRemap(ctx, addrW+hostarch.Addr(page), 3*page, 2*page, mm.MRemapOpts{Move: mm.MRemapNoMove})
	if err != nil {
		fdW.DecRef(ctx)
		t.Fatalf("mmW.MRemap shrink: %v", err)
	}
	const updated = "MM-SHARED-WRITE!"
	if _, err := mmW.CopyOut(ctx, shrunkAddr, []byte(updated), usermem.IOOpts{}); err != nil {
		fdW.DecRef(ctx)
		t.Fatalf("post-split mmW.CopyOut: %v", err)
	}
	if err := fdW.Sync(ctx); err != nil {
		fdW.DecRef(ctx)
		t.Fatalf("fdW.Sync: %v", err)
	}
	fdW.DecRef(ctx)
	diskDat, err := os.ReadFile(filepath.Join(hostDir, "shared.dat"))
	if err != nil {
		t.Fatalf("ReadFile(shared.dat): %v", err)
	}
	if got := string(diskDat[page : page+uint64(len(updated))]); got != updated {
		t.Fatalf("shared.dat after split MUnmap + MRemap + Sync = %q, want %q", got, updated)
	}

	// Scenario 3: Real overlay over hostfs lower layer maps, unmaps completely,
	// and remaps through mm.MMap without a second hostfs ConfigureMMap.
	upperFS, upperRoot, err := vfsObj.NewFilesystem(ctx, creds, "", tmpfs.Name, &vfs.MountOptions{})
	if err != nil {
		t.Fatalf("NewFilesystem(tmpfs): %v", err)
	}
	defer upperFS.DecRef(ctx)
	defer upperRoot.DecRef(ctx)
	upperMnt := vfsObj.NewDisconnectedMount(upperFS, upperRoot, &vfs.MountOptions{})
	defer upperMnt.DecRef(ctx)

	ovFS, ovRoot, err := vfsObj.NewFilesystem(ctx, creds, "", overlay.Name, &vfs.MountOptions{
		GetFilesystemOptions: vfs.GetFilesystemOptions{
			InternalData: overlay.FilesystemOptions{
				UpperRoot: vfs.MakeVirtualDentry(upperMnt, upperRoot),
				LowerRoots: []vfs.VirtualDentry{
					root,
				},
			},
		},
	})
	if err != nil {
		t.Fatalf("NewFilesystem(overlay): %v", err)
	}
	defer ovFS.DecRef(ctx)
	defer ovRoot.DecRef(ctx)
	ovMnt := vfsObj.NewDisconnectedMount(ovFS, ovRoot, &vfs.MountOptions{})
	defer ovMnt.DecRef(ctx)
	ovVD := vfs.MakeVirtualDentry(ovMnt, ovRoot)

	ovPop := &vfs.PathOperation{Root: ovVD, Start: ovVD, Path: fspath.Parse("libtorch.so"), FollowFinalSymlink: true}
	for round := 0; round < 2; round++ {
		mmOv := newTestMM(t, mf, ls)
		ovFD, err := vfsObj.OpenAt(ctx, creds, ovPop, &vfs.OpenOptions{Flags: linux.O_RDONLY})
		if err != nil {
			mmOv.DecUsers(ctx)
			t.Fatalf("overlay OpenAt round %d: %v", round, err)
		}
		ovAddr := mapFileIntoMM(t, ctx, mmOv, ovFD, total, true, hostarch.Read)
		ovFD.DecRef(ctx)
		got := make([]byte, 16)
		if _, err := mmOv.CopyIn(ctx, ovAddr, got, usermem.IOOpts{}); err != nil {
			mmOv.DecUsers(ctx)
			t.Fatalf("overlay CopyIn round %d: %v", round, err)
		}
		mmOv.DecUsers(ctx)
		if string(got) != "SHARED-LIB-ELF!!" {
			t.Fatalf("overlay round %d bytes = %q, want %q", round, got, "SHARED-LIB-ELF!!")
		}
	}
}
