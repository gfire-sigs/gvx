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
	"context"
	"testing"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/oci"
	"z.gfire.dev/gvx/pkg/sentry/fsimpl/erofs"
	"z.gfire.dev/gvx/pkg/sentry/fsimpl/overlay"
	"z.gfire.dev/gvx/pkg/sentry/fsimpl/tmpfs"
	"z.gfire.dev/gvx/pkg/sentry/kernel/auth"
	"z.gfire.dev/gvx/pkg/sentry/ktime"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
)

// testHostRAM returns the RAM of the host, or skips the test when the host
// does not report it.
func testHostRAM(t *testing.T) uint64 {
	t.Helper()
	ram, err := hostMemory()
	if err != nil || ram == 0 {
		t.Skipf("the host does not report its RAM: %v", err)
	}
	return ram
}

// verifyMemoryTmpfsStatfs verifies the statfs(2) result of a tmpfs that keeps
// guest writes in memory. The size must be wantBytes, rounded up to a page. The
// free and available counts must not be above the size. A guest multiplies
// these counts by the block size, so the byte counts must not be near the
// int64 limit.
func verifyMemoryTmpfsStatfs(t *testing.T, name string, st linux.Statfs, wantBytes uint64) {
	t.Helper()
	if st.BlockSize != int64(hostarch.PageSize) {
		t.Fatalf("%s: f_bsize = %d, want %d", name, st.BlockSize, hostarch.PageSize)
	}
	wantBlocks, _ := hostarch.ToPagesRoundUp(wantBytes)
	if st.Blocks != wantBlocks {
		t.Errorf("%s: f_blocks = %d (%d bytes), want %d (the memory size %d bytes)",
			name, st.Blocks, st.Blocks*uint64(st.BlockSize), wantBlocks, wantBytes)
	}
	if st.BlocksFree > st.Blocks || st.BlocksAvailable > st.Blocks {
		t.Errorf("%s: f_bfree = %d and f_bavail = %d, want both at most f_blocks = %d",
			name, st.BlocksFree, st.BlocksAvailable, st.Blocks)
	}
}

// mountTestGuestRoot mounts the root of a guest with the image layers and the
// memory limit, as a boot does, and writes 3 pages to /data. It returns a
// function that reads statfs(2) of /data. The root is an overlay on the layers,
// or a plain tmpfs when layers is nil.
func mountTestGuestRoot(t *testing.T, layers [][]byte, limit int64) func() linux.Statfs {
	t.Helper()
	sb := &Sandbox{
		cfg: Config{
			OCICacheDir:  t.TempDir(),
			OCILayerTars: layers,
			Entrypoint:   []string{"/bin/true"},
			Resources:    Resources{MemoryBytes: limit},
		},
	}
	t.Cleanup(func() { _ = sb.Close() })
	if layers != nil {
		if err := sb.initOCILayers(context.Background()); err != nil {
			t.Fatalf("initOCILayers: %v", err)
		}
	}
	mf := newTestMemoryFile(t, "memory-tmpfs-root")
	clock := &ktime.SyntheticClock{}
	creds := auth.NewRootCredentials(auth.NewRootUserNamespace())
	sctx := newTestSentryContext(t, mf, clock, creds)
	vfsObj := &vfs.VirtualFilesystem{}
	if err := vfsObj.Init(sctx); err != nil {
		t.Fatalf("vfs.Init: %v", err)
	}
	vfsObj.MustRegisterFilesystemType("erofs", erofs.FilesystemType{}, &vfs.RegisterFilesystemTypeOptions{AllowUserMount: true})
	vfsObj.MustRegisterFilesystemType("overlay", overlay.FilesystemType{}, &vfs.RegisterFilesystemTypeOptions{AllowUserMount: true})
	vfsObj.MustRegisterFilesystemType("tmpfs", tmpfs.FilesystemType{}, &vfs.RegisterFilesystemTypeOptions{AllowUserMount: true})

	rootMnt, err := sb.mountGuestRoot(sctx, vfsObj, creds)
	if err != nil {
		t.Fatalf("mountGuestRoot: %v", err)
	}
	rootVD := vfs.MakeVirtualDentry(rootMnt, rootMnt.Root())
	rootVD.IncRef()
	t.Cleanup(func() { rootVD.DecRef(sctx) })
	if err := vfsWriteFile(sctx, vfsObj, creds, rootVD, "/data/blob", make([]byte, 3*hostarch.PageSize), 0o644); err != nil {
		t.Fatalf("write /data/blob: %v", err)
	}
	return func() linux.Statfs {
		t.Helper()
		st, err := vfsObj.StatFSAt(sctx, creds, &vfs.PathOperation{Root: rootVD, Start: rootVD, Path: makeFPath("/data")})
		if err != nil {
			t.Fatalf("StatFSAt(/data): %v", err)
		}
		if st.Blocks-st.BlocksFree < 3 {
			t.Errorf("/data: f_blocks - f_bfree = %d, want at least the 3 written pages", st.Blocks-st.BlocksFree)
		}
		return st
	}
}

// TestGuestRootStatfsReportsMemorySize mounts the root of a guest, as a boot
// does, and reads statfs(2) of the root. The root is an overlay on image layers,
// or a plain tmpfs without an image. When a memory limit is configured, that
// limit sets the size so statfs(2) matches the sandbox limit instead of
// exposing host RAM; without a limit, host RAM sets the size.
func TestGuestRootStatfsReportsMemorySize(t *testing.T) {
	ram := testHostRAM(t)
	initRuntimeGlobals()
	rawLayer := buildTestTarLayer(t, map[string]string{"etc/base.conf": "base"})
	for _, tc := range []struct {
		name      string
		layers    [][]byte
		limit     int64
		wantBytes uint64
	}{
		{"no limit", [][]byte{rawLayer}, 0, ram},
		{"limit below the RAM", [][]byte{rawLayer}, int64(ram / 4), ram / 4},
		{"limit above the RAM", [][]byte{rawLayer}, int64(ram * 2), ram * 2},
		{"no image", nil, 0, ram},
	} {
		t.Run(tc.name, func(t *testing.T) {
			statfs := mountTestGuestRoot(t, tc.layers, tc.limit)
			verifyMemoryTmpfsStatfs(t, "/data", statfs(), tc.wantBytes)
		})
	}
}

// TestGuestRootStatfsTwoSandboxes mounts the roots of two sandboxes in one
// process with different memory limits. It reads statfs(2) of each root after
// both mounts. Each root must report the limit of its own sandbox, so no
// process-wide value sets the size.
func TestGuestRootStatfsTwoSandboxes(t *testing.T) {
	ram := testHostRAM(t)
	initRuntimeGlobals()
	rawLayer := buildTestTarLayer(t, map[string]string{"etc/base.conf": "base"})
	first := mountTestGuestRoot(t, [][]byte{rawLayer}, int64(ram*2))
	second := mountTestGuestRoot(t, nil, int64(ram*3))
	verifyMemoryTmpfsStatfs(t, "first /data", first(), ram*2)
	verifyMemoryTmpfsStatfs(t, "second /data", second(), ram*3)
}

// TestImageVolumeStatfsReportsMemorySize mounts an image volume and reads
// statfs(2) of it. The volume is a tmpfs in memory, so it reports the RAM of
// the host as its size.
func TestImageVolumeStatfsReportsMemorySize(t *testing.T) {
	ram := testHostRAM(t)
	sctx, vfsObj, creds, _, root, _ := newTestImageVolumeVFS(t)
	sb := &Sandbox{
		resolvedImg: &oci.ResolvedImage{
			Config: oci.RuntimeConfig{Volumes: map[string]struct{}{"/data": {}}},
		},
	}
	if err := sb.mountImageVolumes(sctx, vfsObj, creds, root); err != nil {
		t.Fatalf("mountImageVolumes: %v", err)
	}
	st, err := vfsObj.StatFSAt(sctx, creds, &vfs.PathOperation{Root: root, Start: root, Path: makeFPath("/data")})
	if err != nil {
		t.Fatalf("StatFSAt(/data): %v", err)
	}
	if st.Type != linux.TMPFS_MAGIC {
		t.Fatalf("/data: f_type = %#x, want the tmpfs of the volume (%#x)", st.Type, linux.TMPFS_MAGIC)
	}
	verifyMemoryTmpfsStatfs(t, "/data", st, ram)
}
