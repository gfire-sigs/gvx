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
	goContext "context"
	"encoding/binary"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"z.gfire.dev/gvx/pkg/abi/linux"
	gvcontext "z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/fspath"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/sentry/checkpoint"
	"z.gfire.dev/gvx/pkg/sentry/kernel/auth"
	"z.gfire.dev/gvx/pkg/sentry/memmap"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
	"z.gfire.dev/gvx/pkg/state"
	"z.gfire.dev/gvx/pkg/usermem"
)

func newROCountEnv(t *testing.T, dir string) (*env, *countingHost, *testClock) {
	t.Helper()
	ch := &countingHost{}
	clock := &testClock{}
	clock.ns.Store(int64(time.Hour))
	ws, err := openWorkspace(dir, true, workspaceOptions{
		coalesce:   time.Hour,
		noOrphanGC: true,
		clock:      clock.now,
		wrapHost: func(b hostBackend) hostBackend {
			ch.hostBackend = b
			return ch
		},
	})
	if err != nil {
		t.Fatalf("openWorkspace(ro): %v", err)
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
	return e, ch, clock
}

func TestROSmallFileCacheServesWithoutHostCallsAndInvalidatesOnHostEdit(t *testing.T) {
	dir := t.TempDir()
	dir, err := filepath.EvalSymlinks(dir)
	if err != nil {
		t.Fatalf("EvalSymlinks: %v", err)
	}
	if runtime.GOOS != "windows" {
		if err := os.Chmod(dir, 0o755); err != nil {
			t.Fatalf("Chmod: %v", err)
		}
	}

	smallPath := filepath.Join(dir, "small.txt")
	emptyPath := filepath.Join(dir, "empty.txt")
	largePath := filepath.Join(dir, "large.bin")
	smallContent := []byte("hello read-only cache")
	largeContent := bytes.Repeat([]byte("L"), roCacheMaxFileBytes+4096)

	if err := os.WriteFile(smallPath, smallContent, 0o644); err != nil {
		t.Fatalf("WriteFile(small): %v", err)
	}
	if err := os.WriteFile(emptyPath, nil, 0o644); err != nil {
		t.Fatalf("WriteFile(empty): %v", err)
	}
	if err := os.WriteFile(largePath, largeContent, 0o644); err != nil {
		t.Fatalf("WriteFile(large): %v", err)
	}

	e, ch, clock := newROCountEnv(t, dir)

	// Warm metadata and populate the RO small-file cache on first open.
	fd1 := e.mustOpen("small.txt", linux.O_RDONLY)
	got1 := e.readAll(fd1)
	fd1.DecRef(e.ctx)
	if !bytes.Equal(got1, smallContent) {
		t.Fatalf("first read = %q, want %q", got1, smallContent)
	}

	// Second open + Read + Stat + Seek + PRead must hit the cache with zero host calls.
	ch.Reset()
	fd2 := e.mustOpen("small.txt", linux.O_RDONLY)
	st, err := fd2.Stat(e.ctx, vfs.StatOptions{Mask: linux.STATX_BASIC_STATS})
	if err != nil {
		fd2.DecRef(e.ctx)
		t.Fatalf("cached Stat: %v", err)
	}
	if st.Size != uint64(len(smallContent)) {
		fd2.DecRef(e.ctx)
		t.Fatalf("cached Stat.Size = %d, want %d", st.Size, len(smallContent))
	}
	endOff, err := fd2.Seek(e.ctx, 0, linux.SEEK_END)
	if err != nil || endOff != int64(len(smallContent)) {
		fd2.DecRef(e.ctx)
		t.Fatalf("cached Seek(SEEK_END) = (%d, %v), want (%d, nil)", endOff, err, len(smallContent))
	}
	if _, err := fd2.Seek(e.ctx, 0, linux.SEEK_SET); err != nil {
		fd2.DecRef(e.ctx)
		t.Fatalf("cached Seek(SEEK_SET): %v", err)
	}
	var sliceBuf [5]byte
	pn, err := fd2.PRead(e.ctx, usermem.BytesIOSequence(sliceBuf[:]), 6, vfs.ReadOptions{})
	if err != nil || pn != 5 || string(sliceBuf[:]) != "read-" {
		fd2.DecRef(e.ctx)
		t.Fatalf("cached PRead = (%d, %q, %v), want (5, %q, nil)", pn, sliceBuf[:], err, "read-")
	}
	got2 := e.readAll(fd2)
	if !bytes.Equal(got2, smallContent) {
		fd2.DecRef(e.ctx)
		t.Fatalf("cached read = %q, want %q", got2, smallContent)
	}
	if n := ch.Total(); n != 0 {
		fd2.DecRef(e.ctx)
		t.Fatalf("cached RO open+stat+seek+pread+read made %d host calls %s, want 0", n, ch.Dump())
	}

	// ConfigureMMap, Sync, ListXattr, and GetXattr on the cached FD must lazily
	// open a host handle cleanly.
	mmapOpts := &memmap.MMapOpts{
		Length:   uint64(hostarch.PageSize),
		Offset:   0,
		Perms:    hostarch.Read,
		MaxPerms: hostarch.Read,
		Private:  true,
	}
	if err := fd2.ConfigureMMap(e.ctx, mmapOpts); err != nil {
		fd2.DecRef(e.ctx)
		t.Fatalf("ConfigureMMap on cached RO FD: %v", err)
	}
	ms := &recordingSpace{}
	ar := hostarch.AddrRange{Start: 0x20000, End: 0x20000 + hostarch.Addr(hostarch.PageSize)}
	if err := mmapOpts.Mappable.AddMapping(e.ctx, ms, ar, 0, false); err != nil {
		fd2.DecRef(e.ctx)
		t.Fatalf("AddMapping on cached RO FD: %v", err)
	}
	req := memmap.MappableRange{Start: 0, End: uint64(hostarch.PageSize)}
	ts, err := mmapOpts.Mappable.Translate(e.ctx, req, req, hostarch.Read)
	if err != nil || len(ts) == 0 {
		mmapOpts.Mappable.RemoveMapping(e.ctx, ms, ar, 0, false)
		fd2.DecRef(e.ctx)
		t.Fatalf("Translate on cached RO FD = (%v, %v), want translation", ts, err)
	}
	mmapOpts.Mappable.RemoveMapping(e.ctx, ms, ar, 0, false)
	if !flushNeedsWrite {
		if err := fd2.Sync(e.ctx); err != nil {
			fd2.DecRef(e.ctx)
			t.Fatalf("Sync on cached RO FD: %v", err)
		}
	}
	if _, err := fd2.ListXattr(e.ctx, 0); err != nil {
		fd2.DecRef(e.ctx)
		t.Fatalf("ListXattr on cached RO FD: %v", err)
	}
	if _, err := fd2.GetXattr(e.ctx, &vfs.GetXattrOptions{Name: "user.missing"}); !linuxerr.Equals(linuxerr.ENODATA, err) {
		fd2.DecRef(e.ctx)
		t.Fatalf("GetXattr(user.missing) on cached RO FD = %v, want ENODATA", err)
	}

	// Once lazyH is attached, PRead must stay consistent with Stat and Seek if
	// the host modifies the underlying file in place.
	liveUpdated := []byte("hello read-only cache + tail")
	if err := os.WriteFile(smallPath, liveUpdated, 0o644); err != nil {
		fd2.DecRef(e.ctx)
		t.Fatalf("WriteFile(small liveUpdated): %v", err)
	}
	stLive, err := fd2.Stat(e.ctx, vfs.StatOptions{Mask: linux.STATX_BASIC_STATS})
	if err != nil {
		fd2.DecRef(e.ctx)
		t.Fatalf("Stat after lazyH host edit: %v", err)
	}
	if stLive.Size != uint64(len(liveUpdated)) {
		fd2.DecRef(e.ctx)
		t.Fatalf("Stat.Size after lazyH host edit = %d, want %d", stLive.Size, len(liveUpdated))
	}
	liveBuf := make([]byte, len(liveUpdated))
	liveN, liveErr := fd2.PRead(e.ctx, usermem.BytesIOSequence(liveBuf), 0, vfs.ReadOptions{})
	if liveErr != nil || int(liveN) != len(liveUpdated) || !bytes.Equal(liveBuf, liveUpdated) {
		fd2.DecRef(e.ctx)
		t.Fatalf("PRead after lazyH host edit = (%d, %q, %v), want (%d, %q, nil)", liveN, liveBuf[:liveN], liveErr, len(liveUpdated), liveUpdated)
	}
	fd2.DecRef(e.ctx)

	// Empty 0-byte files also hit the RO cache with zero host calls on second open.
	emptyFD1 := e.mustOpen("empty.txt", linux.O_RDONLY)
	if got := e.readAll(emptyFD1); len(got) != 0 {
		emptyFD1.DecRef(e.ctx)
		t.Fatalf("empty first read = %q, want empty", got)
	}
	emptyFD1.DecRef(e.ctx)
	ch.Reset()
	emptyFD2 := e.mustOpen("empty.txt", linux.O_RDONLY)
	var oneByte [1]byte
	en, eerr := emptyFD2.Read(e.ctx, usermem.BytesIOSequence(oneByte[:]), vfs.ReadOptions{})
	emptyFD2.DecRef(e.ctx)
	if en != 0 || eerr != io.EOF {
		t.Fatalf("empty cached read = (%d, %v), want (0, io.EOF)", en, eerr)
	}
	if n := ch.Total(); n != 0 {
		t.Fatalf("cached RO empty open+read made %d host calls %s, want 0", n, ch.Dump())
	}

	// Files larger than roCacheMaxFileBytes bypass the cache and always open the host.
	largeFD1 := e.mustOpen("large.bin", linux.O_RDONLY)
	if got := e.readAll(largeFD1); !bytes.Equal(got, largeContent) {
		largeFD1.DecRef(e.ctx)
		t.Fatalf("large first read length = %d, want %d", len(got), len(largeContent))
	}
	largeFD1.DecRef(e.ctx)
	ch.Reset()
	largeFD2 := e.mustOpen("large.bin", linux.O_RDONLY)
	gotLarge := e.readAll(largeFD2)
	largeFD2.DecRef(e.ctx)
	if !bytes.Equal(gotLarge, largeContent) {
		t.Fatalf("large second read mismatch")
	}
	if ch.Got("openChildAt") != 1 {
		t.Fatalf("large RO file host calls = %s, want openChildAt=1", ch.Dump())
	}

	// Modifying the host file and advancing past cacheTTL must invalidate cached content.
	updatedContent := []byte("updated after host edit!")
	if err := os.WriteFile(smallPath, updatedContent, 0o644); err != nil {
		t.Fatalf("WriteFile(small updated): %v", err)
	}
	future := time.Now().Add(5 * time.Second)
	if err := os.Chtimes(smallPath, future, future); err != nil {
		t.Fatalf("Chtimes(small): %v", err)
	}
	clock.Advance(cacheTTL + time.Millisecond)

	fd3 := e.mustOpen("small.txt", linux.O_RDONLY)
	got3 := e.readAll(fd3)
	fd3.DecRef(e.ctx)
	if !bytes.Equal(got3, updatedContent) {
		t.Fatalf("read after host edit + TTL = %q, want %q", got3, updatedContent)
	}

	// Replacing an unmapped cached host file via atomic rename (new inode) must
	// also refresh after TTL. Use a dedicated file because small.txt above was
	// passed through ConfigureMMap, whose chunkcache retains a host handle that
	// blocks MoveFileExW replacement on Windows NTFS.
	replacePath := filepath.Join(dir, "replace.txt")
	if err := os.WriteFile(replacePath, []byte("before rename"), 0o644); err != nil {
		t.Fatalf("WriteFile(replace): %v", err)
	}
	rfd1 := e.mustOpen("replace.txt", linux.O_RDONLY)
	if got := e.readAll(rfd1); string(got) != "before rename" {
		rfd1.DecRef(e.ctx)
		t.Fatalf("replace initial read = %q, want %q", got, "before rename")
	}
	rfd1.DecRef(e.ctx)

	replacedContent := []byte("replaced inode")
	tmpPath := filepath.Join(dir, "replace.tmp")
	if err := os.WriteFile(tmpPath, replacedContent, 0o644); err != nil {
		t.Fatalf("WriteFile(tmp): %v", err)
	}
	if err := os.Rename(tmpPath, replacePath); err != nil {
		t.Fatalf("Rename(tmp to replace): %v", err)
	}
	clock.Advance(cacheTTL + time.Millisecond)

	fd4 := e.mustOpen("replace.txt", linux.O_RDONLY)
	got4 := e.readAll(fd4)
	fd4.DecRef(e.ctx)
	if !bytes.Equal(got4, replacedContent) {
		t.Fatalf("read after atomic host rename + TTL = %q, want %q", got4, replacedContent)
	}
}

func TestROSmallFileCacheEvictionBoundsZeroByteAndSmallFiles(t *testing.T) {
	// Cap cache at 4 entries worth of per-entry overhead so 0-byte files must evict.
	c := newROContentCache(4 * roCacheEntryOverhead)
	now := time.Unix(1_700_000_000, 0)
	for i := uint64(1); i <= 12; i++ {
		info := hostInfo{id: hostID{dev: 1, ino: i}, size: 0, mtime: now, ctime: now}
		c.put(info, []byte{})
	}
	if len(c.entries) > 4 || c.totalBytes > c.maxBytes {
		t.Fatalf("zero-byte cache grew beyond cap: entries=%d totalBytes=%d maxBytes=%d", len(c.entries), c.totalBytes, c.maxBytes)
	}
	// Oldest 0-byte entries (1..8) must have been evicted; newest (9..12) remain.
	if _, _, ok := c.get(hostInfo{id: hostID{dev: 1, ino: 1}, size: 0, mtime: now, ctime: now}); ok {
		t.Fatal("oldest 0-byte entry 1 was not evicted")
	}
	if _, _, ok := c.get(hostInfo{id: hostID{dev: 1, ino: 12}, size: 0, mtime: now, ctime: now}); !ok {
		t.Fatal("newest 0-byte entry 12 missing from cache")
	}

	// Non-empty small files also respect LRU order and totalBytes accounting.
	c2 := newROContentCache(2*(roCacheEntryOverhead+100) + 10)
	infoA := hostInfo{id: hostID{dev: 2, ino: 1}, size: 100, mtime: now, ctime: now}
	infoB := hostInfo{id: hostID{dev: 2, ino: 2}, size: 100, mtime: now, ctime: now}
	infoC := hostInfo{id: hostID{dev: 2, ino: 3}, size: 100, mtime: now, ctime: now}
	c2.put(infoA, bytes.Repeat([]byte("a"), 100))
	c2.put(infoB, bytes.Repeat([]byte("b"), 100))
	// Touch A so B becomes least recently used.
	if _, _, ok := c2.get(infoA); !ok {
		t.Fatal("entry A missing before LRU touch")
	}
	c2.put(infoC, bytes.Repeat([]byte("c"), 100))
	if c2.totalBytes > c2.maxBytes {
		t.Fatalf("small-file cache totalBytes=%d > maxBytes=%d", c2.totalBytes, c2.maxBytes)
	}
	if _, _, ok := c2.get(infoB); ok {
		t.Fatal("least recently used entry B was not evicted")
	}
	if _, _, ok := c2.get(infoA); !ok {
		t.Fatal("recently touched entry A was evicted")
	}
	if _, _, ok := c2.get(infoC); !ok {
		t.Fatal("newly inserted entry C missing")
	}
}

func TestROSmallFileCacheOpenFDSaveRestore(t *testing.T) {
	dir := resolvedTempDir(t)
	if runtime.GOOS != "windows" {
		if err := os.Chmod(dir, 0o755); err != nil {
			t.Fatalf("Chmod: %v", err)
		}
	}
	const payload = "cached-ro-save-restore-payload"
	if err := os.WriteFile(filepath.Join(dir, "small.txt"), []byte(payload), 0o644); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}

	ws, err := OpenWorkspace(dir, true)
	if err != nil {
		t.Fatalf("OpenWorkspace(ro): %v", err)
	}
	baseCtx := gvcontext.Background()
	creds := auth.NewRootCredentials(auth.NewRootUserNamespace())
	vfsObj := &vfs.VirtualFilesystem{}
	if err := vfsObj.Init(baseCtx); err != nil {
		t.Fatalf("vfsObj.Init: %v", err)
	}
	vfsObj.MustRegisterFilesystemType(Name, FilesystemType{}, &vfs.RegisterFilesystemTypeOptions{AllowUserMount: true})
	mountID := checkpoint.ResourceID{ContainerName: "ro-sr", Path: "/ro"}
	mntns, err := vfsObj.NewMountNamespace(baseCtx, creds, "", Name, &vfs.MountOptions{
		GetFilesystemOptions: vfs.GetFilesystemOptions{
			InternalData: InternalFilesystemOptions{Workspace: ws, UniqueID: mountID},
		},
	}, testNSFS{})
	if err != nil {
		t.Fatalf("NewMountNamespace: %v", err)
	}
	root := mntns.Root(baseCtx)
	ctx := cookieContext{vfs.WithMountNamespace(baseCtx, mntns)}
	pop := &vfs.PathOperation{Root: root, Start: root, Path: fspath.Parse("small.txt"), FollowFinalSymlink: true}

	// Open the small RO file (served from roCache with nil fd.h) and read prefix.
	regFD, err := vfsObj.OpenAt(ctx, creds, pop, &vfs.OpenOptions{Flags: linux.O_RDONLY})
	if err != nil {
		t.Fatalf("OpenAt(small.txt): %v", err)
	}
	prefix := make([]byte, 10)
	if n, rerr := regFD.Read(ctx, usermem.BytesIOSequence(prefix), vfs.ReadOptions{}); rerr != nil || n != 10 {
		t.Fatalf("prefix Read = (%d, %v), want (10, nil)", n, rerr)
	}

	if err := vfsObj.PrepareSave(ctx, vfs.PrepareSaveOptions{}); err != nil {
		t.Fatalf("PrepareSave: %v", err)
	}
	var stateBuf bytes.Buffer
	if _, err := state.Save(goContext.Background(), &stateBuf, &checkpointBundle{
		vfsObj: vfsObj,
		mntns:  mntns,
		root:   root,
		regFD:  regFD,
	}); err != nil {
		t.Fatalf("state.Save: %v", err)
	}
	regFD.DecRef(ctx)
	root.DecRef(ctx)
	mntns.DecRef(baseCtx)
	vfsObj.Release(baseCtx)
	if err := ws.Close(); err != nil {
		t.Fatalf("ws.Close: %v", err)
	}

	restoredWS, err := OpenWorkspaceForRestore(dir, true)
	if err != nil {
		t.Fatalf("OpenWorkspaceForRestore(ro): %v", err)
	}
	defer func() { _ = restoredWS.Close() }()

	var restored checkpointBundle
	loadGoCtx := WithRestoreWorkspace(goContext.Background(), mountID, restoredWS)
	if _, err := state.Load(loadGoCtx, bytes.NewReader(stateBuf.Bytes()), &restored); err != nil {
		t.Fatalf("state.Load: %v", err)
	}
	restoreCtx := WithRestoreWorkspaceContext(cookieContext{vfs.WithMountNamespace(baseCtx, restored.mntns)}, mountID, restoredWS)
	if err := restored.vfsObj.CompleteRestore(restoreCtx, &vfs.CompleteRestoreOptions{}); err != nil {
		t.Fatalf("CompleteRestore: %v", err)
	}
	defer func() {
		restored.regFD.DecRef(restoreCtx)
		restored.root.DecRef(restoreCtx)
		restored.mntns.DecRef(baseCtx)
		restored.vfsObj.Release(baseCtx)
	}()

	rest := make([]byte, len(payload))
	n, rerr := restored.regFD.Read(restoreCtx, usermem.BytesIOSequence(rest), vfs.ReadOptions{})
	if rerr != nil && rerr != io.EOF {
		t.Fatalf("restored Read err = %v", rerr)
	}
	if got := string(prefix) + string(rest[:n]); got != payload {
		t.Fatalf("combined pre+post restore content = %q, want %q", got, payload)
	}
}

func TestRWMountNeverCachesStaleFileContents(t *testing.T) {
	e, _, _ := newCountEnv(t)
	e.writeFile("live.txt", []byte("version-1"))
	if got := e.readFile("live.txt"); string(got) != "version-1" {
		t.Fatalf("initial read = %q, want version-1", got)
	}

	// Overwrite on the host in place WITHOUT advancing the synthetic clock.
	// RW mounts must never cache file bytes, so the guest sees version-2 at once.
	if err := os.WriteFile(e.host("live.txt"), []byte("version-2"), 0o644); err != nil {
		t.Fatalf("host WriteFile: %v", err)
	}
	if got := e.readFile("live.txt"); string(got) != "version-2" {
		t.Fatalf("RW read after in-place host edit = %q, want version-2", got)
	}
}

func TestMetaLockPreExistingZeroByteFileNoSIGBUS(t *testing.T) {
	dir := resolvedTempDir(t)
	if runtime.GOOS != "windows" {
		if err := os.Chmod(dir, 0o755); err != nil {
			t.Fatalf("Chmod: %v", err)
		}
	}
	// Seed a 0-byte .gvx_meta.lock and a regular file before opening any workspace.
	if err := os.WriteFile(filepath.Join(dir, MetaLockFileName), nil, 0o600); err != nil {
		t.Fatalf("WriteFile(0-byte lock): %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, "f.txt"), []byte("ok"), 0o644); err != nil {
		t.Fatalf("WriteFile(f.txt): %v", err)
	}

	// RO workspace opening an existing 0-byte lock file must not mmap it (avoiding
	// SIGBUS) and must fall back cleanly to ReadAt.
	roEnv, _, _ := newROCountEnv(t, dir)
	_ = roEnv.mustStat("f.txt")
	roEnv.ws.maybeRefreshMeta(true)

	// Opening an RW workspace initializes the 16-byte header; subsequent commits
	// are observed cleanly by the RO workspace.
	rwEnv := newEnvInDirWithOptions(t, dir, workspaceOptions{coalesce: time.Hour, noOrphanGC: true})
	if err := rwEnv.setStat("f.txt", linux.Statx{Mask: linux.STATX_MODE, Mode: 0o640}); err != nil {
		t.Fatalf("setStat(0640): %v", err)
	}
	if err := rwEnv.ws.Sync(); err != nil {
		t.Fatalf("rwEnv.ws.Sync: %v", err)
	}
	st := roEnv.mustStat("f.txt")
	if got := st.Mode & 0o777; got != 0o640 {
		t.Fatalf("RO mode after RW commit on pre-existing 0-byte lock = %#o, want 0640", got)
	}
}

func TestMetaLockSharedMappingCrossWorkspaceVisibilityAndCloseRace(t *testing.T) {
	dir := resolvedTempDir(t)
	if runtime.GOOS != "windows" {
		if err := os.Chmod(dir, 0o755); err != nil {
			t.Fatalf("Chmod: %v", err)
		}
	}

	// Open the read-only peer BEFORE any writer has created .gvx_meta.lock.
	roClock := &testClock{}
	roClock.ns.Store(int64(time.Hour))
	wsRO, err := openWorkspace(dir, true, workspaceOptions{
		coalesce:   time.Hour,
		noOrphanGC: true,
		clock:      roClock.now,
	})
	if err != nil {
		t.Fatalf("openWorkspace(ro): %v", err)
	}
	envRO := mountEnv(t, wsRO, dir)
	t.Cleanup(func() {
		envRO.root.DecRef(envRO.ctx)
		if err := wsRO.Close(); err != nil {
			t.Errorf("wsRO.Close: %v", err)
		}
	})

	envRW := newEnvInDirWithOptions(t, dir, workspaceOptions{
		coalesce:   time.Hour,
		noOrphanGC: true,
	})
	envRW.writeFile("shared.txt", []byte("meta"))
	if err := envRW.setStat("shared.txt", linux.Statx{Mask: linux.STATX_MODE, Mode: 0o640}); err != nil {
		t.Fatalf("setStat(0640): %v", err)
	}
	if err := envRW.ws.Sync(); err != nil {
		t.Fatalf("wsRW.Sync(0640): %v", err)
	}

	// Advance roClock once so the initially lockless RO workspace attaches and maps .gvx_meta.lock.
	roClock.Advance(cacheTTL + time.Millisecond)
	st1 := envRO.mustStat("shared.txt")
	if got := st1.Mode & 0o777; got != 0o640 {
		t.Fatalf("first cross-workspace mode = %#o, want 0640", got)
	}

	// Second writer commit must become visible immediately WITHOUT advancing roClock,
	// proving maybeRefreshMeta observes the bumped commitSeq through the shared mapping.
	if err := envRW.setStat("shared.txt", linux.Statx{Mask: linux.STATX_MODE, Mode: 0o751}); err != nil {
		t.Fatalf("setStat(0751): %v", err)
	}
	if err := envRW.ws.Sync(); err != nil {
		t.Fatalf("wsRW.Sync(0751): %v", err)
	}
	st2 := envRO.mustStat("shared.txt")
	if got := st2.Mode & 0o777; got != 0o751 {
		t.Fatalf("second cross-workspace mode without TTL advance = %#o, want 0751", got)
	}

	// Also verify cross-workspace appended commits when the writer uses pathKeys
	// (e.g. coarse birth-time ext4 on Android) and the read-only peer uses ID keys.
	mixedDir := resolvedTempDir(t)
	if runtime.GOOS != "windows" {
		if err := os.Chmod(mixedDir, 0o755); err != nil {
			t.Fatalf("Chmod(mixed): %v", err)
		}
	}
	mixedClock := &testClock{}
	mixedClock.ns.Store(int64(time.Hour))
	mixedRO, err := openWorkspace(mixedDir, true, workspaceOptions{
		coalesce:   time.Hour,
		noOrphanGC: true,
		clock:      mixedClock.now,
	})
	if err != nil {
		t.Fatalf("openWorkspace(mixedRO): %v", err)
	}
	mixedEnvRO := mountEnv(t, mixedRO, mixedDir)
	t.Cleanup(func() {
		mixedEnvRO.root.DecRef(mixedEnvRO.ctx)
		if err := mixedRO.Close(); err != nil {
			t.Errorf("mixedRO.Close: %v", err)
		}
	})
	mixedEnvRW := newEnvInDirWithOptions(t, mixedDir, workspaceOptions{
		coalesce:   time.Hour,
		noOrphanGC: true,
		pathKeys:   true,
	})
	mixedEnvRW.writeFile("mixed.txt", []byte("meta"))
	if err := mixedEnvRW.setStat("mixed.txt", linux.Statx{Mask: linux.STATX_MODE, Mode: 0o640}); err != nil {
		t.Fatalf("mixed setStat(0640): %v", err)
	}
	if err := mixedEnvRW.ws.Sync(); err != nil {
		t.Fatalf("mixed Sync(0640): %v", err)
	}
	mixedClock.Advance(cacheTTL + time.Millisecond)
	if got := mixedEnvRO.mustStat("mixed.txt").Mode & 0o777; got != 0o640 {
		t.Fatalf("mixed first cross-workspace mode = %#o, want 0640", got)
	}
	if err := mixedEnvRW.setStat("mixed.txt", linux.Statx{Mask: linux.STATX_MODE, Mode: 0o751}); err != nil {
		t.Fatalf("mixed setStat(0751): %v", err)
	}
	if err := mixedEnvRW.ws.Sync(); err != nil {
		t.Fatalf("mixed Sync(0751): %v", err)
	}
	if got := mixedEnvRO.mustStat("mixed.txt").Mode & 0o777; got != 0o751 {
		t.Fatalf("mixed second cross-workspace mode without TTL advance = %#o, want 0751", got)
	}

	// Concurrent maybeRefreshMeta calls racing with Workspace.Close must never crash or race.
	raceDir := t.TempDir()
	raceWS, err := openWorkspace(raceDir, false, workspaceOptions{coalesce: time.Hour, noOrphanGC: true})
	if err != nil {
		t.Fatalf("openWorkspace(race): %v", err)
	}
	const readers = 8
	started := make(chan struct{}, readers)
	var wg sync.WaitGroup
	var stop atomic.Bool
	for range readers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			raceWS.maybeRefreshMeta(false)
			started <- struct{}{}
			for !stop.Load() {
				raceWS.maybeRefreshMeta(false)
			}
		}()
	}
	for range readers {
		<-started
	}
	if err := raceWS.Close(); err != nil {
		t.Fatalf("raceWS.Close: %v", err)
	}
	stop.Store(true)
	wg.Wait()
}

func TestDirPinRecursiveParentEvictionDoesNotReuseClosedPinOrLivelock(t *testing.T) {
	e, _, clock := newCountEnv(t)
	e.mustMkdir("parent")
	e.mustMkdir("parent/child")
	e.writeFile("parent/child/f.txt", []byte("ok"))

	// Create enough sibling directories to overflow maxDirPins (512).
	const totalSiblings = maxDirPins + 10
	for i := range totalSiblings {
		name := fmt.Sprintf("d%04d", i)
		if err := os.Mkdir(e.host(name), 0o755); err != nil {
			t.Fatalf("os.Mkdir(%s): %v", name, err)
		}
	}

	// Acquire parent/child so both "parent" and "parent/child" are pinned.
	// Touch "parent/child" after "parent" so "parent" sits behind "parent/child".
	pinChild, err := e.ws.acquirePin("parent/child")
	if err != nil {
		t.Fatalf("acquirePin(parent/child): %v", err)
	}
	e.ws.releasePin(pinChild)

	// Acquire maxDirPins-1 siblings so "parent" is evicted while "parent/child"
	// remains pinned right at pinTail.
	for i := range maxDirPins - 1 {
		p, err := e.ws.acquirePin(fmt.Sprintf("d%04d", i))
		if err != nil {
			t.Fatalf("acquirePin(d%04d): %v", i, err)
		}
		e.ws.releasePin(p)
	}

	// Expire cacheTTL so acquiring "parent/child" must recursively acquire the
	// evicted "parent", which in turn runs evictPinsLocked and evicts the stale
	// "parent/child" pin sitting at pinTail while the outer acquirePinLocked
	// call is still active on the stack.
	clock.Advance(cacheTTL + time.Millisecond)

	p2, err := e.ws.acquirePin("parent/child")
	if err != nil {
		t.Fatalf("re-acquirePin(parent/child) after parent eviction: %v", err)
	}
	if _, err := e.ws.host.lstatAt(p2.h, "f.txt"); err != nil {
		e.ws.releasePin(p2)
		t.Fatalf("lstatAt on re-acquired parent/child pin failed (closed FD reused?): %v", err)
	}
	e.ws.releasePin(p2)

	// Trigger additional evictions past maxDirPins to prove evictPinsLocked
	// never livelocks or double-closes a retired pin.
	for i := maxDirPins - 1; i < totalSiblings; i++ {
		p, err := e.ws.acquirePin(fmt.Sprintf("d%04d", i))
		if err != nil {
			t.Fatalf("post-recovery acquirePin(d%04d): %v", i, err)
		}
		e.ws.releasePin(p)
	}
	if got := e.ws.pinCount(); got > maxDirPins {
		t.Fatalf("pinCount = %d, want <= %d", got, maxDirPins)
	}
}

func TestConcurrentRWMutexLookupsAndMutations(t *testing.T) {
	e, _, clock := newCountEnv(t)
	e.mustMkdir("dir")
	e.mustMkdir("dir/sub")
	for i := range 16 {
		e.writeFile(fmt.Sprintf("dir/sub/f%02d.txt", i), []byte(fmt.Sprintf("payload-%02d", i)))
	}
	if err := e.symlink("dir/sub/link", "f00.txt"); err != nil {
		t.Fatalf("symlink: %v", err)
	}

	var wg sync.WaitGroup
	var failed atomic.Bool
	errCh := make(chan error, 16)
	reportErr := func(err error) {
		if failed.CompareAndSwap(false, true) {
			errCh <- err
		}
	}

	// 8 concurrent readers exercising StatAt, OpenAt+Read, AccessAt, GetDentryAt,
	// ReadlinkAt, and negative-cache lookups across warm hits and TTL-miss upgrades.
	for r := range 8 {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for iter := range 120 {
				idx := (id + iter) % 16
				name := fmt.Sprintf("dir/sub/f%02d.txt", idx)
				st, err := e.stat(name)
				if err != nil {
					reportErr(fmt.Errorf("stat(%s): %w", name, err))
					return
				}
				if st.Size != uint64(len("payload-00")) {
					reportErr(fmt.Errorf("stat(%s) size = %d", name, st.Size))
					return
				}
				fd, err := e.open(name, linux.O_RDONLY, 0)
				if err != nil {
					reportErr(fmt.Errorf("open(%s): %w", name, err))
					return
				}
				data := e.readAll(fd)
				fd.DecRef(e.ctx)
				want := fmt.Sprintf("payload-%02d", idx)
				if string(data) != want {
					reportErr(fmt.Errorf("read(%s) = %q, want %q", name, data, want))
					return
				}
				if err := e.vfsObj.AccessAt(e.ctx, e.creds, vfs.MayRead, e.fpop(name)); err != nil {
					reportErr(fmt.Errorf("AccessAt(%s): %w", name, err))
					return
				}
				vd, err := e.vfsObj.GetDentryAt(e.ctx, e.creds, e.fpop(name), &vfs.GetDentryOptions{})
				if err != nil {
					reportErr(fmt.Errorf("GetDentryAt(%s): %w", name, err))
					return
				}
				vd.DecRef(e.ctx)
				target, err := e.vfsObj.ReadlinkAt(e.ctx, e.creds, e.pop("dir/sub/link"))
				if err != nil || target != "f00.txt" {
					reportErr(fmt.Errorf("ReadlinkAt = (%q, %v), want f00.txt", target, err))
					return
				}
				if _, err := e.stat("dir/sub/missing"); !linuxerr.Equals(linuxerr.ENOENT, err) {
					reportErr(fmt.Errorf("stat(missing) = %v, want ENOENT", err))
					return
				}
			}
		}(r)
	}

	// 2 concurrent mutators creating, renaming, and unlinking sibling scratch files,
	// while periodically advancing the clock to force shared-to-exclusive upgrades.
	for m := range 2 {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for iter := range 60 {
				a := fmt.Sprintf("dir/sub/mut-%d-%d-a", id, iter)
				b := fmt.Sprintf("dir/sub/mut-%d-%d-b", id, iter)
				fd, err := e.open(a, linux.O_CREAT|linux.O_RDWR|linux.O_EXCL, 0o644)
				if err != nil {
					reportErr(fmt.Errorf("create(%s): %w", a, err))
					return
				}
				fd.DecRef(e.ctx)
				if err := e.rename(a, b); err != nil {
					reportErr(fmt.Errorf("rename(%s to %s): %w", a, b, err))
					return
				}
				if err := e.unlink(b); err != nil {
					reportErr(fmt.Errorf("unlink(%s): %w", b, err))
					return
				}
				if iter%10 == 0 {
					clock.Advance(cacheTTL + time.Millisecond)
				}
			}
		}(m)
	}

	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatal(err)
	}
}

func TestHasWatchesConcurrentAddRmAndUnlinkedRestore(t *testing.T) {
	t.Run("concurrent_add_rm_preserves_surviving_watch_events", func(t *testing.T) {
		e := newEnv(t)
		e.ws.watch.factory = pollFactory
		e.ws.watch.setPollInterval(time.Hour)
		sharedID := new(atomic.Uint64)
		makeWatch := func() *watchEnv {
			ctx := idContext{Context: e.ctx, next: sharedID}
			in, err := vfs.NewInotifyFD(ctx, e.vfsObj, linux.O_NONBLOCK)
			if err != nil {
				t.Fatalf("NewInotifyFD: %v", err)
			}
			t.Cleanup(func() { in.DecRef(ctx) })
			return &watchEnv{env: e, ctx: ctx, in: in, ino: in.Impl().(*vfs.Inotify)}
		}
		w1 := makeWatch()
		w2 := makeWatch()
		w1.mustMkdir("d")
		w1.writeFile("d/target.txt", []byte("x"))

		// Race AddWatch/RmWatch across two inotify instances on the same file.
		var wg sync.WaitGroup
		for _, we := range []*watchEnv{w1, w2} {
			wg.Add(1)
			go func(we *watchEnv) {
				defer wg.Done()
				for range 60 {
					wd := we.add("d/target.txt", linux.IN_ATTRIB)
					we.rm(wd)
				}
			}(we)
		}
		wg.Wait()
		_ = w1.drain()
		_ = w2.drain()

		// A surviving watch added after concurrent removals must still receive events.
		wd := w1.add("d/target.txt", linux.IN_ATTRIB)
		if err := w1.setStat("d/target.txt", linux.Statx{Mask: linux.STATX_MODE, Mode: 0o600}); err != nil {
			t.Fatalf("setStat: %v", err)
		}
		evs := w1.drain()
		sawAttrib := false
		for _, ev := range evs {
			if ev.wd == wd && ev.mask&linux.IN_ATTRIB != 0 {
				sawAttrib = true
			}
		}
		if !sawAttrib {
			t.Fatalf("surviving watch missed IN_ATTRIB after concurrent AddWatch/RmWatch: %+v", evs)
		}
	})

	t.Run("unlinked_watched_fd_preserves_events_across_save_restore", func(t *testing.T) {
		dir := resolvedTempDir(t)
		if runtime.GOOS != "windows" {
			if err := os.Chmod(dir, 0o755); err != nil {
				t.Fatalf("Chmod: %v", err)
			}
		}
		ws, err := OpenWorkspace(dir, false)
		if err != nil {
			t.Fatalf("OpenWorkspace: %v", err)
		}
		ws.watch.factory = pollFactory
		ws.watch.setPollInterval(time.Hour)
		baseCtx := idContext{Context: gvcontext.Background(), next: new(atomic.Uint64)}
		creds := auth.NewRootCredentials(auth.NewRootUserNamespace())
		vfsObj := &vfs.VirtualFilesystem{}
		if err := vfsObj.Init(baseCtx); err != nil {
			t.Fatalf("vfsObj.Init: %v", err)
		}
		vfsObj.MustRegisterFilesystemType(Name, FilesystemType{}, &vfs.RegisterFilesystemTypeOptions{AllowUserMount: true})
		mountID := checkpoint.ResourceID{ContainerName: "unlinked-watch-sr", Path: "/ws"}
		mntns, err := vfsObj.NewMountNamespace(baseCtx, creds, "", Name, &vfs.MountOptions{
			GetFilesystemOptions: vfs.GetFilesystemOptions{
				InternalData: InternalFilesystemOptions{Workspace: ws, UniqueID: mountID},
			},
		}, testNSFS{})
		if err != nil {
			t.Fatalf("NewMountNamespace: %v", err)
		}
		root := mntns.Root(baseCtx)
		ctx := cookieContext{vfs.WithMountNamespace(baseCtx, mntns)}
		pop := &vfs.PathOperation{Root: root, Start: root, Path: fspath.Parse("ghost.txt")}

		unlinkedFD, err := vfsObj.OpenAt(ctx, creds, pop, &vfs.OpenOptions{
			Flags: linux.O_CREAT | linux.O_RDWR | linux.O_TRUNC,
			Mode:  0o644,
		})
		if err != nil {
			t.Fatalf("OpenAt(ghost.txt): %v", err)
		}
		inFD, err := vfs.NewInotifyFD(ctx, vfsObj, linux.O_NONBLOCK)
		if err != nil {
			t.Fatalf("NewInotifyFD: %v", err)
		}
		wd, err := inFD.Impl().(*vfs.Inotify).AddWatch(unlinkedFD.VirtualDentry().Dentry(), linux.IN_ATTRIB)
		if err != nil {
			t.Fatalf("AddWatch: %v", err)
		}

		// Unlink ghost.txt while keeping unlinkedFD open and watched.
		if err := vfsObj.UnlinkAt(ctx, creds, pop); err != nil {
			t.Fatalf("UnlinkAt(ghost.txt): %v", err)
		}

		if err := vfsObj.PrepareSave(ctx, vfs.PrepareSaveOptions{}); err != nil {
			t.Fatalf("PrepareSave: %v", err)
		}
		var stateBuf bytes.Buffer
		if _, err := state.Save(goContext.Background(), &stateBuf, &checkpointBundle{
			vfsObj:     vfsObj,
			mntns:      mntns,
			root:       root,
			unlinkedFD: unlinkedFD,
			inotifyFD:  inFD,
		}); err != nil {
			t.Fatalf("state.Save: %v", err)
		}
		unlinkedFD.DecRef(ctx)
		inFD.DecRef(ctx)
		root.DecRef(ctx)
		mntns.DecRef(baseCtx)
		vfsObj.Release(baseCtx)
		if err := ws.Close(); err != nil {
			t.Fatalf("ws.Close: %v", err)
		}

		restoredWS, err := OpenWorkspaceForRestore(dir, false)
		if err != nil {
			t.Fatalf("OpenWorkspaceForRestore: %v", err)
		}
		restoredWS.watch.factory = pollFactory
		restoredWS.watch.setPollInterval(time.Hour)
		defer func() { _ = restoredWS.Close() }()

		var restored checkpointBundle
		loadGoCtx := WithRestoreWorkspace(goContext.Background(), mountID, restoredWS)
		if _, err := state.Load(loadGoCtx, bytes.NewReader(stateBuf.Bytes()), &restored); err != nil {
			t.Fatalf("state.Load: %v", err)
		}
		restoreCtx := WithRestoreWorkspaceContext(cookieContext{vfs.WithMountNamespace(baseCtx, restored.mntns)}, mountID, restoredWS)
		if err := restored.vfsObj.CompleteRestore(restoreCtx, &vfs.CompleteRestoreOptions{}); err != nil {
			t.Fatalf("CompleteRestore: %v", err)
		}
		defer func() {
			restored.unlinkedFD.DecRef(restoreCtx)
			restored.inotifyFD.DecRef(restoreCtx)
			restored.root.DecRef(restoreCtx)
			restored.mntns.DecRef(baseCtx)
			restored.vfsObj.Release(baseCtx)
		}()

		// Mutate attributes via fchmod on the restored open unlinked FD and
		// verify IN_ATTRIB is delivered to the restored inotify instance.
		if err := restored.unlinkedFD.SetStat(restoreCtx, vfs.SetStatOptions{
			Stat: linux.Statx{Mask: linux.STATX_MODE, Mode: 0o600},
		}); err != nil {
			t.Fatalf("restored unlinkedFD.SetStat: %v", err)
		}
		buf := make([]byte, 4096)
		n, err := restored.inotifyFD.Read(restoreCtx, usermem.BytesIOSequence(buf), vfs.ReadOptions{})
		if err != nil || n < 16 {
			t.Fatalf("restored inotify Read = (%d, %v), want IN_ATTRIB event", n, err)
		}
		sawAttrib := false
		for off := 0; off+16 <= int(n); {
			evWD := int32(binary.LittleEndian.Uint32(buf[off : off+4]))
			evMask := binary.LittleEndian.Uint32(buf[off+4 : off+8])
			nameLen := int(binary.LittleEndian.Uint32(buf[off+12 : off+16]))
			if evWD == wd && evMask&linux.IN_ATTRIB != 0 {
				sawAttrib = true
			}
			off += 16 + nameLen
		}
		if !sawAttrib {
			t.Fatalf("restored watch on open unlinked FD missed IN_ATTRIB event")
		}
	})
}
