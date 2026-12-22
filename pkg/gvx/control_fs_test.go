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
	"archive/tar"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	gvcontext "z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/gvx/control"
	"z.gfire.dev/gvx/pkg/memutil"
	"z.gfire.dev/gvx/pkg/sentry/fsimpl/overlay"
	"z.gfire.dev/gvx/pkg/sentry/fsimpl/rpcfs"
	"z.gfire.dev/gvx/pkg/sentry/fsimpl/tmpfs"
	"z.gfire.dev/gvx/pkg/sentry/kernel/auth"
	"z.gfire.dev/gvx/pkg/sentry/ktime"
	"z.gfire.dev/gvx/pkg/sentry/limits"
	"z.gfire.dev/gvx/pkg/sentry/pgalloc"
	"z.gfire.dev/gvx/pkg/sentry/uniqueid"
	"z.gfire.dev/gvx/pkg/sentry/usage"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
)

func TestCleanRelativeTarName(t *testing.T) {
	tests := []struct {
		name   string
		raw    string
		want   string
		wantOK bool
	}{
		{name: "plain relative path", raw: "dir/file.txt", want: "dir/file.txt", wantOK: true},
		{name: "leading slash and redundant separators", raw: "/./dir//sub/./file.txt", want: "dir/sub/file.txt", wantOK: true},
		{name: "systemd escaped literal backslashes", raw: `example/systemd/system/system-systemd\x2dmute\x2dconsole.slice`, want: `example/systemd/system/system-systemd\x2dmute\x2dconsole.slice`, wantOK: true},
		{name: "backslash in directory and file name", raw: `dir\one/file\two`, want: `dir\one/file\two`, wantOK: true},
		{name: "single component containing backslash and dots", raw: `..\not-traversal`, want: `..\not-traversal`, wantOK: true},
		{name: "empty", raw: "", wantOK: false},
		{name: "dot", raw: ".", wantOK: false},
		{name: "dot slash", raw: "./", wantOK: false},
		{name: "dotdot", raw: "..", wantOK: false},
		{name: "leading parent traversal", raw: "../escape", wantOK: false},
		{name: "nested parent traversal", raw: "a/../b", wantOK: false},
		{name: "trailing parent traversal", raw: "a/..", wantOK: false},
		{name: "nul byte", raw: "dir/bad\x00name", wantOK: false},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, ok := cleanRelativeTarName(tc.raw)
			if ok != tc.wantOK || got != tc.want {
				t.Fatalf("cleanRelativeTarName(%q) = (%q, %v), want (%q, %v)", tc.raw, got, ok, tc.want, tc.wantOK)
			}
		})
	}
}

func buildTestTarBytes(t *testing.T, writeEntries func(*tar.Writer)) []byte {
	t.Helper()
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	writeEntries(tw)
	if err := tw.Close(); err != nil {
		t.Fatalf("close tar writer: %v", err)
	}
	return buf.Bytes()
}

func runControlFSImport(ctx context.Context, t *testing.T, client *control.Client, dest string, tarBytes []byte, resp any) error {
	t.Helper()
	st, err := client.OpenStream(ctx, control.MethodFSImport, control.FSImportRequest{DestPath: dest})
	if err != nil {
		t.Fatalf("fs.import open: %v", err)
	}
	defer st.Close()
	w := st.ChannelWriter(ctx, control.ChannelGeneric, false)
	if _, err := w.Write(tarBytes); err != nil {
		t.Fatalf("fs.import write: %v", err)
	}
	if err := w.Close(); err != nil {
		t.Fatalf("fs.import close writer: %v", err)
	}
	return st.WaitResponse(ctx, resp)
}

func exportControlFSTarEntries(ctx context.Context, t *testing.T, client *control.Client, guestPath string) map[string]string {
	t.Helper()
	st, err := client.OpenStream(ctx, control.MethodFSExport, control.FSExportRequest{Path: guestPath})
	if err != nil {
		t.Fatalf("fs.export open: %v", err)
	}
	defer st.Close()
	if err := st.WaitResponse(ctx, nil); err != nil {
		t.Fatalf("fs.export resp: %v", err)
	}
	raw, err := io.ReadAll(st.ChannelReader(ctx, control.ChannelGeneric))
	if err != nil {
		t.Fatalf("fs.export read: %v", err)
	}
	entries := map[string]string{}
	tr := tar.NewReader(bytes.NewReader(raw))
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return entries
		}
		if err != nil {
			t.Fatalf("read exported tar: %v", err)
		}
		switch hdr.Typeflag {
		case tar.TypeReg:
			body, err := io.ReadAll(tr)
			if err != nil {
				t.Fatalf("read exported %q: %v", hdr.Name, err)
			}
			entries[hdr.Name] = string(body)
		case tar.TypeLink:
			entries[hdr.Name] = "link->" + hdr.Linkname
		}
	}
}

func assertGuestFileStat(ctx context.Context, t *testing.T, client *control.Client, guestPath string, wantSize int64) {
	t.Helper()
	var resp control.FSStatResponse
	if err := client.Call(ctx, control.MethodFSStat, control.FSStatRequest{Path: guestPath}, &resp); err != nil {
		t.Fatalf("fs.stat(%q): %v", guestPath, err)
	}
	if !resp.Exists || resp.Type != "file" || resp.Size != wantSize {
		t.Fatalf("fs.stat(%q) = %+v, want existing file size %d", guestPath, resp, wantSize)
	}
}

func startTestRPCFSProxy(ctx context.Context, t *testing.T, client *control.Client, target, serveDir string) (seenBackslash func() []string, stop func()) {
	t.Helper()
	root, err := os.OpenRoot(serveDir)
	if err != nil {
		t.Fatal(err)
	}
	serveCtx, serveCancel := context.WithCancel(ctx)
	st, err := client.OpenStream(serveCtx, control.MethodMountServe, control.MountServeRequest{
		Target: target,
		Label:  serveDir,
	})
	if err != nil {
		root.Close()
		serveCancel()
		t.Fatalf("mount.serve open: %v", err)
	}
	if err := st.WaitResponse(serveCtx, nil); err != nil {
		st.Cancel(nil)
		root.Close()
		serveCancel()
		t.Fatalf("mount.serve wait: %v", err)
	}

	var (
		mu             sync.Mutex
		backslashPaths []string
	)
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			ev, err := st.RecvEvent(serveCtx)
			if err != nil {
				return
			}
			if ev.Type != "rpcfs.req" {
				continue
			}
			var r control.RPCFSRequest
			if json.Unmarshal(ev.Data, &r) != nil {
				continue
			}
			if strings.ContainsRune(r.Path, '\\') || strings.ContainsRune(r.NewPath, '\\') {
				mu.Lock()
				backslashPaths = append(backslashPaths, r.Op+":"+r.Path+":"+r.NewPath)
				mu.Unlock()
			}
			_ = st.SendEvent(serveCtx, "rpcfs.resp", handleTestRPCFS(root, r))
		}
	}()

	seenBackslash = func() []string {
		mu.Lock()
		defer mu.Unlock()
		return append([]string(nil), backslashPaths...)
	}
	stop = func() {
		serveCancel()
		st.Cancel(nil)
		<-done
		root.Close()
	}
	return seenBackslash, stop
}

func TestControlFSImportBackslashRoundTrip(t *testing.T) {
	cacheDir, regURL, imgRef := buildControlTestImage(t)
	rs := startControlTestSandbox(t, Config{
		Name:            "ctrl-fs-backslash",
		OCIImage:        imgRef,
		OCICacheDir:     cacheDir,
		RegistryBaseURL: regURL,
		Resources:       Resources{MemoryBytes: 256 << 20},
	})
	rs.stdout.waitForSubstring(t, "ready-marker\n", 15*time.Second)

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	const (
		unitRel = `example/systemd/system/system-systemd\x2dmute\x2dconsole.slice`
		linkRel = `example/systemd/system/link-systemd\x2dmute\x2dconsole.slice`
	)
	payload := []byte("[Unit]\nDescription=Mute Console\n")
	tarBytes := buildTestTarBytes(t, func(tw *tar.Writer) {
		if err := tw.WriteHeader(&tar.Header{Name: unitRel, Typeflag: tar.TypeReg, Mode: 0o644, Size: int64(len(payload))}); err != nil {
			t.Fatalf("write unit header: %v", err)
		}
		if _, err := tw.Write(payload); err != nil {
			t.Fatalf("write unit payload: %v", err)
		}
		if err := tw.WriteHeader(&tar.Header{Name: linkRel, Typeflag: tar.TypeLink, Linkname: unitRel}); err != nil {
			t.Fatalf("write hardlink header: %v", err)
		}
	})

	var impResp control.FSImportResponse
	if err := runControlFSImport(ctx, t, rs.client, "/tmp", tarBytes, &impResp); err != nil {
		t.Fatalf("fs.import resp: %v", err)
	}
	if impResp.FilesWritten != 2 {
		t.Fatalf("FilesWritten = %d, want 2", impResp.FilesWritten)
	}

	assertGuestFileStat(ctx, t, rs.client, "/tmp/"+unitRel, int64(len(payload)))
	assertGuestFileStat(ctx, t, rs.client, "/tmp/"+linkRel, int64(len(payload)))

	var splitDirResp control.FSStatResponse
	if err := rs.client.Call(ctx, control.MethodFSStat, control.FSStatRequest{
		Path: "/tmp/example/systemd/system/system-systemd",
	}, &splitDirResp); err != nil {
		t.Fatalf("fs.stat split dir: %v", err)
	}
	if splitDirResp.Exists {
		t.Fatalf("backslash was split into directory: %+v", splitDirResp)
	}

	gotFiles := exportControlFSTarEntries(ctx, t, rs.client, "/tmp/example")
	if gotFiles[unitRel] != string(payload) {
		t.Fatalf("exported %q = %q, want %q (all entries: %v)", unitRel, gotFiles[unitRel], string(payload), gotFiles)
	}
	if got, ok := gotFiles[linkRel]; !ok || (got != string(payload) && got != "link->"+unitRel) {
		t.Fatalf("exported %q = %q (ok=%v), want payload or hardlink to %q (all entries: %v)", linkRel, got, ok, unitRel, gotFiles)
	}
}

func TestControlFSImportRejectsBackslashOnRPCFS(t *testing.T) {
	cacheDir, regURL, imgRef := buildControlTestImage(t)
	rs := startControlTestSandbox(t, Config{
		Name:            "ctrl-fs-rpcfs-backslash",
		OCIImage:        imgRef,
		OCICacheDir:     cacheDir,
		RegistryBaseURL: regURL,
		Resources:       Resources{MemoryBytes: 256 << 20},
	})
	rs.stdout.waitForSubstring(t, "ready-marker\n", 15*time.Second)

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	serveDir := t.TempDir()
	seenBackslash, stopProxy := startTestRPCFSProxy(ctx, t, rs.client, "/mnt/proxy", serveDir)
	defer stopProxy()

	cases := []struct {
		name  string
		dest  string
		build func(*tar.Writer)
	}{
		{
			name: "base name directly on rpcfs",
			dest: "/mnt/proxy",
			build: func(tw *tar.Writer) {
				_ = tw.WriteHeader(&tar.Header{Name: `sym\file.txt`, Typeflag: tar.TypeReg, Mode: 0o644, Size: 3})
				_, _ = tw.Write([]byte("bad"))
			},
		},
		{
			name: "intermediate segment crossing into rpcfs",
			dest: "/mnt",
			build: func(tw *tar.Writer) {
				_ = tw.WriteHeader(&tar.Header{Name: `proxy/sym\sub/file.txt`, Typeflag: tar.TypeReg, Mode: 0o644, Size: 3})
				_, _ = tw.Write([]byte("bad"))
			},
		},
		{
			name: "hardlink target base name on rpcfs",
			dest: "/mnt/proxy",
			build: func(tw *tar.Writer) {
				_ = tw.WriteHeader(&tar.Header{Name: "link.txt", Typeflag: tar.TypeLink, Linkname: `sym\target.txt`})
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := runControlFSImport(ctx, t, rs.client, tc.dest, buildTestTarBytes(t, tc.build), nil)
			if !control.IsCode(err, control.CodeInvalidArgument) {
				t.Fatalf("fs.import err = %v, want INVALID_ARGUMENT", err)
			}
		})
	}

	plainTar := buildTestTarBytes(t, func(tw *tar.Writer) {
		_ = tw.WriteHeader(&tar.Header{Name: "plain.txt", Typeflag: tar.TypeReg, Mode: 0o644, Size: 2})
		_, _ = tw.Write([]byte("ok"))
	})
	if err := runControlFSImport(ctx, t, rs.client, "/mnt/proxy", plainTar, nil); err != nil {
		t.Fatalf("plain rpcfs import failed: %v", err)
	}
	gotPlain, err := os.ReadFile(filepath.Join(serveDir, "plain.txt"))
	if err != nil || string(gotPlain) != "ok" {
		t.Fatalf("host plain.txt = (%q, %v), want ok", gotPlain, err)
	}
	if got := seenBackslash(); len(got) != 0 {
		t.Fatalf("rpcfs server received backslash paths: %v", got)
	}
}

type noopRPCFSClient struct{ rpcfs.Client }

func (noopRPCFSClient) Close() error { return nil }

func newOverlayTestContext(t *testing.T) (gvcontext.Context, *auth.Credentials) {
	t.Helper()
	memFD, err := memutil.CreateMemFD("gvx-control-fs-overlay-test", 0)
	if err != nil {
		t.Fatalf("CreateMemFD: %v", err)
	}
	mf, err := pgalloc.NewMemoryFile(os.NewFile(uintptr(memFD), "gvx-control-fs-overlay-test"), pgalloc.MemoryFileOpts{
		Accounting: usage.NewMemoryLocked(),
	})
	if err != nil {
		t.Fatalf("NewMemoryFile: %v", err)
	}
	t.Cleanup(mf.Destroy)

	creds := auth.NewRootCredentials(auth.NewRootUserNamespace())
	clock := &ktime.SyntheticClock{}
	ctx := gvcontext.WithValues(gvcontext.Background(), map[any]any{
		pgalloc.CtxMemoryFile:      mf,
		ktime.CtxRealtimeClock:     clock,
		auth.CtxCredentials:        creds,
		limits.CtxLimits:           limits.NewLimitSet(),
		uniqueid.CtxGlobalUniqueID: uint64(1),
		uniqueid.CtxInotifyCookie:  uint32(1),
	})
	return ctx, creds
}

func mountOverlayForTest(ctx gvcontext.Context, t *testing.T, vfsObj *vfs.VirtualFilesystem, creds *auth.Credentials, upper, lower vfs.VirtualDentry) vfs.VirtualDentry {
	t.Helper()
	mnt, err := vfsObj.MountDisconnected(ctx, creds, "", overlay.Name, &vfs.MountOptions{
		GetFilesystemOptions: vfs.GetFilesystemOptions{
			InternalData: overlay.FilesystemOptions{
				UpperRoot:  upper,
				LowerRoots: []vfs.VirtualDentry{lower},
			},
		},
	})
	if err != nil {
		t.Fatalf("MountDisconnected(overlay): %v", err)
	}
	vd := vfs.MakeVirtualDentry(mnt, mnt.Root())
	vd.IncRef()
	t.Cleanup(func() {
		vd.DecRef(ctx)
		mnt.DecRef(ctx)
	})
	return vd
}

func TestControlFSImportRejectsBackslashOnOverlayOverRPCFS(t *testing.T) {
	ctx, creds := newOverlayTestContext(t)
	vfsObj := &vfs.VirtualFilesystem{}
	if err := vfsObj.Init(ctx); err != nil {
		t.Fatalf("vfs.Init: %v", err)
	}
	t.Cleanup(func() { vfsObj.Release(ctx) })
	vfsObj.MustRegisterFilesystemType(tmpfs.Name, tmpfs.FilesystemType{}, &vfs.RegisterFilesystemTypeOptions{AllowUserMount: true})
	vfsObj.MustRegisterFilesystemType(overlay.Name, overlay.FilesystemType{}, &vfs.RegisterFilesystemTypeOptions{AllowUserMount: true})
	vfsObj.MustRegisterFilesystemType(rpcfs.Name, rpcfs.FilesystemType{}, &vfs.RegisterFilesystemTypeOptions{})

	newTmpfsVD := func() vfs.VirtualDentry {
		mnt, err := vfsObj.MountDisconnected(ctx, creds, "", tmpfs.Name, &vfs.MountOptions{})
		if err != nil {
			t.Fatalf("MountDisconnected(tmpfs): %v", err)
		}
		vd := vfs.MakeVirtualDentry(mnt, mnt.Root())
		vd.IncRef()
		t.Cleanup(func() {
			vd.DecRef(ctx)
			mnt.DecRef(ctx)
		})
		return vd
	}

	rpcFS, rpcRoot, err := rpcfs.NewFilesystem(ctx, vfsObj, noopRPCFSClient{}, "test-rpcfs", true)
	if err != nil {
		t.Fatalf("rpcfs.NewFilesystem: %v", err)
	}
	rpcMnt := vfsObj.NewDisconnectedMount(rpcFS, rpcRoot, &vfs.MountOptions{})
	rpcVD := vfs.MakeVirtualDentry(rpcMnt, rpcRoot)
	rpcVD.IncRef()
	t.Cleanup(func() {
		rpcVD.DecRef(ctx)
		rpcMnt.DecRef(ctx)
		rpcRoot.DecRef(ctx)
		rpcFS.DecRef(ctx)
	})

	ovOverRPC := mountOverlayForTest(ctx, t, vfsObj, creds, newTmpfsVD(), rpcVD)
	nestedOverRPC := mountOverlayForTest(ctx, t, vfsObj, creds, newTmpfsVD(), ovOverRPC)
	plainOverlay := mountOverlayForTest(ctx, t, vfsObj, creds, newTmpfsVD(), newTmpfsVD())

	if err := rejectRPCFSBackslash(ovOverRPC, `sym\file.txt`); !control.IsCode(err, control.CodeInvalidArgument) {
		t.Fatalf("overlay over rpcfs err = %v, want INVALID_ARGUMENT", err)
	}
	if err := rejectRPCFSBackslash(nestedOverRPC, `sym\file.txt`); !control.IsCode(err, control.CodeInvalidArgument) {
		t.Fatalf("nested overlay over rpcfs err = %v, want INVALID_ARGUMENT", err)
	}
	if err := rejectRPCFSBackslash(ovOverRPC, "plain.txt"); err != nil {
		t.Fatalf("overlay over rpcfs plain name err = %v, want nil", err)
	}
	if err := rejectRPCFSBackslash(plainOverlay, `system-systemd\x2dconsole.slice`); err != nil {
		t.Fatalf("plain tmpfs overlay backslash err = %v, want nil", err)
	}
}
