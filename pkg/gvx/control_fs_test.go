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

	"z.gfire.dev/gvx/pkg/gvx/control"
)

func TestCleanRelativeTarName(t *testing.T) {
	tests := []struct {
		name   string
		raw    string
		want   string
		wantOK bool
	}{
		{
			name:   "plain relative path",
			raw:    "dir/file.txt",
			want:   "dir/file.txt",
			wantOK: true,
		},
		{
			name:   "leading slash and redundant separators",
			raw:    "/./dir//sub/./file.txt",
			want:   "dir/sub/file.txt",
			wantOK: true,
		},
		{
			name:   "systemd escaped literal backslashes",
			raw:    `example/systemd/system/system-systemd\x2dmute\x2dconsole.slice`,
			want:   `example/systemd/system/system-systemd\x2dmute\x2dconsole.slice`,
			wantOK: true,
		},
		{
			name:   "backslash in directory and file name",
			raw:    `dir\one/file\two`,
			want:   `dir\one/file\two`,
			wantOK: true,
		},
		{
			name:   "single component containing backslash and dots",
			raw:    `..\not-traversal`,
			want:   `..\not-traversal`,
			wantOK: true,
		},
		{
			name:   "empty",
			raw:    "",
			wantOK: false,
		},
		{
			name:   "dot",
			raw:    ".",
			wantOK: false,
		},
		{
			name:   "dot slash",
			raw:    "./",
			wantOK: false,
		},
		{
			name:   "dotdot",
			raw:    "..",
			wantOK: false,
		},
		{
			name:   "leading parent traversal",
			raw:    "../escape",
			wantOK: false,
		},
		{
			name:   "nested parent traversal",
			raw:    "a/../b",
			wantOK: false,
		},
		{
			name:   "trailing parent traversal",
			raw:    "a/..",
			wantOK: false,
		},
		{
			name:   "nul byte",
			raw:    "dir/bad\x00name",
			wantOK: false,
		},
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

	var tarBuf bytes.Buffer
	tw := tar.NewWriter(&tarBuf)
	if err := tw.WriteHeader(&tar.Header{
		Name:     unitRel,
		Typeflag: tar.TypeReg,
		Mode:     0o644,
		Size:     int64(len(payload)),
	}); err != nil {
		t.Fatalf("write unit header: %v", err)
	}
	if _, err := tw.Write(payload); err != nil {
		t.Fatalf("write unit payload: %v", err)
	}
	if err := tw.WriteHeader(&tar.Header{
		Name:     linkRel,
		Typeflag: tar.TypeLink,
		Linkname: unitRel,
	}); err != nil {
		t.Fatalf("write hardlink header: %v", err)
	}
	if err := tw.Close(); err != nil {
		t.Fatalf("close tar writer: %v", err)
	}

	impSt, err := rs.client.OpenStream(ctx, control.MethodFSImport, control.FSImportRequest{
		DestPath: "/tmp",
	})
	if err != nil {
		t.Fatalf("fs.import open: %v", err)
	}
	w := impSt.ChannelWriter(ctx, control.ChannelGeneric, false)
	if _, err := w.Write(tarBuf.Bytes()); err != nil {
		t.Fatalf("fs.import write: %v", err)
	}
	if err := w.Close(); err != nil {
		t.Fatalf("fs.import close writer: %v", err)
	}
	var impResp control.FSImportResponse
	if err := impSt.WaitResponse(ctx, &impResp); err != nil {
		t.Fatalf("fs.import resp: %v", err)
	}
	impSt.Close()
	if impResp.FilesWritten != 2 {
		t.Fatalf("FilesWritten = %d, want 2", impResp.FilesWritten)
	}

	for _, rel := range []string{unitRel, linkRel} {
		var stResp control.FSStatResponse
		guestPath := "/tmp/" + rel
		if err := rs.client.Call(ctx, control.MethodFSStat, control.FSStatRequest{Path: guestPath}, &stResp); err != nil {
			t.Fatalf("fs.stat(%q): %v", guestPath, err)
		}
		if !stResp.Exists || stResp.Type != "file" || stResp.Size != int64(len(payload)) {
			t.Fatalf("fs.stat(%q) = %+v, want existing file size %d", guestPath, stResp, len(payload))
		}
	}

	var splitDirResp control.FSStatResponse
	if err := rs.client.Call(ctx, control.MethodFSStat, control.FSStatRequest{
		Path: "/tmp/example/systemd/system/system-systemd",
	}, &splitDirResp); err != nil {
		t.Fatalf("fs.stat split dir: %v", err)
	}
	if splitDirResp.Exists {
		t.Fatalf("backslash was split into directory: %+v", splitDirResp)
	}

	expSt, err := rs.client.OpenStream(ctx, control.MethodFSExport, control.FSExportRequest{
		Path: "/tmp/example",
	})
	if err != nil {
		t.Fatalf("fs.export open: %v", err)
	}
	if err := expSt.WaitResponse(ctx, nil); err != nil {
		t.Fatalf("fs.export resp: %v", err)
	}
	exportedBytes, err := io.ReadAll(expSt.ChannelReader(ctx, control.ChannelGeneric))
	expSt.Close()
	if err != nil {
		t.Fatalf("fs.export read: %v", err)
	}

	gotFiles := map[string]string{}
	tr := tar.NewReader(bytes.NewReader(exportedBytes))
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			t.Fatalf("read exported tar: %v", err)
		}
		if hdr.Typeflag == tar.TypeReg {
			body, err := io.ReadAll(tr)
			if err != nil {
				t.Fatalf("read exported %q: %v", hdr.Name, err)
			}
			gotFiles[hdr.Name] = string(body)
		} else if hdr.Typeflag == tar.TypeLink {
			gotFiles[hdr.Name] = "link->" + hdr.Linkname
		}
	}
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
	root, err := os.OpenRoot(serveDir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()

	serveCtx, serveCancel := context.WithCancel(ctx)
	serveSt, err := rs.client.OpenStream(serveCtx, control.MethodMountServe, control.MountServeRequest{
		Target: "/mnt/proxy",
		Label:  serveDir,
	})
	if err != nil {
		t.Fatalf("mount.serve open: %v", err)
	}
	if err := serveSt.WaitResponse(serveCtx, nil); err != nil {
		t.Fatalf("mount.serve wait: %v", err)
	}

	var (
		seenMu         sync.Mutex
		backslashPaths []string
	)
	loopDone := make(chan struct{})
	go func() {
		defer close(loopDone)
		for {
			ev, err := serveSt.RecvEvent(serveCtx)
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
				seenMu.Lock()
				backslashPaths = append(backslashPaths, r.Op+":"+r.Path+":"+r.NewPath)
				seenMu.Unlock()
			}
			resp := handleTestRPCFS(root, r)
			_ = serveSt.SendEvent(serveCtx, "rpcfs.resp", resp)
		}
	}()
	defer func() {
		serveCancel()
		serveSt.Cancel(nil)
		<-loopDone
	}()

	runImport := func(dest string, build func(*tar.Writer)) error {
		var buf bytes.Buffer
		tw := tar.NewWriter(&buf)
		build(tw)
		if err := tw.Close(); err != nil {
			t.Fatalf("close tar: %v", err)
		}
		impSt, err := rs.client.OpenStream(ctx, control.MethodFSImport, control.FSImportRequest{
			DestPath: dest,
		})
		if err != nil {
			t.Fatalf("fs.import open: %v", err)
		}
		w := impSt.ChannelWriter(ctx, control.ChannelGeneric, false)
		if _, err := w.Write(buf.Bytes()); err != nil {
			t.Fatalf("fs.import write: %v", err)
		}
		if err := w.Close(); err != nil {
			t.Fatalf("fs.import close writer: %v", err)
		}
		err = impSt.WaitResponse(ctx, nil)
		impSt.Close()
		return err
	}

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
			err := runImport(tc.dest, tc.build)
			if !control.IsCode(err, control.CodeInvalidArgument) {
				t.Fatalf("fs.import err = %v, want INVALID_ARGUMENT", err)
			}
		})
	}

	// Non-backslash import into the same rpcfs mount must still succeed.
	if err := runImport("/mnt/proxy", func(tw *tar.Writer) {
		_ = tw.WriteHeader(&tar.Header{Name: "plain.txt", Typeflag: tar.TypeReg, Mode: 0o644, Size: 2})
		_, _ = tw.Write([]byte("ok"))
	}); err != nil {
		t.Fatalf("plain rpcfs import failed: %v", err)
	}
	gotPlain, err := os.ReadFile(filepath.Join(serveDir, "plain.txt"))
	if err != nil || string(gotPlain) != "ok" {
		t.Fatalf("host plain.txt = (%q, %v), want ok", gotPlain, err)
	}

	seenMu.Lock()
	gotBackslashes := append([]string(nil), backslashPaths...)
	seenMu.Unlock()
	if len(gotBackslashes) != 0 {
		t.Fatalf("rpcfs server received backslash paths: %v", gotBackslashes)
	}
}
