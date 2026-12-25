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

package oci

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// offTaskFixture is the EROFS image that the io_uring off-task matrix mounts.
// pkg/sentry/syscalls/linux must not import pkg/oci, so the image is
// compiled here and committed.
var offTaskFixture = filepath.Join("..", "sentry", "syscalls", "linux", "testdata", "offtask_slots.erofs.gz")

// offTaskFixtureSlots must equal mxOvlFiles in
// pkg/sentry/syscalls/linux/iouring_offtask_kinds_xplat_test.go.
const offTaskFixtureSlots = 160

// offTaskFixtureTar returns a layer with files f<i> and directories d<i>
// that each hold one file x, for i below offTaskFixtureSlots.
func offTaskFixtureTar(t *testing.T) []byte {
	t.Helper()
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	mtime := time.Unix(1_700_000_000, 0)
	add := func(h *tar.Header, data []byte) {
		h.ModTime = mtime
		h.Size = int64(len(data))
		if err := tw.WriteHeader(h); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write(data); err != nil {
			t.Fatal(err)
		}
	}
	for i := 0; i < offTaskFixtureSlots; i++ {
		add(&tar.Header{Typeflag: tar.TypeReg, Name: fmt.Sprintf("f%d", i), Mode: 0o666}, []byte("erofs data\n"))
		add(&tar.Header{Typeflag: tar.TypeDir, Name: fmt.Sprintf("d%d/", i), Mode: 0o777}, nil)
		add(&tar.Header{Typeflag: tar.TypeReg, Name: fmt.Sprintf("d%d/x", i), Mode: 0o666}, []byte("x\n"))
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// TestOffTaskMatrixEROFSFixture verifies that the committed EROFS image of
// the io_uring off-task matrix equals the output of CompileTarToEROFS. Set
// GVX_UPDATE_OFFTASK_FIXTURE=1 to rewrite the image after a change to the
// compiler or the layout.
func TestOffTaskMatrixEROFSFixture(t *testing.T) {
	img, err := os.CreateTemp(t.TempDir(), "slots-*.erofs")
	if err != nil {
		t.Fatal(err)
	}
	defer img.Close()
	if _, err := CompileTarToEROFS(bytes.NewReader(offTaskFixtureTar(t)), img); err != nil {
		t.Fatalf("CompileTarToEROFS: %v", err)
	}
	if _, err := img.Seek(0, io.SeekStart); err != nil {
		t.Fatal(err)
	}
	want, err := io.ReadAll(img)
	if err != nil {
		t.Fatal(err)
	}

	if os.Getenv("GVX_UPDATE_OFFTASK_FIXTURE") == "1" {
		var gz bytes.Buffer
		zw, err := gzip.NewWriterLevel(&gz, gzip.BestCompression)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := zw.Write(want); err != nil {
			t.Fatal(err)
		}
		if err := zw.Close(); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(offTaskFixture, gz.Bytes(), 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}

	f, err := os.Open(offTaskFixture)
	if err != nil {
		t.Fatalf("open fixture (set GVX_UPDATE_OFFTASK_FIXTURE=1 to create it): %v", err)
	}
	defer f.Close()
	zr, err := gzip.NewReader(f)
	if err != nil {
		t.Fatal(err)
	}
	got, err := io.ReadAll(zr)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("%s differs from CompileTarToEROFS output (%d bytes, want %d); set GVX_UPDATE_OFFTASK_FIXTURE=1 to rewrite it", offTaskFixture, len(got), len(want))
	}
}
