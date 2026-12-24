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

package main

import (
	"bytes"
	"errors"
	"image"
	"image/color"
	"image/png"
	"io/fs"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestEncodePNG(t *testing.T) {
	// Six pixels of a 3 x 2 image. Each channel has its own value, so a swap shows.
	want := []color.NRGBA{
		{10, 20, 30, 255},
		{40, 50, 60, 255},
		{70, 80, 90, 255},
		{100, 110, 120, 255},
		{130, 140, 150, 255},
		{160, 170, 180, 255},
	}
	pix := make([]byte, 0, 4*len(want))
	for _, c := range want {
		pix = append(pix, c.R, c.G, c.B, c.A)
	}

	data, err := encodePNG(pix, 3, 2)
	if err != nil {
		t.Fatalf("encodePNG error: %v", err)
	}
	img, err := png.Decode(bytes.NewReader(data))
	if err != nil {
		t.Fatalf("png.Decode error: %v", err)
	}
	if b := img.Bounds(); b != image.Rect(0, 0, 3, 2) {
		t.Fatalf("decoded bounds = %v, want 3 x 2", b)
	}
	for i, c := range want {
		x, y := i%3, i/3
		got := color.NRGBAModel.Convert(img.At(x, y)).(color.NRGBA)
		if got != c {
			t.Errorf("pixel (%d, %d) = %v, want %v", x, y, got, c)
		}
	}

	tooLong := append(append([]byte{}, pix...), 0)
	tests := []struct {
		name string
		pix  []byte
		w, h int
	}{
		{"too short", pix[:len(pix)-1], 3, 2},
		{"too long", tooLong, 3, 2},
		{"0 x 1", nil, 0, 1},
		{"1 x 0", nil, 1, 0},
		{"-1 x 1", nil, -1, 1},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := encodePNG(tt.pix, tt.w, tt.h); err == nil {
				t.Errorf("encodePNG(%d bytes, %d, %d) succeeded, want an error", len(tt.pix), tt.w, tt.h)
			}
		})
	}
}

func TestSnapshotState(t *testing.T) {
	tests := []struct {
		name    string
		elapsed time.Duration
		after   time.Duration
		painted bool
		want    snapAction
	}{
		{"not painted at 0 with a 0 delay", 0, 0, false, snapWait},
		{"not painted at 4.999s", 4999 * time.Millisecond, 5 * time.Second, false, snapWait},
		{"not painted at 59.999s", 59999 * time.Millisecond, 5 * time.Second, false, snapWait},
		{"not painted at 60s", 60 * time.Second, 5 * time.Second, false, snapTimeout},
		{"not painted at 60s with a 90s delay", 60 * time.Second, 90 * time.Second, false, snapTimeout},
		{"not painted at 90s with a 90s delay", 90 * time.Second, 90 * time.Second, false, snapTimeout},
		{"painted at 0 with a 0 delay", 0, 0, true, snapTake},
		{"painted at 4.999s", 4999 * time.Millisecond, 5 * time.Second, true, snapWait},
		{"painted at 5s", 5 * time.Second, 5 * time.Second, true, snapTake},
		{"painted at 59.999s", 59999 * time.Millisecond, 5 * time.Second, true, snapTake},
		{"painted at 60s", 60 * time.Second, 5 * time.Second, true, snapTake},
		{"painted at 59.999s with a 90s delay", 59999 * time.Millisecond, 90 * time.Second, true, snapWait},
		// A painted frame never times out: the snapshot waits for its delay.
		{"painted at 60s with a 90s delay", 60 * time.Second, 90 * time.Second, true, snapWait},
		{"painted at 90s with a 90s delay", 90 * time.Second, 90 * time.Second, true, snapTake},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := snapshotState(tt.elapsed, tt.after, tt.painted); got != tt.want {
				t.Errorf("snapshotState(%v, %v, %t) = %d, want %d", tt.elapsed, tt.after, tt.painted, got, tt.want)
			}
		})
	}
}

func TestWriteAtomic(t *testing.T) {
	t.Run("writes the exact bytes and no temporary file", func(t *testing.T) {
		dir := t.TempDir()
		path := filepath.Join(dir, "frame.png")
		data := []byte("exact\x00bytes\xff")
		if err := writeAtomic(path, data); err != nil {
			t.Fatalf("writeAtomic error: %v", err)
		}
		got, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got, data) {
			t.Errorf("file holds %q, want %q", got, data)
		}
		if _, err := os.Stat(path + ".tmp"); !errors.Is(err, fs.ErrNotExist) {
			t.Errorf("temporary file after the rename: err = %v, want it gone", err)
		}
	})
	t.Run("missing directory", func(t *testing.T) {
		missing := filepath.Join(t.TempDir(), "no-such-dir", "frame.png")
		if err := writeAtomic(missing, []byte("x")); err == nil {
			t.Error("writeAtomic into a missing directory succeeded, want an error")
		}
	})
	t.Run("a temporary file that cannot be made keeps the old file", func(t *testing.T) {
		dir := t.TempDir()
		path := filepath.Join(dir, "frame.png")
		if err := os.WriteFile(path, []byte("old"), 0o644); err != nil {
			t.Fatal(err)
		}
		// A directory at the temporary name makes the write fail before the file at path changes.
		if err := os.Mkdir(path+".tmp", 0o755); err != nil {
			t.Fatal(err)
		}
		if err := writeAtomic(path, []byte("new")); err == nil {
			t.Fatal("writeAtomic succeeded although the temporary name is a directory")
		}
		got, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if string(got) != "old" {
			t.Errorf("file holds %q, want the old file", got)
		}
	})
	t.Run("failed rename removes the temporary file", func(t *testing.T) {
		dir := t.TempDir()
		path := filepath.Join(dir, "frame.png")
		// A directory at path makes the rename fail after the temporary file is complete.
		if err := os.Mkdir(path, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := writeAtomic(path, []byte("new")); err == nil {
			t.Fatal("writeAtomic over a directory succeeded, want an error")
		}
		if _, err := os.Stat(path + ".tmp"); !errors.Is(err, fs.ErrNotExist) {
			t.Errorf("temporary file after the failed rename: err = %v, want it removed", err)
		}
	})
}

func TestExitStatus(t *testing.T) {
	errWrite := errors.New("open out.png: access denied")
	errSession := errors.New("rfb: read a message: EOF")
	tests := []struct {
		name string
		end  runEnd
		code int
		line string
	}{
		{"snapshot saved", runEnd{snapshot: true, saved: true}, 0, ""},
		{"snapshot saved and the session failed after it", runEnd{snapshot: true, saved: true, sessErr: errSession}, 0, ""},
		{"snapshot failed", runEnd{snapshot: true, snapErr: errWrite}, 1, "snapshot: " + errWrite.Error()},
		{"no pixels in time", runEnd{snapshot: true, timedOut: true}, 3, "no pixels in 60s"},
		{"no rotation in time", runEnd{snapshot: true, noRotation: 70 * time.Second}, 3, "no rotation in 70s"},
		{"session failed before the snapshot", runEnd{snapshot: true, sessErr: errSession}, 1, "disconnected: " + errSession.Error()},
		{"session failed without a snapshot", runEnd{sessErr: errSession}, 1, "disconnected: " + errSession.Error()},
		{"window closed before the snapshot", runEnd{snapshot: true}, 1, "snapshot not written: the window closed first"},
		{"window closed without a snapshot", runEnd{}, 0, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			code, line := exitStatus(tt.end)
			if code != tt.code || line != tt.line {
				t.Errorf("exitStatus(%+v) = %d, %q; want %d, %q", tt.end, code, line, tt.code, tt.line)
			}
		})
	}
}
