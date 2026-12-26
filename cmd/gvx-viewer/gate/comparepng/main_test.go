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
	"image"
	"image/color"
	"image/png"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// writePNG writes a grey picture of w x h pixels to a new file. The first changed
// pixels have the level 100 + diff in the channel channel, and the others 100.
func writePNG(t *testing.T, w, h, changed, channel int, diff uint8) string {
	t.Helper()
	img := image.NewNRGBA(image.Rect(0, 0, w, h))
	for i := range w * h {
		c := [3]uint8{100, 100, 100}
		if i < changed {
			c[channel] += diff
		}
		img.SetNRGBA(i%w, i/w, color.NRGBA{R: c[0], G: c[1], B: c[2], A: 255})
	}
	var b bytes.Buffer
	if err := png.Encode(&b, img); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "p.png")
	if err := os.WriteFile(path, b.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestRun(t *testing.T) {
	base := writePNG(t, 100, 100, 0, 0, 0)
	text := filepath.Join(t.TempDir(), "text.png")
	if err := os.WriteFile(text, []byte("no picture"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct {
		name string
		args []string
		code int
		out  string // a part of the output
	}{
		{"equal files", []string{base, base}, 0, "0.00%"},
		{"100 different pixels", []string{base, writePNG(t, 100, 100, 100, 0, 9)}, 0, "1.00%"},
		{"101 different pixels", []string{base, writePNG(t, 100, 100, 101, 0, 9)}, 1, "1.01%"},
		{"101 pixels with a different green", []string{writePNG(t, 100, 100, 101, 1, 9), base}, 1, "1.01%"},
		{"101 pixels with a different blue", []string{base, writePNG(t, 100, 100, 101, 2, 200)}, 1, "1.01%"},
		{"a difference of 8", []string{base, writePNG(t, 100, 100, 10000, 0, 8)}, 0, "0.00%"},
		{"another size", []string{base, writePNG(t, 200, 50, 0, 0, 0)}, 1, "100 x 100 and 200 x 50"},
		{"no file", []string{base, "none.png"}, 2, "none.png"},
		{"no PNG file", []string{text, base}, 2, "text.png"},
		{"one argument", []string{base}, 2, "usage"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var out bytes.Buffer
			if code := run(tt.args, &out, &out); code != tt.code || !strings.Contains(out.String(), tt.out) {
				t.Errorf("run = %d with %q, want %d with %q", code, out.String(), tt.code, tt.out)
			}
		})
	}
}
