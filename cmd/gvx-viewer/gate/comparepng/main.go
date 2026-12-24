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

// Command comparepng compares two PNG files, such as a snapshot of gvx-viewer and
// a screenshot of Android.
//
// Usage: comparepng FILE1 FILE2
//
// The command prints the size of each picture and the share of the different
// pixels. A pixel is different when one of its colour channels differs by more
// than 8. The exit code is 0 when the pictures have the same size and at most 1%
// of the pixels are different. It is 1 for each other pair of pictures. It is 2
// for wrong arguments and for a file that the command cannot read.
package main

import (
	"fmt"
	"image"
	"image/color"
	"image/png"
	"io"
	"os"
)

const (
	// tolerance is the largest difference of a channel of two equal pixels.
	tolerance = 8
	// maxPercent is the largest share of different pixels in equal pictures.
	maxPercent = 1
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

// run compares the two files in args and returns the exit code.
func run(args []string, stdout, stderr io.Writer) int {
	if len(args) != 2 {
		fmt.Fprintln(stderr, "usage: comparepng FILE1 FILE2")
		return 2
	}
	var imgs [2]image.Image
	for i, path := range args {
		img, err := readPNG(path)
		if err != nil {
			fmt.Fprintf(stderr, "comparepng: %v\n", err)
			return 2
		}
		imgs[i] = img
	}
	a, b := imgs[0].Bounds(), imgs[1].Bounds()
	fmt.Fprintf(stdout, "comparepng: %d x %d and %d x %d\n", a.Dx(), a.Dy(), b.Dx(), b.Dy())
	if a.Size() != b.Size() {
		return 1
	}
	different, all := 0, a.Dx()*a.Dy()
	for y := range a.Dy() {
		for x := range a.Dx() {
			if differ(imgs[0].At(a.Min.X+x, a.Min.Y+y), imgs[1].At(b.Min.X+x, b.Min.Y+y)) {
				different++
			}
		}
	}
	fmt.Fprintf(stdout, "comparepng: %.2f%% of the pixels are different\n", 100*float64(different)/float64(all))
	if 100*different > maxPercent*all {
		return 1
	}
	return 0
}

// readPNG decodes the PNG file at path.
func readPNG(path string) (image.Image, error) {
	f, err := os.Open(path) //nolint:gosec // The user of this test command names the file to read.
	if err != nil {
		return nil, err
	}
	defer f.Close()
	img, err := png.Decode(f)
	if err != nil {
		return nil, fmt.Errorf("%s is not a PNG file: %w", path, err)
	}
	return img, nil
}

// differ reports whether a channel of a and b differs by more than tolerance.
func differ(a, b color.Color) bool {
	x, y := color.NRGBAModel.Convert(a).(color.NRGBA), color.NRGBAModel.Convert(b).(color.NRGBA)
	far := func(p, q uint8) bool { return max(p, q)-min(p, q) > tolerance }
	return far(x.R, y.R) || far(x.G, y.G) || far(x.B, y.B)
}
