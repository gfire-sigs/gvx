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

// Command checkpng compares one pixel of a PNG file with an expected colour.
//
// Usage: checkpng FILE X Y RRGGBB TOLERANCE
//
// The command prints the pixel. It exits with 0 when each channel differs from
// the colour by at most TOLERANCE. It exits with 1 when a channel differs more,
// or when the point is outside the image. It exits with 2 for wrong arguments
// and for a file that is not a PNG file.
package main

import (
	"encoding/hex"
	"fmt"
	"image"
	"image/color"
	"image/png"
	"io"
	"os"
	"strconv"
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

// run compares the pixel named by args and returns the exit code.
func run(args []string, stdout, stderr io.Writer) int {
	if len(args) != 5 {
		fmt.Fprintln(stderr, "usage: checkpng FILE X Y RRGGBB TOLERANCE")
		return 2
	}
	p, want, tol, err := parseArgs(args[1], args[2], args[3], args[4])
	if err != nil {
		fmt.Fprintf(stderr, "checkpng: %v\n", err)
		return 2
	}
	img, err := readPNG(args[0])
	if err != nil {
		fmt.Fprintf(stderr, "checkpng: %v\n", err)
		return 2
	}
	if !p.In(img.Bounds()) {
		fmt.Fprintf(stdout, "checkpng: (%d, %d) is outside the image %v\n", p.X, p.Y, img.Bounds())
		return 1
	}
	got := color.NRGBAModel.Convert(img.At(p.X, p.Y)).(color.NRGBA)
	fmt.Fprintf(stdout, "checkpng: (%d, %d) is %02x%02x%02x\n", p.X, p.Y, got.R, got.G, got.B)
	if d := largestDiff(got, want); d > tol {
		fmt.Fprintf(stdout, "checkpng: the largest difference is %d, the tolerance is %d\n", d, tol)
		return 1
	}
	return 0
}

// parseArgs returns the point, the colour, and the tolerance from the text of
// the arguments. The colour has six hexadecimal digits, and the tolerance is
// from 0 to 255.
func parseArgs(x, y, rgb, tol string) (image.Point, color.NRGBA, int, error) {
	px, err := strconv.Atoi(x)
	if err != nil {
		return image.Point{}, color.NRGBA{}, 0, fmt.Errorf("the X position %q is not a number", x)
	}
	py, err := strconv.Atoi(y)
	if err != nil {
		return image.Point{}, color.NRGBA{}, 0, fmt.Errorf("the Y position %q is not a number", y)
	}
	b, err := hex.DecodeString(rgb)
	if err != nil || len(b) != 3 {
		return image.Point{}, color.NRGBA{}, 0, fmt.Errorf("the colour %q is not six hexadecimal digits", rgb)
	}
	t, err := strconv.Atoi(tol)
	if err != nil || t < 0 || t > 255 {
		return image.Point{}, color.NRGBA{}, 0, fmt.Errorf("the tolerance %q is not a number from 0 to 255", tol)
	}
	return image.Pt(px, py), color.NRGBA{R: b[0], G: b[1], B: b[2], A: 255}, t, nil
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

// largestDiff returns the largest difference of the red, green, and blue channels.
func largestDiff(a, b color.NRGBA) int {
	return max(absDiff(a.R, b.R), absDiff(a.G, b.G), absDiff(a.B, b.B))
}

// absDiff returns the distance between two channel values.
func absDiff(a, b uint8) int {
	if a > b {
		return int(a - b)
	}
	return int(b - a)
}
