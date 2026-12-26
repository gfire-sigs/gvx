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

// Command pointer proves the way of an input from a position of the viewer window
// to a point of Android.
//
// Usage: pointer -connect HOST:PORT -control PATH -device mouse|touch -rotation N -x X -y Y
//
// The command finds the position of the point X, Y of Android in a window with a
// black border. It converts this position with the type screen.View, as gvx-viewer
// does. It presses there for 3 seconds with the pointer of RFB or with a touch of
// the control socket. The pointer display of Android must be on. During the press,
// the command finds the two lines of that display in a screenshot.
//
// The exit code is 0 when the lines cross within 2 pixels of the point. It is 1
// for another point and for an error, and it is 2 for wrong arguments. The RFB
// connection and the screenshot must end within 60 seconds after the start.
package main

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"image"
	"image/color"
	"image/png"
	"io"
	"net"
	"os"
	"slices"
	"time"

	"z.gfire.dev/gvx/cmd/gvx-viewer/ctrl"
	"z.gfire.dev/gvx/cmd/gvx-viewer/rfb"
	"z.gfire.dev/gvx/cmd/gvx-viewer/screen"
)

const (
	// timeout is the deadline of the RFB connection and of the screenshot.
	timeout = 60 * time.Second
	// hold is the time of the press.
	hold = 3 * time.Second
	// settle is the wait between the press and the screenshot.
	settle = time.Second
	// busyLimit is the longest time that the command starts a touch again while
	// the guest has not opened the touch screen.
	busyLimit = 10 * time.Second
	// tolerance is the largest distance on each axis between the lines and the point.
	tolerance = 2
)

// The window: 1600 x 1400 pixels, with 1.25 pixels for each DIP. A frame of
// Android then has a scale that is not 1 and a border, in each rotation.
const (
	windowW, windowH = 1600, 1400
	windowScale      = 1.25
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

// options holds the arguments.
type options struct {
	addr, control, device string
	rotation, x, y        int
}

// run presses at the point that args names and returns the exit code.
func run(args []string, stdout, stderr io.Writer) int {
	var o options
	flags := flag.NewFlagSet("pointer", flag.ContinueOnError)
	flags.SetOutput(stderr)
	flags.StringVar(&o.addr, "connect", "", "the `address` of the RFB server")
	flags.StringVar(&o.control, "control", "", "the control `socket` of the sandbox")
	flags.StringVar(&o.device, "device", "", "mouse or touch")
	flags.IntVar(&o.rotation, "rotation", 0, "the rotation of Android, from 0 to 3")
	flags.IntVar(&o.x, "x", 0, "the point of Android")
	flags.IntVar(&o.y, "y", 0, "the point of Android")
	err := flags.Parse(args)
	if err != nil || flags.NArg() != 0 || o.addr == "" || o.control == "" || (o.device != "mouse" && o.device != "touch") || o.rotation < 0 || o.rotation > 3 {
		fmt.Fprintln(stderr, "usage: pointer -connect HOST:PORT -control PATH -device mouse|touch -rotation N -x X -y Y")
		return 2
	}
	if err := press(o, stdout); err != nil {
		fmt.Fprintf(stderr, "pointer: %s with the rotation %d: %v\n", o.device, o.rotation, err)
		return 1
	}
	return 0
}

// press holds the contact, takes a screenshot, and compares the lines with the point.
func press(o options, stdout io.Writer) error {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	nc, err := (&net.Dialer{}).DialContext(ctx, "tcp", o.addr)
	if err != nil {
		return err
	}
	defer nc.Close()
	deadline, _ := ctx.Deadline()
	if err := nc.SetDeadline(deadline); err != nil {
		return err
	}
	conn, err := rfb.Handshake(nc)
	if err != nil {
		return err
	}
	fw, fh := conn.Size()
	v := screen.View{FrameW: fw, FrameH: fh, WindowW: windowW, WindowH: windowH, Scale: windowScale, Rotation: o.rotation}
	x, y := position(v, o.x, o.y)

	down, up := mouse(conn, v, x, y)
	if o.device == "touch" {
		c, err := ctrl.Dial(o.control, ctrl.CapTouch)
		if err != nil {
			return err
		}
		defer c.Close()
		down, up = touch(c, v, x, y)
	}
	if err := down(); err != nil {
		return err
	}
	start := time.Now()
	time.Sleep(settle)
	img, err := screenshot(ctx, o.control)
	time.Sleep(time.Until(start.Add(hold)))
	if err := errors.Join(err, up()); err != nil {
		return err
	}
	gx, gy, ok := lines(img)
	if !ok {
		return errors.New("the screenshot does not show the two lines of the pointer display")
	}
	fmt.Fprintf(stdout, "pointer: %s with the rotation %d: the window position %.1f, %.1f gave the point %d, %d, want %d, %d\n", o.device, o.rotation, x, y, gx, gy, o.x, o.y)
	if max(gx-o.x, o.x-gx, gy-o.y, o.y-gy) > tolerance {
		return errors.New("the point is wrong")
	}
	return nil
}

// mouse returns the press and the release of the left button at a window position.
func mouse(conn *rfb.Conn, v screen.View, x, y float64) (down, up func() error) {
	fx, fy := v.Frame(x, y)
	down = func() error {
		if err := conn.SendPointer(0, fx, fy); err != nil {
			return err
		}
		time.Sleep(200 * time.Millisecond)
		return conn.SendPointer(1, fx, fy)
	}
	up = func() error {
		defer time.Sleep(300 * time.Millisecond) // the server reads the release before the close
		return conn.SendPointer(0, fx, fy)
	}
	return down, up
}

// touch returns the start and the end of a touch at a window position. The start
// tries again while the guest has not opened the touch screen.
func touch(c *ctrl.Client, v screen.View, x, y float64) (down, up func() error) {
	tx, ty := v.Touch(x, y, ctrl.MaxCoordinate)
	down = func() error {
		for end := time.Now().Add(busyLimit); ; time.Sleep(200 * time.Millisecond) {
			err := c.Touch([]ctrl.Contact{{ID: 1, X: tx, Y: ty}})
			if e, ok := errors.AsType[*ctrl.Error](err); !ok || e.Code != ctrl.CodeBusy || time.Now().After(end) {
				return err
			}
		}
	}
	return down, func() error { return c.Touch(nil) }
}

// position returns the position of the middle of the pixel lx, ly of the picture in
// the window of v, in DIP.
func position(v screen.View, lx, ly int) (x, y float64) {
	scale, dx, dy := screen.Fit(v.FrameW, v.FrameH, v.WindowW, v.WindowH, v.Rotation)
	return (dx + (float64(lx)+0.5)*scale) / v.Scale, (dy + (float64(ly)+0.5)*scale) / v.Scale
}

// screenshot returns the screen of Android.
func screenshot(ctx context.Context, control string) (image.Image, error) {
	c, err := ctrl.Dial(control, ctrl.CapExec)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	var out bytes.Buffer
	res, err := c.Exec(ctx, ctrl.ExecRequest{Argv: []string{"/system/bin/screencap", "-p"}, Stdout: &out})
	if err != nil {
		return nil, err
	}
	if res.ExitCode != 0 {
		return nil, fmt.Errorf("screencap ended with the exit code %d: %q", res.ExitCode, res.Stderr)
	}
	return png.Decode(&out)
}

// lines returns the column and the row of the two lines of the pointer display. A
// line is a column or a row whose pixels are mostly blue. It reports false when one
// line is absent.
func lines(img image.Image) (x, y int, ok bool) {
	w, h := img.Bounds().Dx(), img.Bounds().Dy()
	columns, rows := make([]int, w), make([]int, h) // the blue pixels of each
	for py := range h {
		for px := range w {
			if blue(img.At(px, py)) {
				columns[px]++
				rows[py]++
			}
		}
	}
	x, y = slices.Index(columns, slices.Max(columns)), slices.Index(rows, slices.Max(rows))
	return x, y, 2*columns[x] > h && 2*rows[y] > w
}

// blue reports whether c is the colour of the lines, which is 0, 0, 192.
func blue(c color.Color) bool {
	p := color.NRGBAModel.Convert(c).(color.NRGBA)
	return p.R < 32 && p.G < 32 && p.B > 160 && p.B < 224
}
