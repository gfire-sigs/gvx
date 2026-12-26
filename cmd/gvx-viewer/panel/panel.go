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

package panel

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"math"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"

	"z.gfire.dev/gvx/cmd/gvx-viewer/ctrl"
)

// config holds the settings from the command line.
type config struct {
	control string  // the control socket of the sandbox
	at      Rect    // the place of the window on the desktop, see Place
	scale   float64 // pixels for each device-independent pixel on the monitor of at
}

// Args returns the arguments of Main for a panel at the place at on the desktop. scale is the
// number of pixels for each device-independent pixel there.
func Args(control string, at Rect, scale float64) []string {
	var numbers []string
	for _, v := range []float64{at.X, at.Y, at.W, at.H} {
		numbers = append(numbers, strconv.FormatFloat(v, 'f', -1, 64))
	}
	return []string{"-control", control, "-scale", strconv.FormatFloat(scale, 'f', -1, 64), "-at", strings.Join(numbers, ",")}
}

// Main runs the control panel with the command line arguments args and returns the exit
// code. The panel is a page in a browser. It ends when its window closes and when stdin
// ends. Each error goes to stderr in one line that starts with "gvx-viewer: panel: ".
func Main(args []string, stdin io.Reader, stderr io.Writer) int {
	// The viewer can end first, and stderr is then a broken pipe. A line of text must not
	// end the panel while it saves a recording.
	signal.Ignore(syscall.SIGPIPE)
	cfg, err := parseFlags(args, stderr)
	if errors.Is(err, flag.ErrHelp) {
		return 0
	}
	code := 2
	if err == nil {
		code, err = 1, open(cfg, stdin)
	}
	if err != nil {
		fmt.Fprintf(stderr, "gvx-viewer: panel: %v\n", err)
		return code
	}
	return 0
}

// parseFlags parses the command line arguments args. For -h, it writes the usage to
// stderr and returns flag.ErrHelp.
func parseFlags(args []string, stderr io.Writer) (config, error) {
	var c config
	fs := flag.NewFlagSet("panel", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	fs.StringVar(&c.control, "control", "", "control socket PATH of the sandbox; the token is in PATH.token")
	fs.Float64Var(&c.scale, "scale", 1, "pixels for each device-independent pixel")
	fs.Func("at", "place of the window on the desktop and size of its page, X,Y,W,H", func(s string) (err error) {
		c.at, err = parseRect(s)
		return err
	})
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			fmt.Fprintln(stderr, "usage: gvx-viewer panel -control PATH -at X,Y,W,H [-scale S]")
			fs.SetOutput(stderr)
			fs.PrintDefaults()
		}
		return config{}, err
	}
	switch {
	case fs.NArg() > 0:
		return config{}, fmt.Errorf("unexpected argument %q", fs.Arg(0))
	case c.control == "":
		return config{}, errors.New("the flag -control is required")
	case c.at == Rect{}:
		return config{}, errors.New("the flag -at is required")
	case !(c.scale > 0 && c.scale < 100):
		return config{}, errors.New("the flag -scale must be above 0 and below 100")
	}
	return c, nil
}

// parseRect returns the rectangle in s, which is X,Y,W,H. W and H are at least 1.
func parseRect(s string) (Rect, error) {
	var v [4]float64
	parts := strings.Split(s, ",")
	if len(parts) != len(v) {
		return Rect{}, errors.New("want X,Y,W,H")
	}
	for i, p := range parts {
		n, err := strconv.ParseFloat(p, 64)
		if err != nil || math.IsNaN(n) || math.Abs(n) > math.MaxInt32 {
			return Rect{}, fmt.Errorf("%q is not a number", p)
		}
		v[i] = n
	}
	if v[2] < 1 || v[3] < 1 {
		return Rect{}, errors.New("the size must be at least 1")
	}
	return Rect{X: v[0], Y: v[1], W: v[2], H: v[3]}, nil
}

// open shows the page of the panel and returns after its end.
func open(cfg config, stdin io.Reader) error {
	pictures, err := picturesFolder()
	if err != nil {
		return fmt.Errorf("find the folder for the pictures: %w", err)
	}
	files := filepath.Join(pictures, "gvx")
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return err
	}
	s := newSite(cfg.at, mover(cfg.at, cfg.scale, os.Getppid())) // the viewer starts the panel
	r := Start(Dialer(cfg.control), files, s.changed)
	s.use(r)
	return serve(s, l, stdin, func(address string) (func(), error) { return showPage(files, address) })
}

// serve runs s until the end of its page or of stdin. It returns after the work of the runner.
// The error is that of s or that of the work. Without a page, there is no work.
func serve(s *site, l net.Listener, stdin io.Reader, show func(address string) (func(), error)) error {
	go closeAtEnd(s.r, stdin)
	err := s.run(l, show)
	return errors.Join(err, s.r.Finish())
}

// showPage shows the page at address in a browser. files is the folder for the pictures. clean
// removes the file that opens the page.
func showPage(files, address string) (clean func(), err error) {
	dir := files // a browser of Linux in a snap can read no hidden folder and no temporary folder
	if runtime.GOOS != "linux" {
		cache, err := os.UserCacheDir()
		if err != nil {
			return nil, err
		}
		dir = filepath.Join(cache, "gvx-viewer")
	}
	name, err := writeStart(dir, address)
	if err != nil {
		return nil, fmt.Errorf("write the start page: %w", err)
	}
	clean = func() { os.Remove(name) }
	if err := startFirst(commands(installed(), defaultBrowser(), name)); err != nil {
		clean()
		return nil, err
	}
	return clean, nil
}

// closeAtEnd closes r at the end of stdin, which the viewer holds open.
func closeAtEnd(r *Runner, stdin io.Reader) {
	io.Copy(io.Discard, stdin)
	r.Close()
}

// Dialer returns the function that connects a Runner to the control socket at path.
func Dialer(path string) func(capabilities ...string) (Conn, error) {
	return func(capabilities ...string) (Conn, error) {
		c, err := ctrl.Dial(path, capabilities...)
		if err != nil {
			return nil, err
		}
		return c, nil
	}
}
