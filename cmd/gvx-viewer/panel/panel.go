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
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"

	"github.com/ironpark/ggui"
	"z.gfire.dev/gvx/cmd/gvx-viewer/ctrl"
)

// config holds the settings from the command line.
type config struct {
	control string // the control socket of the sandbox
	screen  string // the ID of the monitor; empty for the one that the system chooses
	at      Rect   // the place and the size of the window on the monitor
}

// Args returns the arguments of Main for a panel at the place at on the monitor screen.
func Args(control, screen string, at Rect) []string {
	var numbers []string
	for _, v := range []float64{at.X, at.Y, at.W, at.H} {
		numbers = append(numbers, strconv.FormatFloat(v, 'f', -1, 64))
	}
	return []string{"-control", control, "-screen", screen, "-at", strings.Join(numbers, ",")}
}

// Main runs the control panel with the command line arguments args and returns the exit
// code. The panel closes when its window closes and when stdin ends. Each error goes to
// stderr in one line that starts with "gvx-viewer: panel: ".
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
	fs.StringVar(&c.screen, "screen", "", "ID of the monitor for the window")
	fs.Func("at", "place and size of the window on the monitor, X,Y,W,H", func(s string) (err error) {
		c.at, err = parseRect(s)
		return err
	})
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			fmt.Fprintln(stderr, "usage: gvx-viewer panel -control PATH -at X,Y,W,H [-screen ID]")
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

// open opens the window of the panel and returns after its end.
func open(cfg config, stdin io.Reader) error {
	pictures, err := picturesFolder()
	if err != nil {
		return fmt.Errorf("find the folder for the pictures: %w", err)
	}
	w := newWindow()
	app := ggui.NewApp(appConfig(cfg), func(ggui.Build) ggui.Widget { return w.build() })
	w.connect(app.MainWindow(), func(changed func()) *Runner {
		return Start(Dialer(cfg.control), filepath.Join(pictures, "gvx"), changed)
	})
	return serve(w.r, stdin, app.Run, app.Quit)
}

// appConfig returns the settings of the window. The window takes no focus at the start, so
// the keys still go to the viewer.
func appConfig(cfg config) ggui.AppConfig {
	return ggui.AppConfig{
		ID:        "dev.gfire.z.gvx.panel",
		Title:     "Android controls",
		Width:     int(cfg.at.W),
		Height:    int(cfg.at.H),
		Position:  &ggui.Point{X: cfg.at.X, Y: cfg.at.Y},
		Screen:    cfg.screen,
		Unfocused: true,
	}
}

// serve runs the window of r with run. It closes r at the end of stdin, and it ends run with
// quit when the window must close. It returns after the work of r, with the error of run and
// the failures of that work.
func serve(r *Runner, stdin io.Reader, run func() error, quit func()) error {
	go closeAtEnd(r, stdin)
	ended := make(chan struct{})
	go func() {
		select {
		case <-r.Done():
			quit()
		case <-ended:
		}
	}()
	err := run()
	close(ended)
	switch failed := r.Finish(); {
	case err == nil:
		return failed
	case failed != nil:
		return fmt.Errorf("%w; %w", err, failed)
	}
	return err
}

// closeAtEnd closes r at the end of stdin, which the viewer holds open.
func closeAtEnd(r *Runner, stdin io.Reader) {
	io.Copy(io.Discard, stdin)
	r.End()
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
