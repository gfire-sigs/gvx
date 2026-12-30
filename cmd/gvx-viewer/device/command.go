// Copyright 2026 The gVisor Authors.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//	http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package device

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"text/tabwriter"

	"z.gfire.dev/gvx/cmd/gvx-viewer/android"
)

const usage = `usage:
  gvx-viewer device create NAME [flags]   save a new device
  gvx-viewer device list                  show the devices
  gvx-viewer device start NAME [flags]    start a device and open its window
  gvx-viewer device show NAME             open a window for a device that runs
  gvx-viewer device stop NAME             stop a device
  gvx-viewer device delete NAME           remove a device and its data
The flag -h after a command shows its flags.
`

// errUse is an error of the command line.
var errUse = errors.New("wrong use")

// View shows the window of a device until the window closes or ctx ends. It returns an exit code.
type View func(ctx context.Context, name string, d Device, at Address) int

// command is a command of Main. It returns the exit code of the program.
type command struct {
	host   Host
	stdout io.Writer
	stderr io.Writer
	view   View
}

// Main runs the command of the arguments args and returns the exit code of the program: 2 for a wrong
// command line and 1 for another failure.
func Main(ctx context.Context, args []string, stdout, stderr io.Writer, view View) int {
	c := command{stdout: stdout, stderr: stderr, view: view}
	code, err := c.run(ctx, args)
	if err == nil || errors.Is(err, flag.ErrHelp) {
		return code
	}
	fmt.Fprintf(stderr, "gvx-viewer: %v\n", err)
	if errors.Is(err, errUse) {
		return 2
	}
	return 1
}

// run runs one command. The code is the exit code of a command without an error.
func (c *command) run(ctx context.Context, args []string) (code int, err error) {
	commands := map[string]func(context.Context, *flag.FlagSet, []string) (int, error){
		"create": c.create, "list": c.list, "start": c.start, "show": c.show, "stop": c.stop, "delete": c.delete,
	}
	if len(args) == 0 || commands[args[0]] == nil {
		fmt.Fprint(c.stderr, usage)
		if len(args) > 0 && slices.Contains([]string{"-h", "-help", "--help", "help"}, args[0]) {
			return 0, flag.ErrHelp
		}
		return 0, fmt.Errorf("%w: the command is not known", errUse)
	}
	if c.host.Dir, err = Folder(); err != nil {
		return 0, err
	}
	fs := flag.NewFlagSet("gvx-viewer device "+args[0], flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	return commands[args[0]](ctx, fs, args[1:])
}

// parse reads the flags before and after one name. It writes the flags to stderr for -h.
func (c *command) parse(fs *flag.FlagSet, args []string) (name string, err error) {
	for {
		err := fs.Parse(args)
		switch {
		case errors.Is(err, flag.ErrHelp):
			c.help(fs, " NAME [flags]")
			return "", err
		case err != nil:
			return "", fmt.Errorf("%w: %w", errUse, err)
		case fs.NArg() == 0 && name == "":
			return "", fmt.Errorf("%w: the name of the device is missing", errUse)
		case fs.NArg() == 0:
			return name, nil
		case name != "":
			return "", fmt.Errorf("%w: unexpected argument %q", errUse, fs.Arg(0))
		}
		name, args = fs.Arg(0), fs.Args()[1:]
	}
}

// help writes the use of a command and its flags.
func (c *command) help(fs *flag.FlagSet, arguments string) {
	fmt.Fprintf(c.stderr, "usage: %s%s\n", fs.Name(), arguments)
	fs.SetOutput(c.stderr)
	fs.PrintDefaults()
}

// find reads the name of a command that needs rungvx.
func (c *command) find(fs *flag.FlagSet, args []string) (name string, err error) {
	if name, err = c.parse(fs, args); err != nil {
		return "", err
	}
	c.host.Rungvx, err = FindRungvx()
	return name, err
}

func (c *command) create(_ context.Context, fs *flag.FlagSet, args []string) (int, error) {
	d := Device{Image: DefaultImage, GPU: runtime.GOOS == "windows"}
	screen := "phone"
	fs.StringVar(&d.Image, "image", d.Image, "the image")
	fs.StringVar(&screen, "screen", screen, "the screen: "+strings.Join(screens(), ", ")+", or WIDTHxHEIGHT@DPI such as 1080x2400@420")
	fs.StringVar(&d.Memory, "memory", "", "the limit of the memory, such as 4g; the default is no limit")
	fs.IntVar(&d.CPUs, "cpus", 0, "the number of processors; the default is all")
	fs.BoolVar(&d.GPU, "gpu", d.GPU, "draw with the GPU of this computer; needs rungvx with its GPU worker")
	fs.BoolVar(&d.ADB, "adb", false, "let adb of this computer connect")
	fs.BoolVar(&d.Clipboard, "clipboard", false, "share the clipboard text of this computer with the device")
	fs.BoolVar(&d.Mute, "mute", false, "do not play the sound of the device")
	fs.StringVar(&d.Bluetooth, "bluetooth", "", "the name of another device; the two devices find each other with their simulated Bluetooth while the window of this one is open")
	fs.StringVar(&d.CacheDir, "cache-dir", "", "the folder for the image and the data; the default is the folder of rungvx")
	name, err := c.parse(fs, args)
	if err != nil {
		return 0, err
	}
	if d.Width, d.Height, d.Density, err = parseScreen(screen); err != nil {
		return 0, fmt.Errorf("%w: %w", errUse, err)
	}
	d.Fold = screen == foldable
	if d.CacheDir != "" { // a later command can run in another folder
		if d.CacheDir, err = filepath.Abs(d.CacheDir); err != nil {
			return 0, err
		}
	}
	if err := c.host.Create(name, d); err != nil {
		return 0, err
	}
	_, err = fmt.Fprintf(c.stdout, "The device %s is ready. Start it with: gvx-viewer device start %s\n", name, name)
	return 0, err
}

// foldable is the name of the screen of a device that folds.
const foldable = "foldable"

// screens returns the names of the screens for a new device.
func screens() []string {
	var all []string
	for _, p := range android.Profiles[1:] { // the first one is the screen of the image
		all = append(all, screenName(p))
	}
	return all
}

// screenName returns the name of a profile for the command line.
func screenName(p android.Profile) string {
	if p.Name == "Foldable open" {
		return foldable
	}
	return strings.ReplaceAll(strings.ToLower(p.Name), " ", "-")
}

var screenSize = regexp.MustCompile(`^([0-9]{1,5})x([0-9]{1,5})@([0-9]{1,5})$`)

// parseScreen returns the size and the density of a screen.
func parseScreen(text string) (width, height, density int, err error) {
	for _, p := range android.Profiles[1:] {
		if screenName(p) == text {
			width, height, density = p.Screen()
			return width, height, density, nil
		}
	}
	m := screenSize.FindStringSubmatch(text)
	if m == nil {
		return 0, 0, 0, fmt.Errorf("the screen %q is not %s, or WIDTHxHEIGHT@DPI", text, strings.Join(screens(), ", "))
	}
	var n [3]int
	for i := range n {
		n[i], _ = strconv.Atoi(m[i+1]) // at most 5 digits
	}
	return n[0], n[1], n[2], nil
}

func (c *command) list(_ context.Context, fs *flag.FlagSet, args []string) (int, error) {
	err := fs.Parse(args)
	if errors.Is(err, flag.ErrHelp) {
		c.help(fs, "")
		return 0, err
	}
	if err != nil || fs.NArg() > 0 {
		return 0, fmt.Errorf("%w: device list has no arguments", errUse)
	}
	all, err := c.host.Names()
	if err != nil {
		return 0, err
	}
	if len(all) == 0 {
		_, err := fmt.Fprintln(c.stdout, "There is no device. Save one with: gvx-viewer device create NAME")
		return 0, err
	}
	out := tabwriter.NewWriter(c.stdout, 0, 0, 3, ' ', 0)
	fmt.Fprintln(out, "NAME\tSTATE\tSCREEN\tMEMORY\tADB\tIMAGE")
	for _, name := range all {
		d, err := c.host.Load(name)
		if err != nil {
			fmt.Fprintf(out, "%s\tdamaged: %v\n", name, err)
			continue
		}
		at, err := c.host.Find(name, d)
		state := "runs"
		switch {
		case errors.Is(err, errOff):
			state = "stopped"
		case err != nil:
			state = "starts"
		}
		screen := "-"
		if d.Width != 0 {
			screen = fmt.Sprintf("%dx%d@%d", d.Width, d.Height, d.Density)
		}
		fmt.Fprintf(out, "%s\t%s\t%s\t%s\t%s\t%s\n", name, state, screen, or(d.Memory, "-"), or(at.ADB, "-"), d.Image)
	}
	return 0, out.Flush()
}

// or returns text, or other for an empty text.
func or(text, other string) string {
	if text == "" {
		return other
	}
	return text
}

func (c *command) start(ctx context.Context, fs *flag.FlagSet, args []string) (int, error) {
	keep := fs.Bool("keep", false, "let the device run after its window closes")
	window := fs.Bool("window", true, "open a window; without it, the device runs until device stop")
	name, err := c.find(fs, args)
	if err != nil {
		return 0, err
	}
	d, err := c.host.Load(name)
	if err != nil {
		return 0, err
	}
	at, err := c.host.Start(ctx, name, c.stderr)
	if err != nil {
		return 0, err
	}
	fmt.Fprintf(c.stdout, "The device %s runs.\n", name)
	if at.ADB != "" {
		fmt.Fprintf(c.stdout, "For adb: adb connect %s\n", at.ADB)
	}
	if !*window {
		return 0, nil
	}
	code := c.view(ctx, name, d, at)
	if *keep {
		return code, nil
	}
	fmt.Fprintf(c.stdout, "The device %s stops.\n", name)
	if err = c.host.Stop(context.WithoutCancel(ctx), name); errors.Is(err, errOff) {
		err = nil // another terminal stopped it
	}
	return code, err
}

func (c *command) show(ctx context.Context, fs *flag.FlagSet, args []string) (int, error) {
	name, err := c.parse(fs, args)
	if err != nil {
		return 0, err
	}
	d, err := c.host.Load(name)
	if err != nil {
		return 0, err
	}
	at, err := c.host.Find(name, d)
	if err != nil {
		return 0, err
	}
	return c.view(ctx, name, d, at), nil
}

func (c *command) stop(ctx context.Context, fs *flag.FlagSet, args []string) (int, error) {
	name, err := c.find(fs, args)
	if err != nil {
		return 0, err
	}
	return 0, c.host.Stop(ctx, name)
}

func (c *command) delete(ctx context.Context, fs *flag.FlagSet, args []string) (int, error) {
	name, err := c.find(fs, args)
	if err != nil {
		return 0, err
	}
	return 0, c.host.Delete(ctx, name)
}
