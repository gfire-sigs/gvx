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
	"bufio"
	"cmp"
	"context"
	_ "embed" // for the device states
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

const (
	// screenPort and adbPort are the ports of the screen server and of adb in Android.
	screenPort = 5900
	adbPort    = 5555
	// poll is the time between two looks at a sandbox that starts or ends.
	poll = 100 * time.Millisecond
	// dialLimit is the longest time of a connection to a control socket.
	dialLimit = time.Second
	// grace is the time that Android has for its end, first by itself and then after the signal of rungvx.
	grace = 20 * time.Second
	// endLimit is the longest time until the process of a stopped sandbox is gone.
	endLimit = 30 * time.Second
	// fileLimit is the longest time until that process gives its files free.
	fileLimit = 10 * time.Second
	// maxLog is the part of the log that a look reads.
	maxLog = 1 << 20
)

// foldStates is the file with the device states for an Android that folds. Android starts in the state with the
// lowest number.
//
//go:embed foldable.xml
var foldStates []byte

const (
	// foldSuffix ends the name of the copy of foldStates for a device.
	foldSuffix = ".fold.xml"
	// guestStates is the place of the file in Android.
	guestStates = "/data/system/devicestate/device_state_configuration.xml"
)

// The states of a device that has no address.
var (
	errOff    = errors.New("does not run")
	errStarts = errors.New("still starts")
)

// errLocked is the error of a definition whose lock another program has.
var errLocked = errors.New("another program has the lock")

// Host starts and stops the sandboxes of the devices with the program rungvx.
type Host struct {
	Store
	Rungvx string        // the path of rungvx
	Grace  time.Duration // the time that Android has to end itself, or 0 for the usual time
}

// Address is where a device that runs can be reached.
type Address struct {
	Control string // the path of the control socket
	Screen  string // the address of the screen server
	ADB     string // the address for adb, or empty

	Bluetooth string // the path of the control socket of the device with the radio, or empty
}

// FindRungvx returns the path of rungvx: the environment variable GVX_RUNGVX, the folder of this
// program, or the search path.
func FindRungvx() (string, error) {
	if path := os.Getenv("GVX_RUNGVX"); path != "" {
		return path, nil
	}
	name := "rungvx"
	if runtime.GOOS == "windows" {
		name += ".exe"
	}
	if self, err := os.Executable(); err == nil {
		path := filepath.Join(filepath.Dir(self), name)
		if fi, err := os.Stat(path); err == nil && fi.Mode().IsRegular() {
			return path, nil
		}
	}
	path, err := exec.LookPath(name)
	if err != nil {
		return "", errors.New("rungvx is not beside gvx-viewer and not in the search path; GVX_RUNGVX can name it")
	}
	return path, nil
}

// Socket returns the path of the control socket of a device.
func (s Store) Socket(name string) string { return s.file(name, ".sock") }

// Log returns the path of the log of a device.
func (s Store) Log(name string) string { return s.file(name, ".log") }

// volume returns the name of the volume with the data of the device d. The sandbox has the same name.
func (d Device) volume(name string) string { return "android-" + name + "-" + d.ID }

// arguments returns the arguments of rungvx that start the device.
func (s Store) arguments(name string, d Device) []string {
	args := append([]string{"run", "--name", d.volume(name), "-S", s.Socket(name)}, d.cache()...)
	args = append(args, "-android-devices", "-v", d.volume(name)+":/data")
	if d.Fold {
		args = append(args, "-v", s.file(name, foldSuffix)+":"+guestStates+":ro")
	}
	args = append(args, "-p", free(screenPort))
	if d.ADB {
		args = append(args, "-p", free(adbPort))
	}
	if d.Memory != "" {
		args = append(args, "-m", d.Memory)
	}
	if d.CPUs != 0 {
		args = append(args, "--cpus", strconv.Itoa(d.CPUs))
	}
	if d.GPU {
		args = append(args, "-gpu", "virgl")
	}
	boot := []string{d.Image, "androidboot.use_memfd=true", "androidboot.use_redroid_stream=1", "androidboot.use_redroid_vnc=1"}
	if d.GPU {
		boot = append(boot, "androidboot.redroid_gpu_mode=host", "androidboot.redroid_gpu_node=/dev/dri/renderD128")
	}
	if d.Width != 0 {
		boot = append(boot, fmt.Sprintf("androidboot.redroid_width=%d", d.Width),
			fmt.Sprintf("androidboot.redroid_height=%d", d.Height), fmt.Sprintf("androidboot.redroid_dpi=%d", d.Density))
	}
	return append(args, boot...)
}

// cache returns the arguments that name the folder for the image and the data.
func (d Device) cache() []string {
	if d.CacheDir == "" {
		return nil
	}
	return []string{"-cache-dir", d.CacheDir}
}

// free returns the rule that publishes a port of the guest on a free port of this computer. Only programs
// of this computer can connect.
func free(port int) string { return "127.0.0.1::" + strconv.Itoa(port) }

// Running reports whether the sandbox of a device runs.
func (s Store) Running(name string) bool {
	c, err := net.DialTimeout("unix", s.Socket(name), dialLimit)
	if err != nil {
		return false
	}
	c.Close()
	return true
}

// published is the line that rungvx prints for a published port, before the guest starts.
var published = regexp.MustCompile(`^rungvx: publishing (127\.0\.0\.1:[0-9]+) -> ([0-9]+)/tcp$`)

// Find returns the address of the device d with the name name. The error is errOff or errStarts for a device
// that has none.
func (s Store) Find(name string, d Device) (Address, error) {
	if !s.Running(name) {
		return Address{}, fmt.Errorf("the device %s %w", name, errOff)
	}
	ports, err := s.ports(name)
	if err != nil {
		return Address{}, err
	}
	if ports[screenPort] == "" {
		return Address{}, fmt.Errorf("the device %s %w", name, errStarts)
	}
	at := Address{Control: s.Socket(name), Screen: ports[screenPort]}
	if d.ADB { // else the line comes from the guest
		at.ADB = ports[adbPort]
	}
	if d.Bluetooth != "" {
		at.Bluetooth = s.Socket(d.Bluetooth)
	}
	return at, nil
}

// runs reports whether the run of the device with the address at goes on. Each run has another port.
func (s Store) runs(name string, at Address) bool {
	now, err := s.Find(name, Device{})
	if err != nil {
		return !errors.Is(err, errOff) && !errors.Is(err, errStarts)
	}
	return now.Screen == at.Screen
}

// idle returns an error when the device runs or starts.
func (s Store) idle(name string) error {
	_, err := s.Find(name, Device{})
	switch {
	case errors.Is(err, errOff):
		return nil
	case errors.Is(err, errStarts):
		return err
	}
	return fmt.Errorf("the device %s runs already; the command device stop ends it", name)
}

// lock keeps other programs from a start and a removal of the device until unlock. A device that starts has no
// control socket at first. The end of this program also ends the lock.
func (s Store) lock(name string) (unlock func(), err error) {
	if err := checkName(name); err != nil {
		return nil, err
	}
	f, err := openLocked(s.file(name, definition))
	if errors.Is(err, errLocked) {
		return nil, fmt.Errorf("the device %s %w, or another program removes it", name, errStarts)
	}
	if err != nil {
		return nil, noDevice(name, err)
	}
	return func() { _ = f.Close() }, nil
}

// ports reads the published ports from the log. The guest can also write to the log, but only after
// these lines. So the first line for a port counts.
func (s Store) ports(name string) (map[int]string, error) {
	f, err := os.Open(s.Log(name))
	if err != nil {
		return nil, err
	}
	defer f.Close()
	found := make(map[int]string)
	lines := bufio.NewScanner(io.LimitReader(f, maxLog))
	for lines.Scan() {
		m := published.FindStringSubmatch(lines.Text())
		if m == nil {
			continue
		}
		if port, err := strconv.Atoi(m[2]); err == nil && found[port] == "" {
			found[port] = m[1]
		}
	}
	if len(found) == 0 {
		return nil, lines.Err()
	}
	return found, nil // the guest can write a line that is too long
}

// Start starts the sandbox of a device and waits until rungvx has its control socket and its ports. It
// copies the text of rungvx to out in this time, because the first start downloads the image. The
// sandbox stays after the end of this program. The end of ctx before the return ends the sandbox.
func (h Host) Start(ctx context.Context, name string, out io.Writer) (Address, error) {
	unlock, err := h.lock(name)
	if err != nil {
		return Address{}, err
	}
	defer unlock()
	d, err := h.Load(name)
	if err != nil {
		return Address{}, err
	}
	if err := h.idle(name); err != nil {
		return Address{}, err
	}
	cmd, err := h.launch(name, d)
	if err != nil {
		return Address{}, err
	}
	ended := make(chan error, 1)
	go func() { ended <- cmd.Wait() }()
	shown := &tail{path: h.Log(name), out: out}
	next := time.NewTicker(poll)
	defer next.Stop()
	for {
		select {
		case <-ctx.Done():
			err := cmd.Process.Kill()
			<-ended
			return Address{}, errors.Join(context.Cause(ctx), err)
		case err := <-ended:
			shown.copy()
			if err == nil {
				err = errors.New("exit status 0")
			}
			return Address{}, fmt.Errorf("rungvx ended before the device started: %w", err)
		case <-next.C:
		}
		shown.copy()
		if at, ok := h.started(name, d); ok {
			return at, nil
		}
	}
}

// launch writes the files that the sandbox of a device needs and starts rungvx.
func (h Host) launch(name string, d Device) (*exec.Cmd, error) {
	if d.Fold {
		// Android does not read the file as root, and a strict umask must not change its mode.
		path := h.file(name, foldSuffix)
		if err := errors.Join(os.WriteFile(path, foldStates, 0o644), os.Chmod(path, 0o644)); err != nil {
			return nil, err
		}
	}
	log, err := os.OpenFile(h.Log(name), os.O_RDWR|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return nil, err
	}
	cmd := exec.Command(h.Rungvx, h.arguments(name, d)...)
	cmd.Stderr = log
	cmd.SysProcAttr = OwnSession()
	err = cmd.Start()
	_ = log.Close() // only rungvx writes to the log
	if err != nil {
		return nil, fmt.Errorf("start rungvx: %w", err)
	}
	return cmd, nil
}

// started returns the address of a device after rungvx has published all its ports.
func (h Host) started(name string, d Device) (Address, bool) {
	if ports, _ := h.ports(name); ports[screenPort] == "" {
		return Address{}, false // rungvx accepts no connection yet, and each one would stay in its queue
	}
	at, err := h.Find(name, d)
	return at, err == nil && (!d.ADB || at.ADB != "")
}

// tail copies the new text of a file.
type tail struct {
	path string
	out  io.Writer
	at   int64
}

// copy writes the text since the last call, without its control characters. A character that is not complete
// waits for the next call.
func (t *tail) copy() {
	f, err := os.Open(t.path)
	if err != nil {
		return
	}
	defer f.Close()
	text, _ := io.ReadAll(io.NewSectionReader(f, t.at, maxLog)) // a failure has no effect on the device
	for i := len(text) - 1; i >= max(0, len(text)-utf8.UTFMax); i-- {
		if utf8.RuneStart(text[i]) {
			if !utf8.FullRune(text[i:]) {
				text = text[:i]
			}
			break
		}
	}
	t.at += int64(len(text))
	_, _ = io.WriteString(t.out, plain(string(text)))
}

// plain returns text without its control characters, except the ones for lines and columns. The guest can
// write to the log, and a terminal obeys control characters.
func plain(text string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) && !strings.ContainsRune("\n\r\t", r) {
			return -1
		}
		return r
	}, text)
}

// Stop ends a device and waits until its data is free. Android first ends itself, so that its data is
// complete. When Android cannot do this, rungvx ends it. A device also stops when its definition became
// wrong, but then the place of its data is not known.
func (h Host) Stop(ctx context.Context, name string) error {
	if err := checkName(name); err != nil {
		return err
	}
	d, wrong := h.Load(name)
	at, err := h.Find(name, d)
	switch {
	case errors.Is(err, errOff) && wrong != nil:
		return wrong
	case errors.Is(err, errOff), errors.Is(err, errStarts):
		return err
	}
	return h.end(ctx, name, d, at)
}

// end ends the run of the device d with the address at and waits until its data is free. It has no effect on a
// later run.
func (h Host) end(ctx context.Context, name string, d Device, at Address) error {
	ended := func() bool { return !h.runs(name, at) }
	soft, cancel := context.WithTimeout(ctx, cmp.Or(h.Grace, grace))
	defer cancel()
	if _, err := h.command(soft, "exec", "-S", h.Socket(name), "setprop", "sys.powerctl", "shutdown"); err == nil {
		_ = until(soft, ended)
	}
	if !ended() {
		if _, err := h.command(ctx, "stop", "-S", h.Socket(name), "-t", grace.String()); err != nil && !ended() {
			return err
		}
	}
	last, cancel := context.WithTimeoutCause(ctx, endLimit, fmt.Errorf("the device %s still runs after %v", name, endLimit))
	defer cancel()
	return until(last, func() bool { return ended() && (h.Running(name) || !h.holds(last, name, d)) })
}

// until waits until done is true. It returns the reason when ctx ends before.
func until(ctx context.Context, done func() bool) error {
	next := time.NewTicker(poll)
	defer next.Stop()
	for !done() {
		select {
		case <-ctx.Done():
			return context.Cause(ctx)
		case <-next.C:
		}
	}
	return nil
}

// holds reports whether a program uses the volume of the device d. rungvx closes its control socket before
// it completes the data. A volume that gives an error does not exist. After the end of ctx, the answer is not
// known, and holds then returns true.
func (h Host) holds(ctx context.Context, name string, d Device) bool {
	out, err := h.command(ctx, append(append([]string{"volume", "inspect", "-f", "{{.InUse}}"}, d.cache()...), d.volume(name))...)
	return err == nil && out == "true" || ctx.Err() != nil
}

// Delete removes a device that does not run, with its data.
func (h Host) Delete(ctx context.Context, name string) error {
	unlock, err := h.lock(name)
	if err != nil {
		return err
	}
	defer unlock()
	d, err := h.Load(name)
	if err != nil {
		return err
	}
	if err := h.idle(name); err != nil {
		return err
	}
	for _, path := range []string{h.Socket(name), h.Socket(name) + ".token", h.file(name, foldSuffix), h.Log(name)} {
		if err := remove(ctx, path); err != nil {
			return err
		}
	}
	if _, err := h.command(ctx, append(append([]string{"volume", "rm", "-f"}, d.cache()...), d.volume(name))...); err != nil {
		return err
	}
	return remove(ctx, h.file(name, definition)) // the last file, so a failure before it keeps the device
}

// remove removes a file, if it exists. On Windows, this is possible only after each program has closed it.
func remove(ctx context.Context, path string) (err error) {
	ctx, cancel := context.WithTimeout(ctx, fileLimit)
	defer cancel()
	_ = until(ctx, func() bool {
		err = os.Remove(path)
		return err == nil || errors.Is(err, os.ErrNotExist)
	})
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}

// command runs rungvx to its end and returns its text. An error has this text.
func (h Host) command(ctx context.Context, args ...string) (string, error) {
	cmd := exec.CommandContext(ctx, h.Rungvx, args...)
	cmd.SysProcAttr = OwnSession()
	out, err := cmd.CombinedOutput()
	text := strings.TrimSpace(plain(string(out)))
	if err != nil && text != "" {
		return "", fmt.Errorf("rungvx %s: %w: %s", args[0], err, text)
	}
	if err != nil {
		return "", fmt.Errorf("rungvx %s: %w", args[0], err)
	}
	return text, nil
}
