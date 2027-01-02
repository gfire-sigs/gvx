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
	"bytes"
	"context"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"z.gfire.dev/gvx/cmd/gvx-viewer/android"
)

// TestMain is the program rungvx when a test starts the test program with FAKE_RUNGVX set. The value is the
// folder for its notes and orders.
func TestMain(m *testing.M) {
	if dir := os.Getenv("FAKE_RUNGVX"); dir != "" {
		os.Exit(fakeRungvx(dir, os.Args[1:]))
	}
	os.Exit(m.Run())
}

// fakeRungvx notes its arguments in the file calls. As run, it writes the file text to its standard error,
// listens on the socket, and stays until stop or exec connects and writes a byte. It counts its connections in the
// file dials. With the file linger, it holds the volume for that time after its socket closed. With the file
// late, it holds its log for that time after the volume is free. With the file early, it waits for that time
// before it listens. The file removes has the time of the command volume rm. The file NAME.fails gives the failure of the
// command NAME, and with the file NAME.idle the command does nothing. With the file volume.slow, the command
// volume inspect makes the file asked and needs 2 seconds.
func fakeRungvx(dir string, args []string) int {
	call, _ := json.Marshal(args)
	f, err := os.OpenFile(filepath.Join(dir, "calls"), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return 9
	}
	fmt.Fprintf(f, "%s\n", call)
	f.Close()
	if text, err := os.ReadFile(filepath.Join(dir, args[0]+".fails")); err == nil {
		os.Stderr.Write(text)
		return 1
	}
	at := slices.Index(args, "-S")
	switch args[0] {
	case "run":
		pause(dir, "early")
		os.Remove(args[at+1])
		l, err := net.Listen("unix", args[at+1])
		if err != nil {
			return 8
		}
		defer l.Close()
		text, _ := os.ReadFile(filepath.Join(dir, "text"))
		os.Stderr.Write(text)
		stop := make(chan int)
		go func() {
			for {
				c, err := l.Accept()
				if err != nil {
					stop <- 7
					return
				}
				note(dir, "dials")
				go func() { // on Windows, a connection that closed can stay without its end
					if n, _ := c.Read(make([]byte, 1)); n == 1 {
						stop <- 0
					}
					c.Close()
				}()
			}
		}()
		held := "held." + strconv.Itoa(os.Getpid())
		note(dir, held)
		defer pause(dir, "late")
		defer os.Remove(filepath.Join(dir, held))
		code := <-stop
		l.Close()
		pause(dir, "linger")
		return code
	case "volume":
		if args[1] == "inspect" {
			if _, err := os.Stat(filepath.Join(dir, "volume.slow")); err == nil {
				note(dir, "asked")
				time.Sleep(2 * time.Second)
			}
			held, _ := filepath.Glob(filepath.Join(dir, "held.*"))
			fmt.Println(len(held) != 0)
		} else {
			pause(dir, "removes")
		}
	case "stop", "exec":
		if _, err := os.Stat(filepath.Join(dir, args[0]+".idle")); err == nil {
			return 0
		}
		c, err := net.Dial("unix", args[at+1])
		if err != nil {
			return 6
		}
		defer c.Close()
		c.Write([]byte{1})
		c.Read(make([]byte, 1)) // Windows can lose the byte when this side closes before run accepts
	}
	return 0
}

// pause waits for the time in a file of the fake, or not at all without the file.
func pause(dir, name string) {
	text, _ := os.ReadFile(filepath.Join(dir, name))
	d, _ := time.ParseDuration(string(text))
	time.Sleep(d)
}

// note adds a character to a file of the fake.
func note(dir, name string) {
	if f, err := os.OpenFile(filepath.Join(dir, name), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600); err == nil {
		f.WriteString("x")
		f.Close()
	}
}

// both are the lines of rungvx for the two ports, with a line before them and lines of the guest after them.
const both = "rungvx: pulling the image\r\nrungvx: publishing 127.0.0.1:41000 -> 5900/tcp\r\nrungvx: publishing 127.0.0.1:41001 -> 5555/tcp\n" +
	"rungvx: publishing 127.0.0.1:41666 -> 5900/tcp\nrungvx: publishing 10.0.0.1:1 -> 5555/tcp\n"

// bench is a folder of devices with the fake rungvx.
type bench struct {
	t   *testing.T
	dir string // of the fake
	h   Host
}

func newBench(t *testing.T, text string) *bench {
	t.Helper()
	// The path of a socket has at most about 100 bytes, so t.TempDir can be too long.
	root, err := os.MkdirTemp("", "dv")
	if err != nil {
		t.Fatal(err)
	}
	b := &bench{t: t, dir: root, h: Host{Store: Store{Dir: filepath.Join(root, "d")}}}
	if b.h.Rungvx, err = os.Executable(); err != nil {
		t.Fatal(err)
	}
	t.Setenv("FAKE_RUNGVX", root)
	t.Setenv("GVX_DEVICE_DIR", b.h.Dir)
	t.Setenv("GVX_RUNGVX", b.h.Rungvx)
	b.write("text", text)
	t.Cleanup(func() {
		names, _ := b.h.Names()
		for _, name := range names {
			if b.h.Running(name) {
				b.h.command(context.Background(), "stop", "-S", b.h.Socket(name))
			}
		}
		for range 100 { // the program can hold its files for a short time
			if err = os.RemoveAll(root); err == nil {
				return
			}
			time.Sleep(20 * time.Millisecond)
		}
		t.Error(err)
	})
	return b
}

// write writes an order for the fake.
func (b *bench) write(name, text string) {
	b.t.Helper()
	if err := os.WriteFile(filepath.Join(b.dir, name), []byte(text), 0o600); err != nil {
		b.t.Fatal(err)
	}
}

// calls returns the calls of the fake since the last call of this method.
func (b *bench) calls() (all []string) {
	b.t.Helper()
	path := filepath.Join(b.dir, "calls")
	text, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err = errors.Join(err, os.Remove(path)); err != nil {
		b.t.Fatal(err)
	}
	for line := range strings.Lines(string(text)) {
		var args []string
		if err := json.Unmarshal([]byte(line), &args); err != nil {
			b.t.Fatal(err)
		}
		all = append(all, strings.Join(args, " "))
	}
	return all
}

// main runs a command line and verifies the exit code. shown gets the window.
func (b *bench) main(code int, shown View, args ...string) (stdout, stderr string) {
	b.t.Helper()
	var out, errs bytes.Buffer
	if got := Main(b.t.Context(), args, &out, &errs, shown); got != code {
		b.t.Fatalf("%q gives the code %d, want %d; output %q, errors %q", args, got, code, out.String(), errs.String())
	}
	return out.String(), errs.String()
}

// volume returns the name of the volume of a device.
func (b *bench) volume(name string) string {
	b.t.Helper()
	d, err := b.h.Load(name)
	if err != nil {
		b.t.Fatal(err)
	}
	return d.volume(name)
}

// until waits until done is true.
func (b *bench) until(done func() bool) {
	b.t.Helper()
	for range 1000 {
		if done() {
			return
		}
		time.Sleep(poll / 10)
	}
	b.t.Fatal("the device did not come to the state that the test needs")
}

// has verifies that text has part.
func (b *bench) has(text, part string) {
	b.t.Helper()
	if !strings.Contains(text, part) {
		b.t.Errorf("the text %q has no %q", text, part)
	}
}

// A device can use the simulated radio of another device, which has a radio of its own.
func TestDeviceBluetooth(t *testing.T) {
	b := newBench(t, both)
	b.main(0, nil, "create", "Watch")
	b.main(0, nil, "create", "Phone", "-bluetooth", "Watch")
	b.main(0, nil, "create", "Tablet", "-bluetooth", "Watch")
	for _, tt := range [][3]string{
		{"Alone", "Alone", "no device has the name Alone"},
		{"New", "../Watch", "the name \"../Watch\" is not"},
		{"New", "Nothing", "no device has the name Nothing"},
		{"New", "Phone", "the device Phone uses the radio of Watch itself"},
	} {
		_, errs := b.main(1, nil, "create", tt[0], "-bluetooth", tt[1])
		b.has(errs, tt[2])
	}
	b.main(0, nil, "create", "Other")
	b.main(0, nil, "delete", "Watch")
	_, errs := b.main(1, nil, "create", "Watch", "-bluetooth", "Other")
	b.has(errs, "the device Phone uses the radio of Watch")
	_, errs = b.main(1, nil, "create", "watch", "-bluetooth", "Other")
	b.has(errs, "the device Phone uses the radio of Watch")
	b.main(0, nil, "create", "Watch")
	for name, want := range map[string]string{"Watch": "", "Phone": b.h.Socket("Watch")} {
		window := func(_ context.Context, _ string, _ Device, at Address) int {
			if at.Bluetooth != want {
				t.Errorf("the device %s uses the radio at %q, want %q", name, at.Bluetooth, want)
			}
			return 0
		}
		b.main(0, window, "start", name)
		if b.h.Running(name) {
			t.Errorf("the device %s runs after its window closed", name)
		}
	}
	for name, other := range map[string]string{"Watch": "Watch", "Phone": "../Watch"} {
		text := `{"id": "aaaaaaaa", "image": "a", "bluetooth": "` + other + `"}`
		if err := os.WriteFile(b.h.file(name, definition), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		if d, err := b.h.Load(name); err == nil {
			t.Errorf("the file %s of %s gives %+v, want an error", text, name, d)
		}
	}
}

// A device lives from its creation to its removal: a start with its window, the stop after the window
// closed, and a second start without a window.
func TestLife(t *testing.T) {
	b := newBench(t, both)
	out, _ := b.main(0, nil, "list")
	b.has(out, "no device")
	b.main(0, nil, "create", "Phone", "-adb", "-memory", "4g", "-cpus=3", "-gpu=true", "-mute", "-clipboard")
	sock, data := b.h.Socket("Phone"), b.volume("Phone")
	if !strings.HasPrefix(data, "android-Phone-") {
		t.Errorf("the name of the volume is %s, so a user cannot see its device", data)
	}

	shown := 0
	window := func(_ context.Context, name string, d Device, at Address) int {
		shown++
		if !d.Mute || !d.Clipboard {
			t.Errorf("the window gets the device %+v, want one without sound and with the clipboard", d)
		}
		if want := (Address{Control: sock, Screen: "127.0.0.1:41000", ADB: "127.0.0.1:41001"}); name != "Phone" || at != want {
			t.Errorf("the window shows %s at %v, want %v", name, at, want)
		}
		if !b.h.Running("Phone") {
			t.Error("the device does not run while its window is open")
		}
		out, _ := b.main(0, nil, "list")
		b.has(out, "Phone   runs    1080x2400@420   4g       127.0.0.1:41001   "+DefaultImage)
		_, errs := b.main(1, nil, "start", "Phone")
		b.has(errs, "runs already")
		_, errs = b.main(1, nil, "delete", "Phone")
		b.has(errs, "runs already; the command device stop ends it")
		return 5
	}
	out, errs := b.main(5, window, "start", "Phone")
	b.has(out, "adb connect 127.0.0.1:41001")
	b.has(errs, "pulling the image")
	want := []string{
		"run --name " + data + " -S " + sock + " -android-devices -v " + data + ":/data -p 127.0.0.1::5900 -p 127.0.0.1::5555 -m 4g --cpus 3 -gpu virgl " +
			DefaultImage + " androidboot.use_memfd=true androidboot.use_redroid_stream=1 androidboot.use_redroid_vnc=1" +
			" androidboot.redroid_gpu_mode=host androidboot.redroid_gpu_node=/dev/dri/renderD128" +
			" androidboot.redroid_width=1080 androidboot.redroid_height=2400 androidboot.redroid_dpi=420",
		"exec -S " + sock + " setprop sys.powerctl shutdown",
		"volume inspect -f {{.InUse}} " + data,
	}
	if got := b.calls(); shown != 1 || !slices.Equal(got, want) {
		t.Errorf("after %d windows, the calls are %q, want %q", shown, got, want)
	}
	if b.h.Running("Phone") {
		t.Error("the device runs after its window closed")
	}
	out, _ = b.main(0, nil, "list")
	b.has(out, "Phone   stopped")

	b.main(0, window, "start", "-window=false", "Phone")
	b.main(5, window, "show", "Phone")
	if shown != 2 || !b.h.Running("Phone") {
		t.Errorf("%d windows opened, and the device runs: %v; want 2 and true", shown, b.h.Running("Phone"))
	}
	b.main(0, nil, "stop", "Phone")
	_, errs = b.main(1, nil, "stop", "Phone")
	b.has(errs, "does not run")
	_, errs = b.main(1, window, "show", "Phone")
	b.has(errs, "does not run")
	b.calls()

	if err := os.WriteFile(sock+".token", nil, 0o600); err != nil { // rungvx can leave its token
		t.Fatal(err)
	}
	b.main(0, nil, "delete", "Phone")
	if got := b.calls(); !slices.Equal(got, []string{"volume rm -f " + data}) {
		t.Errorf("the calls of delete are %q", got)
	}
	if files, err := os.ReadDir(b.h.Dir); err != nil || len(files) != 0 {
		t.Errorf("after delete, the folder has %v, %v", files, err)
	}
}

// A device that folds starts open. Android reads its states from a file of the device, and delete removes this
// file too.
func TestFoldable(t *testing.T) {
	b := newBench(t, both)
	b.main(0, nil, "create", "Fold", "-screen", "foldable", "-gpu=false")
	path := b.h.file("Fold", foldSuffix)
	for range 2 { // each start writes the file
		if err := os.WriteFile(path, []byte("old"), 0o600); err != nil {
			t.Fatal(err)
		}
		b.main(0, nil, "start", "-window=false", "Fold")
		args := " -v " + b.volume("Fold") + ":/data -v " + path + ":/data/system/devicestate/device_state_configuration.xml:ro -p "
		if got := b.calls(); len(got) != 1 || !strings.Contains(got[0], args) ||
			!strings.HasSuffix(got[0], " androidboot.redroid_width=2208 androidboot.redroid_height=1840 androidboot.redroid_dpi=420") {
			t.Errorf("the calls of the start are %q, want one with %q and the open screen", got, args)
		}
		text, err := os.ReadFile(path)
		if err != nil || !bytes.Equal(text, foldStates) {
			t.Errorf("Android reads the states %q, %v", text, err)
		}
		if info, err := os.Stat(path); err != nil {
			t.Error(err)
		} else if mode := info.Mode().Perm(); runtime.GOOS != "windows" && mode != 0o644 {
			t.Errorf("the mode of the file is %o, want 644, because the reader in Android is not root", mode)
		}
		b.main(0, nil, "stop", "Fold")
		b.calls()
	}
	b.main(0, nil, "delete", "Fold")
	if files, err := os.ReadDir(b.h.Dir); err != nil || len(files) != 0 {
		t.Errorf("after delete, the folder has %v, %v", files, err)
	}
}

// The file for Android has the three states of the control panel, and the first one is open.
func TestFoldStates(t *testing.T) {
	var file struct {
		States []struct {
			ID   int    `xml:"identifier"`
			Name string `xml:"name"`
		} `xml:"device-state"`
	}
	if err := xml.Unmarshal(foldStates, &file); err != nil {
		t.Fatal(err)
	}
	var out string
	for _, s := range file.States {
		out += fmt.Sprintf("  DeviceState{identifier=%d, name='%s', app_accessible=true},\n", s.ID, s.Name)
	}
	if _, now, _ := android.ParseFold(out); now.Name != "Open" || len(file.States) != len(android.Postures) || file.States[0].Name != "OPENED" {
		t.Errorf("the control panel does not accept the states %q", out)
	}
}

// A device with adb has started when rungvx has published both ports.
func TestStarted(t *testing.T) {
	b := newBench(t, "")
	b.main(0, nil, "create", "A", "-adb")
	d, err := b.h.Load("A")
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("unix", b.h.Socket("A"))
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	screen, adb, _ := strings.Cut(both, "5900/tcp\r\n")
	for text, want := range map[string]bool{"": false, screen + "5900/tcp\n": false, screen + "5900/tcp\n" + adb: true} {
		if err := os.WriteFile(b.h.Log("A"), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		if at, ok := b.h.started("A", d); ok != want {
			t.Errorf("with the log %q, the device has started: %v at %v, want %v", text, ok, at, want)
		}
	}
}

// With -keep, the device runs after its window closed. A device without adb and without the GPU has none of
// their arguments, and the complete path of the cache goes to each command for the data.
func TestKeep(t *testing.T) {
	b := newBench(t, "rungvx: publishing 127.0.0.1:41000 -> 5900/tcp\n")
	t.Chdir(b.dir) // a later command can run in another folder
	folder := filepath.Join(b.dir, "some folder")
	b.main(0, nil, "create", "T", "-screen", "800x600@160", "-gpu=false", "-image", "a/b:c", "-cache-dir", "some folder")
	b.main(0, func(context.Context, string, Device, Address) int { return 0 }, "start", "T", "-keep")
	data := b.volume("T")
	want := []string{"run --name " + data + " -S " + b.h.Socket("T") + " -cache-dir " + folder + " -android-devices -v " + data + ":/data -p 127.0.0.1::5900" +
		" a/b:c androidboot.use_memfd=true androidboot.use_redroid_stream=1 androidboot.use_redroid_vnc=1" +
		" androidboot.redroid_width=800 androidboot.redroid_height=600 androidboot.redroid_dpi=160"}
	if got := b.calls(); !slices.Equal(got, want) || !b.h.Running("T") {
		t.Errorf("the calls are %q, want %q, and the device runs: %v", got, want, b.h.Running("T"))
	}
	b.main(0, nil, "stop", "T")
	b.calls()
	b.write("volume.fails", "the volume is in use\n")
	_, errs := b.main(1, nil, "delete", "T")
	b.has(errs, "the volume is in use")
	if got := b.calls(); !slices.Equal(got, []string{"volume rm -f -cache-dir " + folder + " " + data}) {
		t.Errorf("the calls of delete are %q", got)
	}
	if _, err := b.h.Load("T"); err != nil {
		t.Errorf("after a failed delete, the device is gone: %v", err)
	}
}

// A sandbox that ends at its start gives the text of rungvx, and the end of the context ends a sandbox that
// does not become ready.
func TestStartFails(t *testing.T) {
	b := newBench(t, "")
	b.main(0, nil, "create", "A")
	b.write("run.fails", "rungvx: no such image\n")
	_, errs := b.main(1, nil, "start", "A")
	b.has(errs, "rungvx: no such image\n")
	b.has(errs, "rungvx ended before the device started: exit status 1")

	if err := os.Remove(filepath.Join(b.dir, "run.fails")); err != nil {
		t.Fatal(err)
	}
	why := errors.New("the user pressed Ctrl+C")
	ctx, cancel := context.WithCancelCause(t.Context())
	go func() {
		for !b.h.Running("A") {
			time.Sleep(poll)
		}
		cancel(why)
	}()
	if at, err := b.h.Start(ctx, "A", io.Discard); !errors.Is(err, why) || at != (Address{}) || b.h.Running("A") {
		t.Errorf("Start gives %v, %v, and the device runs: %v", at, err, b.h.Running("A"))
	}
}

// While rungvx downloads the image, it listens but accepts no connection. The start makes no connection in
// this time, because many of them fill the queue, and then the device looks as if it does not run. Each
// command says that the device starts.
func TestDownload(t *testing.T) {
	b := newBench(t, "rungvx: pulling the image\n")
	b.main(0, nil, "create", "A")
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error)
	go func() {
		_, err := b.h.Start(ctx, "A", io.Discard)
		done <- err
	}()
	for {
		if text, _ := os.ReadFile(b.h.Log("A")); len(text) > 0 {
			break
		}
		time.Sleep(poll)
	}
	time.Sleep(10 * poll)
	if n, _ := os.ReadFile(filepath.Join(b.dir, "dials")); len(n) > 0 {
		t.Errorf("the start makes %d connections before rungvx has its ports", len(n))
	}
	out, _ := b.main(0, nil, "list")
	b.has(out, "A      starts")
	for _, args := range []string{"start A", "show A", "stop A", "delete A"} {
		_, errs := b.main(1, nil, strings.Fields(args)...)
		b.has(errs, "the device A still starts")
	}
	cancel()
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Errorf("Start gives %v", err)
	}
}

// The guest can write the line of a port for adb to the log. It has no effect without -adb.
func TestGuestNamesPort(t *testing.T) {
	b := newBench(t, "rungvx: publishing 127.0.0.1:41000 -> 5900/tcp\nrungvx: publishing 127.0.0.1:41666 -> 5555/tcp\n")
	b.main(0, nil, "create", "A")
	var at Address
	out, _ := b.main(0, func(_ context.Context, _ string, _ Device, shown Address) int { at = shown; return 0 }, "start", "A", "-keep")
	list, _ := b.main(0, nil, "list")
	if strings.Contains(out+list, "41666") || at.ADB != "" {
		t.Errorf("a device without -adb shows the address of the guest: %s%s%v", out, list, at)
	}
}

// The terminal gets no control character from the guest and from a definition.
func TestControlCharacters(t *testing.T) {
	b := newBench(t, "rungvx: publishing 127.0.0.1:41000 -> 5900/tcp\n\x1b]52;c;eA==\x07\u009b2Jend\n")
	b.main(0, nil, "create", "A")
	_, errs := b.main(0, func(context.Context, string, Device, Address) int { return 0 }, "start", "A")
	b.has(errs, "tcp\n]52;c;eA==2Jend\n")
	b.write("d/B.json", `{"id":"aaaaaaaa","image":"x\u001b]52;c;eA==\u0007\nZ   runs"}`)
	out, _ := b.main(0, nil, "list")
	if b.has(out, "damaged: "); strings.ContainsAny(out, "\x1b\x07") {
		t.Errorf("the list has a control character: %q", out)
	}
}

// The terminal gets each part of the log one time while the device starts.
func TestTail(t *testing.T) {
	path := filepath.Join(t.TempDir(), "log")
	var out bytes.Buffer
	shown := &tail{path: path, out: &out}
	shown.copy() // no log yet
	for _, tt := range []struct{ log, want string }{
		{"one\n", "one\n"},
		{"one\ntwo\n", "one\ntwo\n"},
		{"one\ntwo\n", "one\ntwo\n"},
		{"one\ntwo\n\xed\x95", "one\ntwo\n"}, // rungvx writes the rest of the character later
		{"one\ntwo\n\xed\x95\x9c\xff.", "one\ntwo\n\ud55c\ufffd."},
	} {
		if err := os.WriteFile(path, []byte(tt.log), 0o600); err != nil {
			t.Fatal(err)
		}
		shown.copy()
		if out.String() != tt.want {
			t.Errorf("for the log %q, the terminal has %q, want %q", tt.log, out.String(), tt.want)
		}
	}
}

// The end of the context, for example by Ctrl+C, still stops the device.
func TestStopAfterInterrupt(t *testing.T) {
	b := newBench(t, both)
	b.main(0, nil, "create", "A")
	ctx, cancel := context.WithCancel(t.Context())
	var out, errs bytes.Buffer
	code := Main(ctx, []string{"start", "A"}, &out, &errs, func(context.Context, string, Device, Address) int { cancel(); return 0 })
	if code != 0 || b.h.Running("A") {
		t.Errorf("the code is %d, the device runs: %v, and the errors are %q", code, b.h.Running("A"), errs.String())
	}
}

// Android ends itself, so that its data is complete. When it does not do this, rungvx ends it.
func TestStopWithoutAndroid(t *testing.T) {
	for name, order := range map[string][2]string{
		"Android refuses":         {"exec.fails", "no service\n"},
		"Android does not end":    {"exec.idle", ""},
		"the sandbox ends before": {"stop.fails", "no such sandbox\n"},
	} {
		t.Run(name, func(t *testing.T) {
			b := newBench(t, both)
			b.main(0, nil, "create", "A")
			b.main(0, nil, "start", "A", "-window=false")
			b.write(order[0], order[1])
			b.calls()
			if order[0] == "exec.idle" {
				b.h.Grace = 3 * time.Second // the fake needs some of it for its start
			}
			if err := b.h.Stop(t.Context(), "A"); err != nil || b.h.Running("A") {
				t.Errorf("the stop gives %v, and the device runs: %v", err, b.h.Running("A"))
			}
			want := []string{"exec -S " + b.h.Socket("A") + " setprop sys.powerctl shutdown", "stop -S " + b.h.Socket("A") + " -t 20s"}
			if order[0] == "stop.fails" {
				want = want[:1]
			}
			if got := b.calls(); len(got) < len(want) || !slices.Equal(got[:len(want)], want) {
				t.Errorf("the calls are %q, want %q", got, want)
			}
		})
	}
	b := newBench(t, both)
	b.main(0, nil, "create", "A")
	b.main(0, nil, "start", "A", "-window=false")
	b.write("exec.fails", "")
	b.write("stop.fails", "no answer\x1b\n")
	_, errs := b.main(1, nil, "stop", "A")
	b.has(errs, "rungvx stop: exit status 1: no answer\n")
	for _, file := range []string{"exec.fails", "stop.fails"} {
		if err := os.Remove(filepath.Join(b.dir, file)); err != nil {
			t.Fatal(err)
		}
	}
}

// The sandbox closes its socket before its data is complete. The stop waits for the data.
func TestStopWaitsForData(t *testing.T) {
	b := newBench(t, both)
	b.write("linger", "700ms")
	b.main(0, nil, "create", "A")
	b.main(0, nil, "start", "A", "-window=false")
	b.main(0, nil, "stop", "A")
	if held, _ := filepath.Glob(filepath.Join(b.dir, "held.*")); len(held) != 0 {
		t.Errorf("the stop returns while rungvx has the volume: %q", held)
	}
}

// The process of a stopped sandbox can hold its log for a short time. The removal of the device waits for it.
func TestDeleteAfterStop(t *testing.T) {
	b := newBench(t, both)
	b.write("late", "700ms")
	b.main(0, nil, "create", "A")
	b.main(0, nil, "start", "A", "-window=false")
	b.main(0, nil, "stop", "A")
	b.main(0, nil, "delete", "A")
	if files, err := os.ReadDir(b.h.Dir); err != nil || len(files) != 0 {
		t.Errorf("after delete, the folder has %v, %v", files, err)
	}
}

// A delete that fails keeps the data, because the user can still start the device.
func TestDeleteFails(t *testing.T) {
	b := newBench(t, both)
	b.main(0, nil, "create", "A")
	if err := os.MkdirAll(filepath.Join(b.h.Log("A"), "x"), 0o700); err != nil { // a folder that is not empty stays
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 300*time.Millisecond)
	defer cancel()
	if err := b.h.Delete(ctx, "A"); err == nil {
		t.Error("the delete gives no error")
	}
	if got := b.calls(); got != nil {
		t.Errorf("the delete calls %q, and the log stays", got)
	}
	if _, err := b.h.Load("A"); err != nil {
		t.Error(err)
	}
}

// A stop whose time ends while rungvx tells about the volume gives the reason.
func TestStopWithoutTime(t *testing.T) {
	b := newBench(t, both)
	b.write("volume.slow", "")
	b.main(0, nil, "create", "A")
	b.main(0, nil, "start", "A", "-window=false")
	why := errors.New("the time is over")
	ctx, cancel := context.WithCancelCause(t.Context())
	go func() {
		for {
			if _, err := os.Stat(filepath.Join(b.dir, "asked")); err == nil {
				break
			}
			time.Sleep(poll)
		}
		cancel(why)
	}()
	if err := b.h.Stop(ctx, "A"); !errors.Is(err, why) {
		t.Errorf("the stop gives %v, want %v", err, why)
	}
}

// A device also stops when its definition became wrong, and a stop from another terminal is no failure of
// the command that shows the window.
func TestStopDuringWindow(t *testing.T) {
	b := newBench(t, both)
	b.main(0, nil, "create", "A")
	b.main(0, func(context.Context, string, Device, Address) int { b.write("d/A.json", "{"); return 0 }, "start", "A")
	if b.h.Running("A") {
		t.Error("the device runs after its window closed")
	}
	_, errs := b.main(1, nil, "stop", "A")
	b.has(errs, b.h.file("A", definition))

	b.main(0, nil, "create", "B")
	b.main(4, func(context.Context, string, Device, Address) int { b.main(0, nil, "stop", "B"); return 4 }, "start", "B")
}

// The close of a window stops only the run that opened it. Another terminal can start the device again, and
// this run can also have no ports yet.
func TestCloseAfterSecondStart(t *testing.T) {
	for name, text := range map[string]string{"runs": strings.Replace(both, "41000", "42000", 1), "starts": "rungvx: pulling the image\n"} {
		t.Run(name, func(t *testing.T) {
			b := newBench(t, both)
			b.main(0, nil, "create", "A")
			ctx, cancel := context.WithCancel(t.Context())
			second := make(chan error, 1)
			out, _ := b.main(3, func(context.Context, string, Device, Address) int {
				b.main(0, nil, "stop", "A")
				b.write("text", text)
				go func() {
					_, err := b.h.Start(ctx, "A", io.Discard)
					second <- err
				}()
				b.until(func() bool {
					log, _ := os.ReadFile(b.h.Log("A"))
					return string(log) == text && b.h.Running("A")
				})
				return 3
			}, "start", "A")
			if !b.h.Running("A") || strings.Contains(out, "stops") {
				t.Errorf("the second run is there: %v, and the output is %q", b.h.Running("A"), out)
			}
			cancel()
			<-second
		})
	}
}

// A stop ends with its run. When another terminal starts the device before the data is free, the stop does not
// wait for the end of the new run, and it does not end this run.
func TestStopMeetsStart(t *testing.T) {
	b := newBench(t, both)
	b.write("linger", "1s")
	b.main(0, nil, "create", "A")
	b.main(0, nil, "start", "A", "-window=false")
	first := make(chan error, 1)
	go func() {
		ctx, cancel := context.WithTimeoutCause(t.Context(), 6*time.Second, errors.New("the stop waits for the new run"))
		defer cancel()
		first <- b.h.Stop(ctx, "A")
	}()
	b.until(func() bool { return !b.h.Running("A") })
	b.write("text", strings.Replace(both, "41000", "42000", 1))
	b.main(0, nil, "start", "A", "-window=false")
	if err := <-first; err != nil || !b.h.Running("A") {
		t.Errorf("the stop gives %v, and the second run is there: %v", err, b.h.Running("A"))
	}
}

// Devices with the same name in two folders have different data. A device that is new has no old data.
func TestSameName(t *testing.T) {
	b := newBench(t, both)
	b.main(0, nil, "create", "A")
	one := b.volume("A")
	b.h.Dir = filepath.Join(b.dir, "e")
	t.Setenv("GVX_DEVICE_DIR", b.h.Dir)
	b.main(0, nil, "create", "A")
	two := b.volume("A")
	b.main(0, nil, "delete", "A")
	if got := b.calls(); one == two || !slices.Equal(got, []string{"volume rm -f " + two}) {
		t.Errorf("the volumes are %s and %s, and the calls of the second delete are %q", one, two, got)
	}
	b.main(0, nil, "create", "A")
	if three := b.volume("A"); three == two {
		t.Errorf("a new device has the volume %s of a removed one", three)
	}
}

// While a device starts, a second start and a removal have no effect, also before its control socket is there. During
// a removal, a start has no effect.
func TestTwoStarts(t *testing.T) {
	b := newBench(t, both)
	b.write("early", "1500ms")
	b.main(0, nil, "create", "A")
	first := make(chan error, 1)
	go func() {
		_, err := b.h.Start(t.Context(), "A", io.Discard)
		first <- err
	}()
	b.until(func() bool { _, err := os.Stat(b.h.Log("A")); return err == nil })
	for _, command := range []string{"start", "delete"} {
		_, errs := b.main(1, nil, command, "A")
		b.has(errs, "the device A still starts")
	}
	out, _ := b.main(0, nil, "list")
	b.has(out, "A      stopped")
	if err := <-first; err != nil {
		t.Error(err)
	}
	if got := b.calls(); len(got) != 1 {
		t.Errorf("the calls are %q, want one start", got)
	}
	b.main(0, nil, "stop", "A")

	b.write("removes", "1s")
	go func() { first <- b.h.Delete(t.Context(), "A") }()
	b.until(func() bool { _, err := os.Stat(b.h.Log("A")); return err != nil })
	_, errs := b.main(1, nil, "start", "A")
	b.has(errs, "or another program removes it")
	if err := <-first; err != nil {
		t.Error(err)
	}
}

// A start that comes at any time of a removal has no effect. While Windows removes the definition, the reason can
// be that the access is denied.
func TestDeleteMeetsStart(t *testing.T) {
	b := newBench(t, both)
	b.write("removes", "50ms")
	for range 5 {
		b.main(0, nil, "create", "A")
		b.calls()
		started := make(chan error, 1)
		go func() {
			b.until(func() bool { return len(b.calls()) == 1 })
			for {
				if _, err := b.h.Start(t.Context(), "A", io.Discard); !errors.Is(err, errStarts) {
					started <- err
					return
				}
			}
		}()
		if err := b.h.Delete(t.Context(), "A"); err != nil {
			t.Errorf("the removal gives %v", err)
		}
		if err := <-started; err == nil || b.h.Running("A") {
			t.Fatalf("the start gives %v, and the device runs: %v", err, b.h.Running("A"))
		}
	}
}

func TestWrongCommands(t *testing.T) {
	b := newBench(t, both)
	b.main(0, nil, "create", "A")
	for _, tt := range []struct {
		args, want string
		code       int
	}{
		{"", "not known", 2},
		{"run A", "not known", 2},
		{"list A", "no arguments", 2},
		{"create", "name of the device is missing", 2},
		{"create B C", "unexpected argument", 2},
		{"create B -no", "flag provided but not defined", 2},
		{"create B -screen big", "phone, small-phone, tablet, foldable, or WIDTHxHEIGHT@DPI", 2},
		{"create A", "exists already", 1},
		{"create ../B", "is not 1 to 40", 1},
		{"create B -memory 4x", "not a size", 1},
		{"create B -memory 0", "not a size", 1},
		{"create B -cpus -1", "processors is -1", 1},
		{"create B -image -v", "not the name of an image", 1},
		{"create B -image=", "not the name of an image", 1},
		{"create B -screen 0x0@100", "needs a width", 1},
		{"create B -screen 9000x100@100", "8192x8192", 1},
		{"create B -screen 100x100@1001", "8192x8192", 1},
		{"start B", "no device has the name B", 1},
		{"show B", "no device has the name B", 1},
		{"stop B", "no device has the name B", 1},
		{"delete B", "no device has the name B", 1},
		{"stop ../A", "is not 1 to 40", 1},
	} {
		_, errs := b.main(tt.code, nil, strings.Fields(tt.args)...)
		b.has(errs, tt.want)
	}
	if got := b.calls(); got != nil {
		t.Errorf("a wrong command calls rungvx: %q", got)
	}
	if names, err := b.h.Names(); !slices.Equal(names, []string{"A"}) || err != nil {
		t.Errorf("the devices are %q, %v", names, err)
	}
	for _, args := range [][]string{{"-h"}, {"create", "-h"}, {"start", "-h"}, {"list", "-h"}} {
		_, errs := b.main(0, nil, args...)
		b.has(errs, "usage:")
	}
}

// A user can edit a definition. For a wrong one, the error tells what to do, and the others stay usable.
func TestDamagedDefinition(t *testing.T) {
	b := newBench(t, both)
	b.main(0, nil, "create", "A")
	for name, text := range map[string]string{
		"B": `{"id":"aaaaaaaa","image":"x","ram":"4g"}`, "C": `{"id":"aaaaaaaa","image":"-v"}`, "D": "", "E": `{"id":"aaaaaaaa","image":"x","cacheDir":"cache"}`,
		"F": `{"image":"x"}`, "G": `{"id":"aaaaaaa:","image":"x"}`,
	} {
		if err := os.WriteFile(b.h.file(name, definition), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := b.h.Load(name); err == nil || !strings.HasPrefix(err.Error(), "correct the file "+b.h.file(name, definition)+": ") ||
			!strings.Contains(err.Error(), "the data stays in the volume android-"+name+"-ID") {
			t.Errorf("the definition %q gives the error %v", text, err)
		}
	}
	if err := os.WriteFile(b.h.file("a b", definition), nil, 0o600); err != nil { // not the name of a device
		t.Fatal(err)
	}
	out, _ := b.main(0, nil, "list")
	b.has(out, "A      stopped")
	if n := strings.Count(out, "damaged: "); n != 6 {
		t.Errorf("the list has %d damaged devices: %s", n, out)
	}
}
