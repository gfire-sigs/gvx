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

package helper

import (
	"bytes"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// phone is a folder with the commands of Android that bluetooth.sh uses. A file has the state of each
// part. The state is ON, ENDS, or OFF, the service is running or stopped, and the port is open or closed.
//
// As in the image, an end of the Bluetooth stores 0 at once, and the service opens its port only at its own
// start. It stores 2 when the airplane mode turned the Bluetooth off, and turns it on again after the airplane
// mode. A disable in that time makes it forget this. The file late has a value that Android stores after 0.2 seconds,
// so the script finds it after its next sleep.
type phone struct {
	t   *testing.T
	dir string
	sh  string
}

// phoneCommands has the text of each command. The folder of the files is the current one.
var phoneCommands = map[string]string{
	"getprop": `cat service`,
	"settings": `case $1 in
get) [ -e silent ] || cat $3 ;;
put) echo "$4" >bluetooth_on ;;
esac`,
	"sleep": `case $1 in
0.[2-9]) [ ! -e late ] || { cat late >bluetooth_on; rm late; } ;;
esac
exec /bin/sleep "$1"`,
	"start": `echo "start $(cat state)" >>log; echo running >service; echo open >port`,
	"stop":  `[ ! -e landing ] || echo 0 >airplane_mode_on; echo "stop $(cat state)" >>log; echo stopped >service; echo closed >port`,
	"nc":    `[ "$(cat port)" = open ]`,
	"cmd": `case $2 in
enable) echo 1 >bluetooth_on; echo ON >state ;;
disable)
	case $(cat bluetooth_on),$(cat airplane_mode_on),$(cat state) in
	2,1,OFF | 2,1,ENDS) echo forget >>log ;;
	esac
	[ ! -e takeoff ] || echo 1 >airplane_mode_on
	echo 0 >bluetooth_on
	[ "$(cat state)" = OFF ] || echo ENDS >state ;;
wait-for-state:STATE_OFF) [ "$(cat state)" != ON ] && echo OFF >state ;;
wait-for-state:STATE_ON) [ "$(cat state)" = ON ] ;;
esac`,
	// Only Linux has this command. The file locked stands for a lock of another script.
	"flock": `echo "lock $*" >>log; [ ! -e locked ] && { [ ! -x /usr/bin/flock ] || exec /usr/bin/flock "$@"; }`,
	// The program tells its number, and then a message or the end of its input. It needs some time after
	// the signal that ends it.
	"app_process": `rm -f silent
[ -e broken ] && { echo "no class" >&2; exit 7; }
[ ! -e flight ] || { echo 1 >airplane_mode_on; echo 2 >bluetooth_on; }
echo "program $(cat bluetooth_on) $(cat state) $(cat service) $2" >>log
trap 'kill $!; /bin/sleep 0.2; echo end >>log; exit 143' TERM
echo $$ >&4
read -r line
[ -e crash ] && exit 9
echo >&4
/bin/sleep 30 >/dev/null 2>&1 3>&- 4>&- 9>&- &
wait`,
}

func newPhone(t *testing.T) *phone {
	t.Helper()
	name := "bash"
	if runtime.GOOS == "windows" {
		name = "sh" // the bash of Windows itself starts Linux
	}
	sh, err := exec.LookPath(name)
	if err != nil {
		t.Skipf("the test needs a shell: %v", err)
	}
	p := &phone{t: t, dir: t.TempDir(), sh: sh}
	for name, text := range phoneCommands {
		p.write(filepath.Join("bin", name), "#!/bin/sh\n"+text+"\n")
	}
	for name, text := range map[string]string{"bluetooth_on": "1", "airplane_mode_on": "0", "state": "ON", "service": "running", "port": "open", "log": ""} {
		p.write(name, text+"\n")
	}
	return p
}

func (p *phone) write(name, text string) {
	p.t.Helper()
	path := filepath.Join(p.dir, name)
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		p.t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(text), 0o755); err != nil {
		p.t.Fatal(err)
	}
}

func (p *phone) read(name string) string {
	p.t.Helper()
	b, err := os.ReadFile(filepath.Join(p.dir, name))
	if err != nil {
		p.t.Fatal(err)
	}
	return strings.TrimSpace(string(b))
}

// command returns the script with its arguments. The paths of Android become paths of the folder.
func (p *phone) command(args ...string) *exec.Cmd {
	script := strings.NewReplacer("9</data/local", "9<log", "/data/local/", "./").Replace(launchBluetooth)
	c := exec.Command(p.sh, append([]string{"-c", script, "sh"}, args...)...)
	c.Dir = p.dir
	c.Env = append(os.Environ(), "PATH="+filepath.Join(p.dir, "bin")+string(os.PathListSeparator)+os.Getenv("PATH"))
	return c
}

// until waits for a text in a file.
func (p *phone) until(name, text string) {
	p.t.Helper()
	for range 400 {
		if strings.Contains(p.read(name), text) {
			return
		}
		time.Sleep(25 * time.Millisecond)
	}
	p.t.Fatalf("the file %s has no %q: %s; the log is %s", name, text, p.read(name), p.read("log"))
}

// want compares the end state.
func (p *phone) want(on string) {
	p.t.Helper()
	state := "OFF"
	if on == "1" {
		state = "ON"
	}
	got := []string{p.read("bluetooth_on"), p.read("state"), p.read("service"), p.read("port")}
	if want := []string{on, state, "running", "open"}; strings.Join(got, " ") != strings.Join(want, " ") {
		p.t.Errorf("at the end, the phone has %q, want %q; the log is %s", got, want, p.read("log"))
	}
	if files, _ := filepath.Glob(filepath.Join(p.dir, "*.dex")); len(files) != 0 {
		p.t.Errorf("the files %q stay", files)
	}
}

// Each end of the program gives the service of the image and the Bluetooth setting of the user back.
func TestBluetoothScript(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name  string
		setup func(p *phone)
		end   func(p *phone, c *exec.Cmd, in io.WriteCloser) // after the start of the program, or nil
		code  int
		on    string
	}{
		{"the viewer ends the program", nil, func(_ *phone, _ *exec.Cmd, in io.WriteCloser) { io.WriteString(in, "E\n") }, 143, "1"},
		{"the input ends", nil, func(_ *phone, _ *exec.Cmd, in io.WriteCloser) { in.Close() }, 143, "1"},
		{"the input ends before the start", nil, nil, 143, "1"},
		{"a kill of the first shell", nil, func(_ *phone, c *exec.Cmd, in io.WriteCloser) { c.Process.Kill(); in.Close() }, -1, "1"},
		{"the user turns the Bluetooth off", nil, func(p *phone, _ *exec.Cmd, in io.WriteCloser) {
			p.write("bluetooth_on", "0")
			p.write("state", "OFF")
			in.Close()
		}, 143, "0"},
		{
			"the Bluetooth is off", func(p *phone) { p.write("bluetooth_on", "0"); p.write("state", "OFF") },
			func(_ *phone, _ *exec.Cmd, in io.WriteCloser) { in.Close() }, 143, "0",
		},
		{
			"the airplane mode is on", func(p *phone) {
				p.write("airplane_mode_on", "1")
				p.write("bluetooth_on", "2")
				p.write("state", "OFF")
			},
			func(p *phone, _ *exec.Cmd, in io.WriteCloser) { io.WriteString(in, "E\n") }, 143, "2",
		},
		{"the user turns the airplane mode on during the start", func(p *phone) { p.write("flight", "") }, nil, 143, "2"},
		{"the Bluetooth is on in the airplane mode", func(p *phone) { p.write("airplane_mode_on", "1") }, nil, 143, "1"},
		{"the user just turned the Bluetooth on in the airplane mode", func(p *phone) {
			p.write("airplane_mode_on", "1")
			p.write("bluetooth_on", "2")
			p.write("late", "1")
		}, nil, 143, "1"},
		{"the user just turned the Bluetooth on", func(p *phone) { p.write("bluetooth_on", "0"); p.write("late", "1") }, nil, 143, "1"},
		{"the user just turned the airplane mode on", func(p *phone) {
			p.write("airplane_mode_on", "1")
			p.write("state", "ENDS")
			p.write("late", "2")
		}, nil, 143, "2"},
		{"the user just turned the Bluetooth on, and the viewer ends the program", nil, func(p *phone, _ *exec.Cmd, in io.WriteCloser) {
			p.write("bluetooth_on", "0")
			p.write("late", "1")
			io.WriteString(in, "E\n")
		}, 143, "1"},
		{"the user just turned the Bluetooth off, and the viewer ends the program", nil, func(p *phone, _ *exec.Cmd, in io.WriteCloser) {
			p.write("state", "ENDS")
			p.write("late", "0")
			io.WriteString(in, "E\n")
		}, 143, "0"},
		{"the airplane mode starts while the script turns the Bluetooth off", func(p *phone) { p.write("takeoff", "") }, nil, 143, "2"},
		{"the airplane mode starts and ends while the script turns the Bluetooth off", func(p *phone) {
			p.write("takeoff", "")
			p.write("landing", "")
			p.write("broken", "")
		}, nil, 7, "1"},
		{"the airplane mode ended, and the Bluetooth stays off", func(p *phone) { p.write("bluetooth_on", "2"); p.write("state", "OFF") }, nil, 143, "1"},
		{"Android gives no setting", func(p *phone) { p.write("silent", "") }, nil, 143, "1"},
		{"the user turns the airplane mode on", nil, func(p *phone, _ *exec.Cmd, in io.WriteCloser) {
			p.write("airplane_mode_on", "1")
			p.write("bluetooth_on", "2")
			p.write("state", "ENDS")
			io.WriteString(in, "E\n")
		}, 143, "2"},
		{"the program fails later", nil, func(p *phone, _ *exec.Cmd, in io.WriteCloser) { p.write("crash", ""); in.Close() }, 9, "1"},
		{"the program fails after the user turned the Bluetooth off", nil, func(p *phone, _ *exec.Cmd, in io.WriteCloser) {
			p.write("bluetooth_on", "0")
			p.write("state", "OFF")
			p.write("crash", "")
			in.Close()
		}, 9, "0"},
		{"the program does not start", func(p *phone) { p.write("broken", "") }, nil, 7, "1"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			p := newPhone(t)
			if tt.setup != nil {
				tt.setup(p)
			}
			// The sandbox can end at each time. So its volume always has the setting of the user.
			joined := "program " + p.read("bluetooth_on") + " OFF stopped dev.gfire.gvx.viewer.Bluetooth"
			c := p.command("cHJvZ3JhbQ==")
			var errs bytes.Buffer
			c.Stderr = &errs
			in, err := c.StdinPipe()
			if err != nil {
				t.Fatal(err)
			}
			if err := c.Start(); err != nil {
				t.Fatal(err)
			}
			defer in.Close()
			if tt.end == nil {
				in.Close()
			} else {
				p.until("log", joined)
				if tt.setup == nil { // the Bluetooth was on
					p.until("state", "ON")
				}
				tt.end(p, c, in)
			}
			c.Wait() // also for the other shells, because they have Stderr
			if code := c.ProcessState.ExitCode(); tt.code >= 0 && code != tt.code {
				t.Errorf("the script ends with %d, want %d: %s", code, tt.code, errs.Bytes())
			}
			p.want(tt.on)
			// The service starts after the end of the program. The end of the program itself is the only
			// one that Android does not expect.
			start := "\nstart OFF"
			switch {
			case tt.code == 9 && tt.on == "1":
				start = "\nstart ON"
			case tt.code == 143:
				start = "\nend\nstart OFF"
			}
			if log := p.read("log"); !strings.HasPrefix(log, "lock 9\nstop OFF\n") || !strings.HasSuffix(log, start) || strings.Contains(log, "forget") {
				t.Errorf("the log is %q, want the lock first, %q last, and no forget", log, start)
			}
		})
	}
}

// A new viewer can start directly after a kill of the old one. Its script waits for the other one.
func TestBluetoothScriptLock(t *testing.T) {
	t.Parallel()
	if _, err := os.Stat("/usr/bin/flock"); err != nil {
		t.Skip("the test needs the command flock")
	}
	p := newPhone(t)
	start := func() (*exec.Cmd, io.Closer) {
		c := p.command("cHJvZ3JhbQ==")
		c.Stderr = new(bytes.Buffer)
		in, err := c.StdinPipe()
		if err != nil {
			t.Fatal(err)
		}
		if err := c.Start(); err != nil {
			t.Fatal(err)
		}
		return c, in
	}
	old, in := start()
	defer in.Close()
	p.until("log", "program")
	old.Process.Kill()
	in.Close()
	next, in := start()
	in.Close()
	old.Wait()
	next.Wait()
	log := strings.ReplaceAll(p.read("log"), "\nlock 9", "")
	if one := "\nstop OFF\nprogram 1 OFF stopped dev.gfire.gvx.viewer.Bluetooth\nend\nstart OFF"; log != "lock 9"+one+one {
		t.Errorf("the two scripts mix their steps: %s", log)
	}
	p.want("1")
}

// Without the program, the script opens a closed port. It changes nothing in each other case.
func TestBluetoothScriptRepair(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name  string
		files map[string]string
		log   string
		port  string
	}{
		{"a closed port", map[string]string{"port": "closed"}, "lock -n 9\nstop OFF\nstart OFF", "open"},
		{"a closed port before Android stores the setting", map[string]string{"port": "closed", "bluetooth_on": "0", "late": "1"}, "lock -n 9\nstop OFF\nstart OFF", "open"},
		{"an open port", nil, "lock -n 9", "open"},
		{"the Bluetooth is off", map[string]string{"port": "closed", "state": "OFF", "bluetooth_on": "0"}, "lock -n 9", "closed"},
		{"the program runs", map[string]string{"port": "closed", "service": "stopped"}, "lock -n 9", "closed"},
		{"another script runs", map[string]string{"port": "closed", "locked": ""}, "lock -n 9", "closed"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			p := newPhone(t)
			for name, text := range tt.files {
				p.write(name, text+"\n")
			}
			want := "1 ON"
			if p.read("state") == "OFF" {
				want = "0 OFF"
			}
			if out, err := p.command().CombinedOutput(); len(out) != 0 {
				t.Errorf("the script prints %q, and its end is %v", out, err)
			}
			if got := p.read("log"); got != tt.log || p.read("port") != tt.port {
				t.Errorf("the log is %q and the port is %s, want %q and %s", got, p.read("port"), tt.log, tt.port)
			}
			if got := p.read("bluetooth_on") + " " + p.read("state"); got != want {
				t.Errorf("the Bluetooth is %q, want %q", got, want)
			}
		})
	}
	t.Run("an image without the service", func(t *testing.T) {
		t.Parallel()
		p := newPhone(t)
		p.write("service", "")
		out, err := p.command("cHJvZ3JhbQ==").CombinedOutput()
		if want := "the image has no service vendor.bluetooth-1-1\n"; string(out) != want || err == nil {
			t.Errorf("the script prints %q and ends with %v, want %q and an error", out, err, want)
		}
	})
}
