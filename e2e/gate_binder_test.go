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

//go:build darwin || windows || linux

package e2e

import (
	"bytes"
	_ "embed" // binderTrace
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"z.gfire.dev/gvx/internal/acceptprog"
	"z.gfire.dev/gvx/pkg/gvx"
)

// binderTracePath is the reference trace of Linux 7.0 on amd64. See
// testdata/binder/README.md.
const binderTracePath = "testdata/binder/linux.trace"

// binderTrace is the text of binderTracePath. The test binary contains it,
// because the Android and 16 KB page harnesses run the binary without testdata.
//
//go:embed testdata/binder/linux.trace
var binderTrace string

// binderArgv is the argument list of a run with every case. The name /bin/app
// is the program that gvx starts for a BinaryPath guest.
var binderArgv = []string{"/bin/app"}

// binderLine matches a line that the probe prints. The line holds a case name,
// a role, a line number, and the text. The final line has no role.
var binderLine = regexp.MustCompile(`^[a-z0-9-]+ (main|server|client) [0-9]+ .*$|^BINDERPROBE-DONE [0-9]+$`)

// gateLimit bounds the wait at the output gate of the two sandbox test.
const gateLimit = time.Minute

// androidDevicesOption sets Config.AndroidDevices to on. It reads the value through
// guestSpec.config, the path that the other gates use, so a fault in that path
// fails these tests too.
func androidDevicesOption(on bool) func(*gvx.Config) {
	return func(c *gvx.Config) {
		c.AndroidDevices = guestSpec{androidDevices: on}.config("", nil, nil).AndroidDevices
	}
}

// loadBinderTrace reads the reference trace. It returns the REF-KERNEL line
// and the probe lines. Only CRLF line ends change to LF.
func loadBinderTrace(t *testing.T) (kernel string, lines []string) {
	t.Helper()
	text := strings.ReplaceAll(binderTrace, "\r\n", "\n")
	lines = strings.Split(text, "\n")
	if n := len(lines); n > 0 && lines[n-1] == "" {
		lines = lines[:n-1]
	}
	if len(lines) == 0 || !strings.HasPrefix(lines[0], "REF-KERNEL ") {
		t.Fatalf("the first line of %s is not REF-KERNEL", binderTracePath)
	}
	return lines[0], lines[1:]
}

// splitBinderOutput splits the stdout of the probe. A probe line matches
// binderLine. Every other line goes to other, and the caller fails on it.
func splitBinderOutput(stdout string) (probe, other []string) {
	lines := strings.Split(stdout, "\n")
	if n := len(lines); n > 0 && lines[n-1] == "" {
		lines = lines[:n-1]
	}
	for _, line := range lines {
		if binderLine.MatchString(line) {
			probe = append(probe, line)
		} else {
			other = append(other, line)
		}
	}
	return probe, other
}

// diffProbeLines compares got with want line by line. It returns the count
// of different lines and a report of the first ten.
func diffProbeLines(got, want []string) (int, string) {
	n := max(len(got), len(want))
	var report strings.Builder
	diff := 0
	for i := range n {
		g, w := "<missing>", "<missing>"
		if i < len(got) {
			g = got[i]
		}
		if i < len(want) {
			w = want[i]
		}
		if g == w {
			continue
		}
		diff++
		if diff <= 10 {
			fmt.Fprintf(&report, "line %d\n  gvx:   %q\n  linux: %q\n", i+1, g, w)
		}
	}
	return diff, report.String()
}

// TestE2EBinderMatchesLinux runs binderprobe on each backend. The probe lines
// must equal the reference trace of Linux 7.0 in number and order.
func TestE2EBinderMatchesLinux(t *testing.T) {
	if hostArch() != "amd64" {
		t.Skipf("the reference trace %s is for amd64; this host runs %s", binderTracePath, hostArch())
	}
	kernel, want := loadBinderTrace(t)
	t.Logf("reference kernel (not compared): %s", kernel)
	path := acceptprog.BuildBinderProbe(t, hostArch())
	for _, b := range gateBackends() {
		t.Run(b.name, func(t *testing.T) {
			requireBackend(t, b)
			code, stdout, stderr, err := runHostProgramConfig(t, b.plat, path, binderArgv, nil, androidDevicesOption(true))
			if err != nil {
				t.Fatalf("run binderprobe on %s: %v\nstdout:\n%s\nstderr:\n%s", b.name, err, stdout, stderr)
			}
			if code != 0 {
				t.Fatalf("binderprobe on %s exited with %d\nstdout:\n%s\nstderr:\n%s", b.name, code, stdout, stderr)
			}
			got, other := splitBinderOutput(stdout)
			for i, line := range other {
				if i == 10 {
					t.Errorf("%d more stdout lines are not probe lines", len(other)-10)
					break
				}
				t.Errorf("stdout line is not a probe line: %q", line)
			}
			if diff, report := diffProbeLines(got, want); diff > 0 {
				t.Errorf("%d different lines on %s (gvx has %d probe lines, Linux has %d):\n%s",
					diff, b.name, len(got), len(want), report)
			}
		})
	}
}

// outputGate holds each sandbox at its first output until every sandbox of
// the test has output. A sandbox that waits here is still inside its Run.
type outputGate struct {
	mu     sync.Mutex
	left   int           // sandboxes that have not reached the gate
	open   chan struct{} // closed when left reaches 0
	limit  time.Duration // longest wait at the gate
	errorf func(format string, args ...any)
}

func newOutputGate(t *testing.T, n int) *outputGate {
	return &outputGate{left: n, open: make(chan struct{}), limit: gateLimit, errorf: t.Errorf}
}

// arrive counts one sandbox at the gate and waits for the others. A wait that
// reaches limit is a test error, because the sandboxes did not overlap. The
// sandbox then continues, so the test does not hang.
func (g *outputGate) arrive() {
	g.mu.Lock()
	g.left--
	if g.left == 0 {
		close(g.open)
	}
	g.mu.Unlock()
	select {
	case <-g.open:
	case <-time.After(g.limit):
		g.mu.Lock()
		left := g.left
		g.mu.Unlock()
		if left > 0 {
			g.errorf("output gate: %d sandbox(es) did not reach the gate within %v, so the sandboxes did not overlap", left, g.limit)
		}
	}
}

// gateWriter is the stdout of one sandbox. Its first write waits at the gate.
type gateWriter struct {
	gate *outputGate
	once sync.Once
	mu   sync.Mutex
	buf  bytes.Buffer
}

func (w *gateWriter) Write(p []byte) (int, error) {
	w.once.Do(w.gate.arrive)
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.buf.Write(p)
}

func (w *gateWriter) String() string {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.buf.String()
}

// TestOutputGateReportsTimeout verifies that a wait that reaches the limit is an
// error, so a pair of sandboxes that do not overlap fails the test.
func TestOutputGateReportsTimeout(t *testing.T) {
	var reports []string
	g := &outputGate{
		left:  2,
		open:  make(chan struct{}),
		limit: 10 * time.Millisecond,
		errorf: func(format string, args ...any) {
			reports = append(reports, fmt.Sprintf(format, args...))
		},
	}
	g.arrive()
	if len(reports) != 1 {
		t.Fatalf("arrive after the limit reported %d errors, want 1: %q", len(reports), reports)
	}
	if !strings.Contains(reports[0], "did not reach the gate") {
		t.Errorf("error = %q, want it to name the sandbox that did not arrive", reports[0])
	}
}

// TestOutputGateNoReportWhenAllArrive verifies that sandboxes that arrive within
// the limit report no error.
func TestOutputGateNoReportWhenAllArrive(t *testing.T) {
	var reports []string
	g := &outputGate{
		left:  2,
		open:  make(chan struct{}),
		limit: time.Minute,
		errorf: func(format string, args ...any) {
			reports = append(reports, fmt.Sprintf(format, args...))
		},
	}
	done := make(chan struct{})
	go func() {
		g.arrive()
		close(done)
	}()
	g.arrive()
	<-done
	if len(reports) != 0 {
		t.Errorf("arrive with every sandbox reported %q, want no error", reports)
	}
}

// binderPairRounds is the count of rounds of the two sandbox test. The context
// manager of a sandbox lives only until its probe ends, so one pair can miss
// the moment when two managers exist at once. Each round starts a new pair.
const binderPairRounds = 5

// runManagerPair runs two sandboxes of one process at the same time. Each one
// runs the manager case and must print no errno line. A binder state that the
// two sandboxes share makes the second manager fail with EBUSY.
func runManagerPair(t *testing.T, b gateBackend, path string, argv []string) {
	t.Helper()
	gate := newOutputGate(t, 2)
	outs := []*gateWriter{{gate: gate}, {gate: gate}}
	type result struct {
		index  int
		code   int
		stderr string
		err    error
	}
	results := make(chan result, len(outs))
	for i := range outs {
		go func() {
			// The change routes stdout to the gate writer. The returned stdout
			// is therefore empty, and the test reads the writer instead.
			code, _, stderr, err := runHostProgramConfig(t, b.plat, path, argv, nil, func(c *gvx.Config) {
				androidDevicesOption(true)(c)
				c.Stdout = outs[i]
			})
			results <- result{index: i, code: code, stderr: stderr, err: err}
		}()
	}
	for range outs {
		r := <-results
		if r.err != nil {
			t.Errorf("sandbox %d on %s: %v\nstdout:\n%s\nstderr:\n%s", r.index, b.name, r.err, outs[r.index].String(), r.stderr)
			continue
		}
		if r.code != 0 {
			t.Errorf("sandbox %d on %s exited with %d\nstdout:\n%s\nstderr:\n%s", r.index, b.name, r.code, outs[r.index].String(), r.stderr)
		}
	}
	for i, out := range outs {
		text := out.String()
		if !strings.Contains(text, "manager server 1 manager ok\n") {
			t.Errorf("sandbox %d on %s lacks the manager line; stdout:\n%s", i, b.name, text)
		}
		for line := range strings.SplitSeq(text, "\n") {
			if strings.Contains(line, "errno=") {
				t.Errorf("sandbox %d on %s printed an errno line: %q", i, b.name, line)
			}
		}
	}
}

// TestE2EBinderTwoSandboxes runs two sandboxes of one process at the same
// time, in several rounds. Each sandbox sets its own context manager, so the
// second one must not get EBUSY.
func TestE2EBinderTwoSandboxes(t *testing.T) {
	path := acceptprog.BuildBinderProbe(t, hostArch())
	argv := []string{"/bin/app", "-case", "manager"}
	for _, b := range gateBackends() {
		t.Run(b.name, func(t *testing.T) {
			requireBackend(t, b)
			if b.plat == gvx.PlatformWHPX {
				t.Skip("the whpx backend cannot hold two running sandboxes in one process")
			}
			for range binderPairRounds {
				runManagerPair(t, b, path, argv)
				if t.Failed() {
					t.Fatalf("stopped after the first failing round; see the errors above")
				}
			}
		})
	}
}

// TestE2EBinderOff runs binderprobe without the option. The probe cannot mount
// binder, so it stops with the error of the mount.
func TestE2EBinderOff(t *testing.T) {
	path := acceptprog.BuildBinderProbe(t, hostArch())
	for _, b := range gateBackends() {
		t.Run(b.name, func(t *testing.T) {
			requireBackend(t, b)
			code, stdout, stderr, err := runHostProgramConfig(t, b.plat, path, binderArgv, nil, androidDevicesOption(false))
			if err != nil {
				t.Fatalf("run binderprobe on %s: %v\nstdout:\n%s\nstderr:\n%s", b.name, err, stdout, stderr)
			}
			if code == 0 {
				t.Fatalf("binderprobe on %s exited with 0 without the option\nstdout:\n%s", b.name, stdout)
			}
			// The probe prints the Go text of the errno, not the name, so the
			// text of ENODEV is "no such device".
			const want = "mount binder on /dev/binderfs: no such device"
			if !strings.Contains(stderr, want) {
				t.Errorf("stderr lacks %q on %s; stderr:\n%s", want, b.name, stderr)
			}
			if strings.Contains(stdout, "BINDERPROBE-DONE") {
				t.Errorf("the probe finished on %s without the option; stdout:\n%s", b.name, stdout)
			}
		})
	}
}

// androidImage is the Android 16 image of the servicemanager gate.
const androidImage = "redroid/redroid:16.0.0_64only-latest"

// androidLinkerEnv is the library path of the Android programs. binderboot
// gives the same path to servicemanager and to service.
const androidLinkerEnv = "LD_LIBRARY_PATH=/system/lib64/bootstrap:/system/lib64"

// androidBootScript is the entrypoint of the gate. It copies binderboot from
// the bind mount to /dev and runs the copy. Regular files of a Windows bind
// mount show mode 0644, so the copy gets mode 0755 first. A static Go program
// has no ELF interpreter, so it does not start through linker64.
const androidBootScript = "/system/bin/bootstrap/linker64 /system/bin/toybox cp /boot/binderboot /dev/binderboot && " +
	"/system/bin/bootstrap/linker64 /system/bin/toybox chmod 0755 /dev/binderboot && " +
	"exec /dev/binderboot"

// androidSpec returns the guest of the servicemanager gate. The bind mount at
// /boot holds binderboot, and the entrypoint runs it in place of init.
func androidSpec(bootDir string) guestSpec {
	return guestSpec{
		plat:          autoPlatform(),
		image:         androidImage,
		entrypoint:    []string{"/system/bin/bootstrap/linker64", "/system/bin/sh", "-c", androidBootScript},
		entrypointSet: true,
		envv:          []string{androidLinkerEnv},
		mounts:        []gvx.Mount{{Kind: gvx.MountBind, HostPath: bootDir, GuestPath: "/boot"}},
		timeout:       30 * time.Minute,
	}
}

// TestE2EGateAndroidServiceManager runs unmodified Android servicemanager and
// service. The program binderboot starts both and prints BINDERBOOT-OK when
// the service manager is listed. Without androidDevices the binder mount fails.
func TestE2EGateAndroidServiceManager(t *testing.T) {
	if os.Getenv("GVX_E2E_OFFLINE") == "1" {
		t.Skip("registry tests are off (GVX_E2E_OFFLINE=1)")
	}
	if os.Getenv("GVX_E2E_ANDROID") != "1" {
		t.Skip("the Android gate runs only with GVX_E2E_ANDROID=1")
	}
	if hostArch() != "amd64" {
		t.Skipf("the Android image is amd64; this host runs %s", hostArch())
	}
	requireAutoPlatform(t)
	bootDir := filepath.Dir(acceptprog.BuildBinderBoot(t, hostArch()))

	t.Run("androidDevices", func(t *testing.T) {
		g := androidSpec(bootDir)
		g.androidDevices = true
		code, stdout, stderr := runGuest(t, g)
		if code != 0 {
			t.Fatalf("binderboot exit code = %d, want 0\nstdout:\n%s\nstderr:\n%s", code, stdout, stderr)
		}
		requireContains(t, "stdout", stdout, "BINDERBOOT-OK\n", "manager: [android.os.IServiceManager]")
	})
	t.Run("androidDevices off", func(t *testing.T) {
		code, stdout, stderr := runGuest(t, androidSpec(bootDir))
		if code != 1 {
			t.Fatalf("binderboot exit code = %d, want 1 without androidDevices\nstdout:\n%s\nstderr:\n%s", code, stdout, stderr)
		}
		requireContains(t, "stderr", stderr, "mount binder on /dev/binderfs")
		if strings.Contains(stdout, "BINDERBOOT-OK") {
			t.Errorf("binderboot printed BINDERBOOT-OK without androidDevices; stdout:\n%s", stdout)
		}
	})
}
