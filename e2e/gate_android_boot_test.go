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
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"testing"
	"time"

	"z.gfire.dev/gvx/pkg/gvx"
	"z.gfire.dev/gvx/pkg/oci"
)

const (
	// androidBootRelease is the kernel release that an Android guest sees.
	androidBootRelease = "5.4.289-gvisor"
	// androidBootMinPackages is the least number of packages that the guest lists.
	androidBootMinPackages = 100
	// androidBootTimeout is the longest wait for sys.boot_completed.
	androidBootTimeout = 10 * time.Minute
	// androidBootPoll is the wait between two boot probes.
	androidBootPoll = 5 * time.Second
	// androidBootSettle is the wait between the boot and the gate probes. The
	// provisioning row needs the probes at least 30 s after the boot.
	androidBootSettle = 30 * time.Second
	// androidBootStopWait is the longest wait for rungvx run to exit after rungvx stop.
	androidBootStopWait = 30 * time.Second
	// androidBootTailLines is the number of log lines that a failure prints.
	androidBootTailLines = 200
)

// bootCheck is one row of the boot gate table. It runs cmd in the guest and
// passes the standard output of cmd to holds. A row with internet needs the
// network of the host. A row with anyExit reads its output when cmd fails.
type bootCheck struct {
	name     string
	cmd      []string
	holds    func(out string) error
	internet bool
	anyExit  bool
}

// gateRecordScript records 3 s of H.264 video. It prints size:nonempty when the
// file has bytes. It prints the first four bytes of the file after head:.
const gateRecordScript = `/system/bin/toybox rm -f /data/local/tmp/gate.h264
/system/bin/screenrecord --output-format=h264 /data/local/tmp/gate.h264 &
pid=$!
/system/bin/toybox sleep 3
kill -INT $pid
wait $pid
if [ -s /data/local/tmp/gate.h264 ]; then echo size:nonempty; fi
echo "head:$(/system/bin/toybox od -A n -t x1 -N 4 /data/local/tmp/gate.h264)"
`

// gateTCPScript writes an HTTP request to a file. Then it sends the request
// to 1.1.1.1 from UID 10050 and prints the first line of the reply.
const gateTCPScript = `printf 'GET / HTTP/1.0\r\nHost: 1.1.1.1\r\n\r\n' > /data/local/tmp/req.txt && chmod 644 /data/local/tmp/req.txt && /system/xbin/su 10050 /system/bin/sh -c "toybox timeout 15 toybox nc 1.1.1.1 80 < /data/local/tmp/req.txt | head -1"`

// androidBootChecks returns the rows of the boot gate table. The first word of
// each cmd is an absolute path, because the search path of exec has no
// /system/bin.
func androidBootChecks() []bootCheck {
	return []bootCheck{
		{
			name: "packages",
			cmd:  []string{"/system/bin/pm", "list", "packages"},
			holds: func(out string) error {
				if n := countLinesWithPrefix(out, "package:"); n < androidBootMinPackages {
					return fmt.Errorf("%d lines start with package:, want at least %d", n, androidBootMinPackages)
				}
				return nil
			},
		},
		{
			name: "services",
			cmd:  []string{"/system/bin/getprop"},
			holds: func(out string) error {
				if line := lineContaining(out, "[restarting]"); line != "" {
					return fmt.Errorf("a service restarts: %q", line)
				}
				return nil
			},
		},
		{
			name: "crashes",
			cmd:  []string{"/system/bin/logcat", "-d", "-b", "crash"},
			holds: func(out string) error {
				if line := lineContaining(out, "FATAL"); line != "" {
					return fmt.Errorf("the crash log has a FATAL line: %q", line)
				}
				return nil
			},
		},
		{
			name: "activity",
			cmd:  []string{"/system/bin/dumpsys", "activity", "activities"},
			holds: func(out string) error {
				line := lineContaining(out, "topResumedActivity")
				if line == "" {
					return errors.New("no line names topResumedActivity")
				}
				if !strings.Contains(line, "launcher3") {
					return fmt.Errorf("topResumedActivity lacks launcher3: %q", line)
				}
				return nil
			},
		},
		{
			name: "kernel",
			cmd:  []string{"/system/bin/uname", "-r"},
			holds: func(out string) error {
				if got := strings.TrimSpace(out); got != androidBootRelease {
					return fmt.Errorf("release = %q, want %q", got, androidBootRelease)
				}
				return nil
			},
		},
		{
			name: "codecs",
			cmd:  []string{"/system/bin/dumpsys", "media.player"},
			holds: func(out string) error {
				if !strings.Contains(out, "c2.android.avc.encoder") {
					return errors.New("no line names c2.android.avc.encoder")
				}
				return nil
			},
		},
		{
			name: "recording",
			cmd:  []string{"/system/bin/sh", "-c", gateRecordScript},
			holds: func(out string) error {
				if !strings.Contains(out, "size:nonempty") {
					return errors.New("gate.h264 is empty or missing")
				}
				head := strings.TrimPrefix(lineWithPrefix(out, "head:"), "head:")
				if got := strings.TrimSpace(head); got != "00 00 00 01" {
					return fmt.Errorf("first four bytes = %q, want 00 00 00 01", got)
				}
				return nil
			},
		},
		{
			name: "provisioning",
			cmd:  []string{"/system/bin/logcat", "-d", "-b", "main"},
			holds: func(out string) error {
				if line := lineContaining(out, "onProvisioningFailure"); line != "" {
					return fmt.Errorf("provisioning failed: %q", line)
				}
				return nil
			},
		},
		{
			name: "rules",
			cmd:  []string{"/system/bin/logcat", "-d", "-b", "main"},
			holds: func(out string) error {
				if line := lineContaining(out, "Error adding IPv4 rule"); line != "" {
					return fmt.Errorf("netd cannot add a rule: %q", line)
				}
				return nil
			},
		},
		{
			name: "table",
			cmd:  []string{"/system/bin/ip", "route", "show", "table", "1002"},
			holds: func(out string) error {
				if !strings.Contains(out, "default via") {
					return errors.New("table 1002 has no default via route")
				}
				return nil
			},
		},
		{
			name:     "dns",
			cmd:      []string{"/system/bin/ping", "-c", "1", "-W", "3", "dns.google"},
			internet: true,
			anyExit:  true,
			holds: func(out string) error {
				// ping exits 1 without a reply. Only the first line matters.
				// dns.google has two IPv4 addresses, and the order of the
				// answers changes, so either address shows a resolved name.
				line := firstLine(out)
				if !strings.Contains(line, "(8.8.8.8)") && !strings.Contains(line, "(8.8.4.4)") {
					return fmt.Errorf("first line lacks (8.8.8.8) and (8.8.4.4): %q", line)
				}
				return nil
			},
		},
		{
			name:     "tcp",
			cmd:      []string{"/system/bin/sh", "-c", gateTCPScript},
			internet: true,
			holds: func(out string) error {
				if lineWithPrefix(out, "HTTP/1.") == "" {
					return errors.New("no reply line starts with HTTP/1.")
				}
				return nil
			},
		},
		{
			name:     "validation",
			cmd:      []string{"/system/bin/dumpsys", "connectivity"},
			internet: true,
			holds: func(out string) error {
				if !strings.Contains(out, "IS_VALIDATED") {
					return errors.New("no network has IS_VALIDATED")
				}
				return nil
			},
		},
	}
}

// TestE2EGateAndroidBoot starts the Android 16 image on the hardware backend.
// It waits for sys.boot_completed. Then it runs the rows of androidBootChecks.
// The rows that need the internet skip when the registry is unreachable, and
// fail when GVX_E2E_REQUIRE_NETWORK is set. It runs only with
// GVX_E2E_ANDROID=1.
func TestE2EGateAndroidBoot(t *testing.T) {
	plat := skipUnlessAndroidGate(t)
	rungvx, sock := bootAndroidGate(t, plat, "e2e-android", "androidboot.use_memfd=true")
	runGateChecks(t, rungvx, sock, androidBootChecks())
}

// skipUnlessAndroidGate skips the test unless GVX_E2E_ANDROID=1 selects the
// Android gates, GVX_E2E_OFFLINE is not 1, and the host runs amd64 with whpx or
// hvf. It also skips the test when the hypervisor does not start for a
// documented reason. It returns the platform of the host, so the boot uses the
// platform that the skip accepted.
func skipUnlessAndroidGate(t *testing.T) gvx.PlatformType {
	t.Helper()
	if os.Getenv("GVX_E2E_ANDROID") != "1" {
		t.Skip("the Android gates run only with GVX_E2E_ANDROID=1")
	}
	if os.Getenv("GVX_E2E_OFFLINE") == "1" {
		t.Skip("registry tests are off (GVX_E2E_OFFLINE=1)")
	}
	if hostArch() != "amd64" {
		t.Skipf("the Android image is amd64; this host runs %s", hostArch())
	}
	plat := resolvedAutoPlatform()
	if plat != gvx.PlatformWHPX && plat != gvx.PlatformHVF {
		t.Skipf("the Android gates run on whpx or hvf; this host resolves to %s", plat)
	}
	requireAutoPlatform(t)
	return plat
}

// bootAndroidGate starts the Android image on plat with the Android devices and
// the boot arguments bootArgs, under the sandbox name name. It waits until
// sys.boot_completed is 1, and then for androidBootSettle. It returns the path
// of rungvx and the control socket of the sandbox. A cleanup stops the sandbox.
func bootAndroidGate(t *testing.T, plat gvx.PlatformType, name string, bootArgs ...string) (string, string) {
	t.Helper()
	rungvx := toolPath(t, rungvxPkg)
	cache := sharedCacheDir(t)
	sock := controlSocketSpecForE2E(t, name+".sock")

	ctx, cancel := context.WithCancel(context.Background())
	args := []string{
		"run",
		"-platform=" + string(plat),
		"-android-devices",
		"-cache-dir=" + cache,
		"--name=" + name,
		"-S", sock,
		androidImage,
	}
	cmd := exec.CommandContext(ctx, rungvx, append(args, bootArgs...)...)
	stdout := newOutputLog()
	stderr := newOutputLog()
	cmd.Stdout = stdout
	cmd.Stderr = stderr

	start := time.Now()
	if err := cmd.Start(); err != nil {
		cancel()
		t.Fatalf("start rungvx run: %v", err)
	}
	exited := make(chan struct{})
	var waitErr error
	go func() {
		waitErr = cmd.Wait()
		close(exited)
	}()
	t.Cleanup(func() {
		defer cancel()
		if t.Failed() {
			gateDumpLogs(t, rungvx, sock)
		}
		if out, err := gateRun(rungvx, "stop", "-S", sock); err != nil {
			t.Logf("rungvx stop: %v (stdout %q)", err, out)
		}
		select {
		case <-exited:
		case <-time.After(androidBootStopWait):
			t.Logf("rungvx run did not exit within %s after rungvx stop; killing it", androidBootStopWait)
			_ = cmd.Process.Kill()
			<-exited
		}
	})

	bootDeadline := start.Add(androidBootTimeout)
	booted := false
	var bootTime time.Duration
	lastProbe := "no probe ran"
	poll := time.NewTimer(androidBootPoll)
	defer poll.Stop()
	for !booted {
		if time.Now().After(bootDeadline) {
			t.Fatalf("sys.boot_completed did not reach 1 within %s; last probe: %s", androidBootTimeout, lastProbe)
		}
		poll.Reset(androidBootPoll)
		select {
		case <-exited:
			t.Fatalf("rungvx run exited before the boot completed: %v\nstdout:\n%s\nstderr:\n%s", waitErr, stdout.String(), stderr.String())
		case <-poll.C:
		}
		out, errS, code := runTool(t, rungvx, "exec", "-S", sock, "--", "/system/bin/getprop", "sys.boot_completed")
		lastProbe = fmt.Sprintf("exit %d, stdout %q, stderr %q", code, out, errS)
		if code == 0 && strings.TrimSpace(out) == "1" {
			booted = true
			bootTime = time.Since(start)
		}
	}
	t.Logf("boot time: %s (start of rungvx run to sys.boot_completed=1)", bootTime.Round(time.Millisecond))

	if out, err := gateRun(rungvx, "images", "-arch="+hostArch(), "-cache-dir="+cache, "--format", "json", androidImage); err != nil {
		t.Logf("image manifest digest unavailable: %v", err)
	} else {
		// rungvx images --format json prints one object, not an array.
		var row struct {
			Digest string `json:"Digest"`
		}
		if err := json.NewDecoder(strings.NewReader(out)).Decode(&row); err != nil || row.Digest == "" {
			t.Logf("image manifest digest unavailable: rungvx images printed %q (%v)", out, err)
		} else {
			t.Logf("image %s manifest digest: %s", androidImage, row.Digest)
		}
	}

	select {
	case <-exited:
		t.Fatalf("rungvx run exited before the gate probes: %v\nstdout:\n%s\nstderr:\n%s", waitErr, stdout.String(), stderr.String())
	case <-time.After(androidBootSettle):
	}
	return rungvx, sock
}

// runGateChecks runs each row of checks in the sandbox of sock, and reports each
// row that does not hold. It skips each row that needs the internet when the
// registry is unreachable, and GVX_E2E_REQUIRE_NETWORK makes that a failure.
func runGateChecks(t *testing.T, rungvx, sock string, checks []bootCheck) {
	t.Helper()
	netSkip, netChecked := "", false
	for _, bc := range checks {
		if bc.internet {
			if !netChecked {
				netSkip, netChecked = gateInternetSkip(t), true
			}
			if netSkip != "" {
				t.Logf("gate %s: skipped: %s", bc.name, netSkip)
				continue
			}
		}
		out, errS, code := runTool(t, rungvx, append([]string{"exec", "-S", sock, "--"}, bc.cmd...)...)
		if code != 0 && !bc.anyExit {
			t.Errorf("gate %s: exec exit %d, stdout:\n%s\nstderr:\n%s", bc.name, code, out, errS)
			continue
		}
		if err := bc.holds(out); err != nil {
			t.Errorf("gate %s failed: %v\noutput:\n%s", bc.name, err, out)
			continue
		}
		t.Logf("gate %s: holds", bc.name)
	}
}

// gateRun runs rungvx with args and returns the standard output. The error
// text holds the standard error. Unlike runTool, it does not end the test, so
// a cleanup or a failure path can call it.
func gateRun(rungvx string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	var stdout, stderr bytes.Buffer
	cmd := exec.CommandContext(ctx, rungvx, args...)
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return stdout.String(), fmt.Errorf("%w: %s", err, strings.TrimSpace(stderr.String()))
	}
	return stdout.String(), nil
}

// gateDumpLogs logs the last lines of dmesg and of logcat. The test calls it
// after a failure, while the sandbox still runs.
func gateDumpLogs(t *testing.T, rungvx, sock string) {
	t.Helper()
	if out, err := gateRun(rungvx, "dmesg", "-S", sock, "--tail", strconv.Itoa(androidBootTailLines)); err != nil {
		t.Logf("rungvx dmesg failed: %v", err)
	} else {
		t.Logf("last %d lines of dmesg:\n%s", androidBootTailLines, out)
	}
	out, err := gateRun(rungvx, "exec", "-S", sock, "--", "/system/bin/logcat", "-d")
	if err != nil {
		t.Logf("logcat -d failed: %v", err)
		return
	}
	t.Logf("last %d lines of logcat -d:\n%s", androidBootTailLines, lastLines(out, androidBootTailLines))
}

// lastLines returns the last n lines of text.
func lastLines(text string, n int) string {
	lines := strings.Split(strings.TrimRight(text, "\n"), "\n")
	if len(lines) > n {
		lines = lines[len(lines)-n:]
	}
	return strings.Join(lines, "\n")
}

// lineContaining returns the first line of text that contains substr. It
// returns an empty string when no line contains substr.
func lineContaining(text, substr string) string {
	for line := range strings.SplitSeq(text, "\n") {
		if strings.Contains(line, substr) {
			return strings.TrimRight(line, "\r")
		}
	}
	return ""
}

// countLinesWithPrefix counts the lines of text that start with prefix. Spaces
// at both ends of each line are not part of the comparison.
func countLinesWithPrefix(text, prefix string) int {
	n := 0
	for line := range strings.SplitSeq(text, "\n") {
		if strings.HasPrefix(strings.TrimSpace(line), prefix) {
			n++
		}
	}
	return n
}

// lineWithPrefix returns the first line of text that starts with prefix, after
// the spaces at both ends of the line are removed. It returns an empty string
// when no line starts with prefix.
func lineWithPrefix(text, prefix string) string {
	for line := range strings.SplitSeq(text, "\n") {
		if trimmed := strings.TrimSpace(line); strings.HasPrefix(trimmed, prefix) {
			return trimmed
		}
	}
	return ""
}

// firstLine returns the first line of text without its line end.
func firstLine(text string) string {
	line, _, _ := strings.Cut(text, "\n")
	return strings.TrimRight(line, "\r")
}

// gateInternetSkip returns the reason that the rows which need the internet
// skip. It returns an empty string when the rows run. It probes the registry
// as requireRegistry does. It fails the test, and does not skip, when
// GVX_E2E_REQUIRE_NETWORK is set and the registry is unreachable.
func gateInternetSkip(t *testing.T) string {
	t.Helper()
	if os.Getenv("GVX_E2E_OFFLINE") == "1" {
		return "registry tests are off (GVX_E2E_OFFLINE=1)"
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, oci.DefaultRegistryBaseURL+"/v2/", nil)
	if err != nil {
		t.Fatalf("build registry probe request: %v", err)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		if os.Getenv("GVX_E2E_REQUIRE_NETWORK") != "" {
			t.Fatalf("registry %s unreachable: %v", oci.DefaultRegistryBaseURL, err)
		}
		return fmt.Sprintf("registry %s unreachable: %v", oci.DefaultRegistryBaseURL, err)
	}
	if err := resp.Body.Close(); err != nil {
		t.Fatalf("close registry probe response: %v", err)
	}
	return ""
}
