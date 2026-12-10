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
	"fmt"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"z.gfire.dev/gvx/internal/acceptprog"
	"z.gfire.dev/gvx/pkg/gvx"
)

// runParityProbe runs the parityprobe guest with args and returns the exit
// code and the standard output. The guest has no image, so it needs no
// registry.
func runParityProbe(t *testing.T, b gateBackend, bin string, allowSUID bool, args ...string) (int, string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	var out, errOut bytes.Buffer
	sb, err := gvx.New(ctx, gvx.Config{
		Platform:            b.plat,
		NetworkMode:         gvx.NetModeNone,
		OCICacheDir:         t.TempDir(),
		BinaryPath:          bin,
		Argv:                append([]string{"/bin/app"}, args...),
		AllowSUID:           allowSUID,
		Stdout:              &out,
		Stderr:              &errOut,
		DisableHostLockdown: true,
	})
	skipWhenFixedAddressRefused(t, "New(parityprobe)", err)
	closed := false
	defer func() {
		if !closed {
			if err := sb.Close(); err != nil {
				t.Errorf("Close: %v", err)
			}
		}
	}()
	code, runErr := sb.Run(ctx)
	closeErr := sb.Close()
	closed = true
	logParityProbeOutput(t.Logf, out.String(), errOut.String(), runErr)
	if closeErr != nil {
		t.Errorf("Close: %v", closeErr)
	}
	skipWhenFixedAddressRefused(t, "Run(parityprobe)", runErr)
	return code, out.String()
}

func logParityProbeOutput(logf func(string, ...any), stdout, stderr string, runErr error) {
	if stderr != "" {
		logf("guest stderr:\n%s", stderr)
	}
	if runErr != nil && stdout != "" {
		logf("guest stdout before error:\n%s", stdout)
	}
}

func TestLogParityProbeOutput(t *testing.T) {
	var logs []string
	logf := func(format string, args ...any) {
		logs = append(logs, fmt.Sprintf(format, args...))
	}
	logParityProbeOutput(logf, "START check-1\nPASS check-1\nSTART check-2\n", "stderr line\n", context.DeadlineExceeded)
	joined := strings.Join(logs, "\n")
	if !strings.Contains(joined, "stderr line") || !strings.Contains(joined, "START check-2") {
		t.Fatalf("expected stderr and stdout transcript in logs, got:\n%s", joined)
	}

	var stderrOnlyLogs []string
	logParityProbeOutput(func(format string, args ...any) {
		stderrOnlyLogs = append(stderrOnlyLogs, fmt.Sprintf(format, args...))
	}, "DONE\n", "warning line\n", nil)
	if len(stderrOnlyLogs) != 1 || !strings.Contains(stderrOnlyLogs[0], "warning line") || strings.Contains(stderrOnlyLogs[0], "DONE") {
		t.Fatalf("expected only stderr logged on clean run, got: %v", stderrOnlyLogs)
	}

	var okLogs []string
	logParityProbeOutput(func(format string, args ...any) {
		okLogs = append(okLogs, fmt.Sprintf(format, args...))
	}, "DONE\n", "", nil)
	if len(okLogs) != 0 {
		t.Fatalf("logged %d entries on clean run without stderr, want 0: %v", len(okLogs), okLogs)
	}
}

// TestE2ERunscParityKernelFeatures checks the guest kernel features that
// runsc gives a container and that systemd, runc, and dockerd use.
func TestE2ERunscParityKernelFeatures(t *testing.T) {
	bin := acceptprog.BuildParityProbe(t, runtime.GOARCH)
	want := []string{
		"tmpfs-percent-size", "cgroup2-mounted", "mqueue-mounted", "mq-open",
		"dev-fuse", "dev-net-tun", "uevent-socket", "loopback-named",
		"new-netns-has-lo", "pivot-root", "keyring-link", "overlay-dentry-cache", "mnt-ns-setns",
		"link-conf-directories", "link-named-like-conf-directory", "bridge-port-hairpin", "link-stats64", "ip-tables-names", "bridge-nf-call-iptables",
		"netlink-cap-ack-and-echo", "bridge-port-isolated", "cgroup2-k3s-control-files",
		"netlink-rule-groups", "inotify-small-read", "tun-vnet-hdr", "tun-multi-queue", "netlink-route-groups",
	}
	for _, b := range fixedAddressBackends() {
		t.Run(b.name, func(t *testing.T) {
			requireFixedAddressBackend(t, b)
			code, out := runParityProbe(t, b, bin, false, "checks")
			if code != 0 || !strings.Contains(out, "DONE") {
				t.Fatalf("parityprobe checks exited with %d\n%s", code, out)
			}
			for _, name := range want {
				if !strings.Contains(out, "PASS "+name+"\n") {
					t.Errorf("check %s did not pass", name)
				}
			}
			if strings.Contains(out, "FAIL ") {
				t.Errorf("failed checks:\n%s", out)
			}
		})
	}
}

// TestE2EMemoryCgroupLimits checks memory.stat and the enforcement of
// memory.max for a cgroup that the guest creates, as runc does for a container.
// The guest has no image, so it needs no registry.
func TestE2EMemoryCgroupLimits(t *testing.T) {
	bin := acceptprog.BuildParityProbe(t, runtime.GOARCH)
	want := []string{
		"memcg-stat-counts-anonymous-memory", "memcg-under-limit-keeps-task", "memcg-over-limit-kills-task",
		"memcg-over-limit-kills-largest-task-only", "memcg-oom-group-kills-every-task",
		"memcg-kill-counts-in-cgroup-of-victim", "memcg-oom-group-of-child-kills-its-tasks",
		"memcg-kill-writes-the-oom-report-to-the-kernel-log",
	}
	for _, b := range fixedAddressBackends() {
		t.Run(b.name, func(t *testing.T) {
			requireFixedAddressBackend(t, b)
			code, out := runParityProbe(t, b, bin, false, "memcg")
			if code != 0 || !strings.Contains(out, "DONE") {
				t.Fatalf("parityprobe memcg exited with %d\n%s", code, out)
			}
			for _, name := range want {
				if !strings.Contains(out, "PASS "+name+"\n") {
					t.Errorf("check %s did not pass\n%s", name, out)
				}
			}
		})
	}
}

// TestE2EMemoryCgroupIdleUsage records the memory that memory.stat shows for an
// idle Go process in a cgroup, and it fails when the unreclaimable part is more
// than a typical container limit leaves room for. The enforcer of memory.max
// compares that part with the limit, so a Go process such as runc init must
// stay far below limits like 64m. Run it with -v to see the numbers.
func TestE2EMemoryCgroupIdleUsage(t *testing.T) {
	bin := acceptprog.BuildParityProbe(t, runtime.GOARCH)
	const maxIdle = 48 << 20
	for _, b := range fixedAddressBackends() {
		t.Run(b.name, func(t *testing.T) {
			requireFixedAddressBackend(t, b)
			code, out := runParityProbe(t, b, bin, false, "memcg-idle")
			if code != 0 || !strings.Contains(out, "DONE") {
				t.Fatalf("parityprobe memcg-idle exited with %d\n%s", code, out)
			}
			t.Logf("idle Go process on %s: %s", b.name, strings.TrimSpace(strings.SplitN(out, "DONE", 2)[0]))
			var anon, shmem uint64
			for _, f := range strings.Fields(out) {
				if k, v, ok := strings.Cut(f, "="); ok && (k == "anon" || k == "shmem") {
					n, err := strconv.ParseUint(v, 10, 64)
					if err != nil {
						t.Fatalf("parse %s: %v", f, err)
					}
					if k == "anon" {
						anon = n
					} else {
						shmem = n
					}
				}
			}
			if anon == 0 || anon+shmem > maxIdle {
				t.Errorf("idle Go process: anon + shmem = %d bytes, want between 1 and %d", anon+shmem, maxIdle)
			}
		})
	}
}

// TestE2ERebootStopsSandbox checks that reboot(2) in the guest ends the run
// while another guest process sleeps. A power off ends it with status 0, and a
// restart ends it as if SIGHUP killed init.
func TestE2ERebootStopsSandbox(t *testing.T) {
	bin := acceptprog.BuildParityProbe(t, runtime.GOARCH)
	for _, b := range fixedAddressBackends() {
		t.Run(b.name, func(t *testing.T) {
			requireFixedAddressBackend(t, b)
			for _, tc := range []struct {
				mode     string
				wantCode int
			}{
				{mode: "poweroff", wantCode: 0},
				{mode: "restart", wantCode: 128 + 1},
			} {
				start := time.Now()
				code, out := runParityProbe(t, b, bin, false, tc.mode)
				if code != tc.wantCode || strings.Contains(out, "FAIL") {
					t.Errorf("%s: exit code %d, want %d\n%s", tc.mode, code, tc.wantCode, out)
				}
				if took := time.Since(start); took > 30*time.Second {
					t.Errorf("%s: the run took %v; the sleeping child kept it alive", tc.mode, took)
				}
			}
		})
	}
}

// TestE2EAllowSUID checks that the guest obeys the set-user-ID bit only when
// Config.AllowSUID is set, as runsc does with --allow-suid.
func TestE2EAllowSUID(t *testing.T) {
	bin := acceptprog.BuildParityProbe(t, runtime.GOARCH)
	for _, b := range fixedAddressBackends() {
		t.Run(b.name, func(t *testing.T) {
			requireFixedAddressBackend(t, b)
			for _, tc := range []struct {
				allow bool
				want  string
			}{
				{allow: false, want: "uid=1000 euid=1000"},
				{allow: true, want: "uid=1000 euid=0"},
			} {
				code, out := runParityProbe(t, b, bin, tc.allow, "euid")
				if code != 0 || !strings.Contains(out, tc.want) {
					t.Errorf("AllowSUID=%t: exit code %d, output %q, want %q", tc.allow, code, out, tc.want)
				}
			}
		})
	}
}
