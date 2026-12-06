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

//go:build linux

package gvx

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"testing"
	"time"

	"z.gfire.dev/gvx/internal/xsys/unix"
	"z.gfire.dev/gvx/pkg/hostlockdown"
	"z.gfire.dev/gvx/pkg/seccomp"
	"z.gfire.dev/gvx/pkg/sentry/platform"
	"z.gfire.dev/gvx/runsc/boot/filter/config"
)

const (
	helperLockdownModeEnv   = "GVX_TEST_HELPER_LOCKDOWN_MODE"
	helperLockdownWorkerEnv = "GVX_TEST_HELPER_LOCKDOWN_WORKER"
)

func applyHelperChildTestLockdown(cfg Config, helperPIDs []int) error {
	_, err := hostlockdown.Apply(hostlockdown.Options{
		InstallSyscallFilter: func() error {
			// Mirror systrap's narrow SYS_WAITID rule without SYS_WAIT4: MatchAll
			// or SYS_TGKILL: MatchAll so helperChildSeccompRules proves itself.
			plat := platform.StaticSeccompInfo{
				PlatformName: "helper-lockdown-test",
				Filters: seccomp.MakeSyscallRules(map[uintptr]seccomp.SyscallRule{
					unix.SYS_WAITID: seccomp.PerArg{
						seccomp.EqualTo(unix.P_PID),
						seccomp.AnyValue{},
						seccomp.AnyValue{},
						seccomp.EqualTo(unix.WEXITED | unix.WNOHANG | unix.WNOWAIT),
					},
				}),
			}
			opt := config.Options{
				Platform:     plat,
				HostFS:       config.HostFSNone,
				ControllerFD: math.MaxUint32,
				ProcSelfFD:   math.MaxUint32,
				CgoEnabled:   cgoBuild,
			}
			rules, denyRules := config.Rules(opt)
			rules.Merge(embedderRules(cfg, false, false))
			if len(helperPIDs) > 0 {
				rules.Merge(helperChildSeccompRules(helperPIDs))
			}
			const runtimeThread = unix.CLONE_VM |
				unix.CLONE_FS |
				unix.CLONE_FILES |
				unix.CLONE_SIGHAND |
				unix.CLONE_SYSVSEM |
				unix.CLONE_THREAD
			const libcThread = runtimeThread |
				unix.CLONE_SETTLS |
				unix.CLONE_PARENT_SETTID |
				unix.CLONE_CHILD_CLEARTID
			rules.Remove(unix.SYS_CLONE)
			rules.Set(unix.SYS_CLONE, seccomp.Or{
				seccomp.PerArg{seccomp.EqualTo(runtimeThread)},
				seccomp.PerArg{seccomp.EqualTo(runtimeThread | unix.CLONE_SETTLS)},
				seccomp.PerArg{seccomp.EqualTo(libcThread)},
				seccomp.PerArg{seccomp.EqualTo(libcThread | unix.CLONE_DETACHED)},
			})
			if cgoBuild {
				rules.Remove(unix.SYS_CLONE3)
			}
			sets := []seccomp.RuleSet{
				{Rules: denyRules},
				{Rules: rules, Action: seccomp.Allow},
			}
			if cgoBuild {
				sets = append(sets, seccomp.RuleSet{
					Rules:  seccomp.MakeSyscallRules(map[uintptr]seccomp.SyscallRule{unix.SYS_CLONE3: seccomp.MatchAll{}}),
					Action: seccomp.ReturnError.Code(uint16(unix.ENOSYS)),
				})
			}
			sets = append(sets, seccomp.RuleSet{
				Rules:  rejectedRules(),
				Action: seccomp.ReturnError.Code(uint16(unix.EPERM)),
			})
			program := &seccomp.Program{
				RuleSets: sets,
				Options:  config.SeccompOptions(opt),
			}
			return program.Install(nil)
		},
	})
	return err
}

func TestHelperLockdownWorker(t *testing.T) {
	mode := os.Getenv(helperLockdownWorkerEnv)
	if mode == "" {
		return
	}
	_, _ = fmt.Fprintln(os.Stdout, "ready")
	switch mode {
	case "eof":
		_, _ = io.Copy(io.Discard, os.Stdin)
		os.Exit(0)
	case "block":
		time.Sleep(15 * time.Second)
		os.Exit(0)
	default:
		os.Exit(2)
	}
}

func startLockdownWorkerCmd(t *testing.T, workerMode string) (*exec.Cmd, io.WriteCloser, io.ReadCloser) {
	t.Helper()
	cmd := exec.Command(os.Args[0], "-test.run=^TestHelperLockdownWorker$")
	cmd.Env = append(os.Environ(), helperLockdownWorkerEnv+"="+workerMode)
	inPipe, err := cmd.StdinPipe()
	if err != nil {
		t.Fatalf("StdinPipe: %v", err)
	}
	outPipe, err := cmd.StdoutPipe()
	if err != nil {
		_ = inPipe.Close()
		t.Fatalf("StdoutPipe: %v", err)
	}
	if err := cmd.Start(); err != nil {
		_ = inPipe.Close()
		_ = outPipe.Close()
		t.Fatalf("Start worker(%s): %v", workerMode, err)
	}
	line, err := bufio.NewReader(outPipe).ReadString('\n')
	if err != nil || strings.TrimSpace(line) != "ready" {
		_ = inPipe.Close()
		_ = outPipe.Close()
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		t.Fatalf("worker(%s) readiness = (%q, %v), want ready", workerMode, line, err)
	}
	return cmd, inPipe, outPipe
}

func probeHostPidfdSupport() bool {
	fd, err := unix.PidfdOpen(os.Getpid(), 0)
	if err != nil {
		return false
	}
	defer unix.Close(fd)
	return unix.PidfdSendSignal(fd, 0, nil, 0) == nil
}

// TestHelperChildReapAndKillUnderLinuxSeccomp verifies that pre-lockdown helper
// children can be reaped with cmd.Wait(), force-killed with cmd.Process.Kill(),
// and closed via HelperProcess.Close() after Linux seccomp lockdown without
// triggering SIGSYS on waitid(P_PIDFD) or pidfd_send_signal.
func TestHelperChildReapAndKillUnderLinuxSeccomp(t *testing.T) {
	if mode := os.Getenv(helperLockdownModeEnv); mode != "" {
		runHelperLockdownSubprocess(t, mode)
		return
	}

	for _, mode := range []string{"unix-forward-wait", "unix-forward-kill", "extension-helper-close"} {
		t.Run(mode, func(t *testing.T) {
			if mode == "unix-forward-kill" && !probeHostPidfdSupport() {
				t.Skip("host kernel or container seccomp does not allow pidfd_open/pidfd_send_signal")
			}
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestHelperChildReapAndKillUnderLinuxSeccomp$", "-test.v")
			cmd.Env = append(os.Environ(),
				helperLockdownModeEnv+"="+mode,
				"GORACE=atexit_sleep_ms=0",
			)
			out, err := cmd.CombinedOutput()
			if err != nil {
				t.Fatalf("mode %s failed under Linux seccomp (expected clean exit without SIGSYS): %v\n%s", mode, err, out)
			}
		})
	}
}

func runHelperLockdownSubprocess(t *testing.T, mode string) {
	t.Helper()
	switch mode {
	case "unix-forward-wait":
		child, inPipe, outPipe := startLockdownWorkerCmd(t, "eof")
		cfg := Config{
			NetworkMode: NetModeNone,
			UnixForwards: []UnixForward{{
				GuestPath:  "/x.sock",
				HostSocket: "/tmp/nope.sock",
			}},
		}
		if err := applyHelperChildTestLockdown(cfg, nil); err != nil {
			_ = inPipe.Close()
			_ = outPipe.Close()
			_ = child.Process.Kill()
			_ = child.Wait()
			t.Fatalf("applyHelperChildTestLockdown: %v", err)
		}
		_ = inPipe.Close()
		_ = outPipe.Close()
		if err := child.Wait(); err != nil {
			t.Fatalf("child.Wait() after Linux seccomp lockdown: %v", err)
		}

	case "unix-forward-kill":
		child, inPipe, outPipe := startLockdownWorkerCmd(t, "block")
		cfg := Config{
			NetworkMode: NetModeNone,
			UnixForwards: []UnixForward{{
				GuestPath:  "/x.sock",
				HostSocket: "/tmp/nope.sock",
			}},
		}
		if err := applyHelperChildTestLockdown(cfg, nil); err != nil {
			_ = inPipe.Close()
			_ = outPipe.Close()
			_ = child.Process.Kill()
			_ = child.Wait()
			t.Fatalf("applyHelperChildTestLockdown: %v", err)
		}
		_ = inPipe.Close()
		_ = outPipe.Close()
		if err := child.Process.Kill(); err != nil {
			t.Fatalf("child.Process.Kill() after Linux seccomp lockdown: %v", err)
		}
		err := child.Wait()
		var exitErr *exec.ExitError
		if !errors.As(err, &exitErr) {
			t.Fatalf("killed child.Wait() = %v, want *exec.ExitError (SIGKILL)", err)
		}
		ws, ok := exitErr.ProcessState.Sys().(syscall.WaitStatus)
		if !ok || !ws.Signaled() || ws.Signal() != syscall.SIGKILL {
			t.Fatalf("killed child wait status = %v (signaled=%v sig=%v), want SIGKILL", exitErr.ProcessState, ok && ws.Signaled(), ws.Signal())
		}

	case "extension-helper-close":
		outR, outW, err := os.Pipe()
		if err != nil {
			t.Fatalf("os.Pipe: %v", err)
		}
		hp, err := spawnHelperProcess(context.Background(), HelperSpec{
			Name:   "lockdown-helper",
			Path:   os.Args[0],
			Args:   []string{"-test.run=^TestHelperLockdownWorker$"},
			Env:    append(os.Environ(), helperLockdownWorkerEnv+"=block"),
			Stdout: outW,
		})
		_ = outW.Close()
		if err != nil {
			_ = outR.Close()
			t.Fatalf("spawnHelperProcess: %v", err)
		}
		line, readErr := bufio.NewReader(outR).ReadString('\n')
		_ = outR.Close()
		if readErr != nil || strings.TrimSpace(line) != "ready" {
			_ = hp.Close()
			t.Fatalf("HelperProcess readiness = (%q, %v), want ready", line, readErr)
		}
		if err := applyHelperChildTestLockdown(Config{NetworkMode: NetModeNone}, []int{hp.PID()}); err != nil {
			_ = hp.Close()
			t.Fatalf("applyHelperChildTestLockdown: %v", err)
		}
		if err := hp.Close(); err != nil {
			t.Fatalf("HelperProcess.Close() after Linux seccomp lockdown: %v", err)
		}

	default:
		t.Fatalf("unknown mode %q", mode)
	}
}
