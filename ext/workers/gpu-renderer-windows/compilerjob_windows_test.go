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

package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
	"unsafe"

	"github.com/ironpark/ggfx/virgl/proto"
	"golang.org/x/sys/windows"
	"z.gfire.dev/gvx/ext/extensions/gpu/gpuproto"
	"z.gfire.dev/gvx/pkg/gvx/helperhandles"
)

// untrustedIntegrity is the SID of the untrusted integrity level.
const untrustedIntegrity = "S-1-16-0"

// requireUntrusted fails the test unless the process pid runs at the untrusted integrity level.
func requireUntrusted(t *testing.T, pid uint32) {
	t.Helper()
	proc, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		t.Fatalf("open the compiler process %d: %v", pid, err)
	}
	defer windows.CloseHandle(proc)
	if got := integrityOf(t, proc); got != untrustedIntegrity {
		t.Errorf("the compiler process %d runs at integrity level %s, want %s", pid, got, untrustedIntegrity)
	}
}

// TestCompilerRetriesInANewProcess gives the compiler a role that exits during each compile of its first
// process. The client tries the text again in a new process, so the pipeline draws, and the device
// records no failure. A second draw takes both stages from the bytecode cache.
func TestCompilerRetriesInANewProcess(t *testing.T) {
	cl, logs := newTestCompiler(t, compilerExitFirstRole, func(cfg *compilerConfig) {
		dir, log := cfg.dir, cfg.log
		cfg.log = func(kind, format string, args ...any) {
			log(kind, format, args...)
			if kind != "compiler end" {
				return
			}
			if err := os.WriteFile(filepath.Join(dir, firstEndFile), nil, 0o644); err != nil {
				t.Errorf("write the file of the role: %v", err)
			}
		}
	})
	spy := &compileSpy{compile: cl.compile}
	f := startFamily(t, spy.option)
	for i := range 2 {
		if err, _ := f.draw(t, trianglePath, 2*(compilerTimeLimit+waitSlack), cl.close); err != nil {
			t.Fatalf("draw %d: %v", i, err)
		}
	}
	if starts, requests := cl.compilerCounts(); starts != 2 || requests != 3 {
		t.Errorf("%d requests in %d processes, want two tries of the vertex text and one pixel text in 2 processes", requests, starts)
	}
	if n := spy.count(spy.first("vs_5_0")); n != 1 {
		t.Errorf("the device compiled the vertex text %d times, want 1", n)
	}
	if n := logs.count("compiler end"); n != 1 {
		t.Errorf("%d end lines in the log %q, want 1", n, logs.all())
	}
}

// TestCompilerCannotOpenItsParent runs a role of the compiler process that opens its parent, the test
// process, with the rights to change or end it. The compiler process runs at the untrusted integrity
// level, so the label of the parent refuses it.
func TestCompilerCannotOpenItsParent(t *testing.T) {
	cl, logs := newTestCompiler(t, compilerOpenParentRole, nil)
	_, err := cl.compile(smallText, "main", "ps_5_0")
	if want := fmt.Sprintf("open the parent %d: access denied", os.Getpid()); err == nil || err.Error() != want {
		t.Fatalf("the role of the compiler process: %v, want %q", err, want)
	}
	requireUntrusted(t, compilerPID(t, logs))
}

// TestWorkerCompilerCannotOpenTheWorker runs the worker with the spawn of a sandbox, so the worker has
// the low integrity level. Its compiler process has a role that opens its parent, the worker. A depth
// texture needs the built-in clear, so its create starts the compiler process. The role must not open
// the worker.
func TestWorkerCompilerCannotOpenTheWorker(t *testing.T) {
	c, sp, err := startRealClientEnv(t, gpuproto.ModeVirgl, []string{testCompilerRoleEnv + "=" + compilerOpenParentRole})
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	pid := c.PID()
	ctx := context.Background()
	if err := c.CreateContext(ctx, 1, gpuproto.CapsetVirgl2, "test"); err != nil {
		t.Fatalf("CreateContext: %v", err)
	}
	depth := gpuproto.ResourceCreate{
		CtxID: 1, ResID: 1, Target: proto.TargetTexture2D, Format: proto.FormatS8UintZ24Unorm,
		Bind: proto.BindDepthStencil, Width: 16, Height: 16, Depth: 1, ArraySize: 1, Size: 16 * 16 * 4,
	}
	if blob, err := c.CreateResource(ctx, depth); err == nil {
		_ = blob.Shm.Close()
		t.Fatal("the worker created a depth texture, although the role of its compiler process compiles nothing")
	}
	waitLine(t, &sp.logs, "open the parent ")
	if want := fmt.Sprintf("open the parent %d: access denied", pid); sp.logs.count(want) == 0 {
		t.Fatalf("no log line holds %q; log %q", want, sp.logs.all())
	}
	requireUntrusted(t, compilerPID(t, &sp.logs))
	if err := c.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	sp.waitExit(pid)
}

// waitLine waits for a line of logs that holds want. It fails the test after waitLong.
func waitLine(t *testing.T, logs *lineLog, want string) {
	t.Helper()
	deadline := time.Now().Add(waitLong)
	for logs.count(want) == 0 {
		if time.Now().After(deadline) {
			t.Fatalf("no log line holds %q; log %q", want, logs.all())
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// TestCompilerPipesAreNotInheritable verifies that the worker ends of the two pipes of a compiler
// process are not inheritable. A later start in the worker cannot give them to another child.
func TestCompilerPipesAreNotInheritable(t *testing.T) {
	cl, _ := newTestCompiler(t, "worker", nil)
	if _, err := cl.compile(smallText, "main", "ps_5_0"); err != nil {
		t.Fatalf("compile: %v", err)
	}
	cl.mu.Lock()
	p := cl.proc
	cl.mu.Unlock()
	if p == nil {
		t.Fatal("no compiler process runs after the compile")
	}
	getInfo := windows.NewLazySystemDLL("kernel32.dll").NewProc("GetHandleInformation")
	for _, f := range []*os.File{p.requests, p.pipe} {
		var flags uint32
		if r1, _, err := getInfo.Call(f.Fd(), uintptr(unsafe.Pointer(&flags))); r1 == 0 {
			t.Fatalf("GetHandleInformation of %s: %v", f.Name(), err)
		}
		if flags&windows.HANDLE_FLAG_INHERIT != 0 {
			t.Errorf("the handle of %s is inheritable (flags %#x)", f.Name(), flags)
		}
	}
}

// clientChild is the test binary in compilerClientRole, with pipes to its standard input and output.
type clientChild struct {
	cmd   *exec.Cmd
	in    io.WriteCloser
	lines chan string

	mu   sync.Mutex
	seen []string
}

// startClientChild starts the test binary in compilerClientRole. Its compiler process has the role
// compilerRole. The cleanup of the test closes the input of the child and waits for its end.
func startClientChild(t *testing.T, compilerRole string) *clientChild {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(exe)
	cmd.Env = []string{"SystemRoot=" + os.Getenv("SystemRoot"), workerRoleEnv + "=" + compilerClientRole, testCompilerRoleEnv + "=" + compilerRole}
	cmd.Dir = t.TempDir()
	cmd.SysProcAttr = &syscall.SysProcAttr{CreationFlags: windows.CREATE_NO_WINDOW}
	in, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatalf("start the client child: %v", err)
	}
	c := &clientChild{cmd: cmd, in: in, lines: make(chan string, 64)}
	read := make(chan struct{})
	go func() {
		defer close(read)
		defer close(c.lines)
		s := bufio.NewScanner(out)
		for s.Scan() {
			c.lines <- s.Text()
		}
	}()
	t.Cleanup(func() {
		_ = in.Close()
		done := make(chan error, 1)
		go func() {
			for range c.lines {
			}
			<-read
			done <- cmd.Wait()
		}()
		select {
		case <-done:
		case <-time.After(waitLong):
			_ = cmd.Process.Kill()
			t.Errorf("the client child did not end")
		}
	})
	return c
}

// line returns the next line of the child that holds want. It fails the test after waitLong.
func (c *clientChild) line(t *testing.T, want string) string {
	t.Helper()
	deadline := time.After(waitLong)
	for {
		select {
		case l, ok := <-c.lines:
			if !ok {
				t.Fatalf("the client child ended without a line that holds %q", want)
			}
			t.Logf("client child: %s", l)
			c.mu.Lock()
			c.seen = append(c.seen, l)
			c.mu.Unlock()
			if strings.Contains(l, want) {
				return l
			}
		case <-deadline:
			t.Fatalf("no line of the client child holds %q", want)
		}
	}
}

// saw reports whether a line that line read holds want.
func (c *clientChild) saw(want string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return slices.ContainsFunc(c.seen, func(l string) bool { return strings.Contains(l, want) })
}

var compilerTestProcCreateRestrictedToken = windows.NewLazySystemDLL("advapi32.dll").NewProc("CreateRestrictedToken")

func withPrivilegeStrippedSameUserToken(t *testing.T, fn func()) {
	t.Helper()
	var primary windows.Token
	if err := windows.OpenProcessToken(windows.CurrentProcess(), windows.TOKEN_DUPLICATE|windows.TOKEN_QUERY, &primary); err != nil {
		t.Fatalf("OpenProcessToken: %v", err)
	}
	defer primary.Close()

	var restricted windows.Token
	r1, _, callErr := compilerTestProcCreateRestrictedToken.Call(
		uintptr(primary),
		uintptr(0x1), // DISABLE_MAX_PRIVILEGE
		0, 0,
		0, 0,
		0, 0,
		uintptr(unsafe.Pointer(&restricted)),
	)
	if r1 == 0 {
		t.Fatalf("CreateRestrictedToken(DISABLE_MAX_PRIVILEGE): %v", callErr)
	}
	defer restricted.Close()

	var imp windows.Token
	if err := windows.DuplicateTokenEx(
		restricted,
		windows.TOKEN_IMPERSONATE|windows.TOKEN_QUERY,
		nil,
		windows.SecurityImpersonation,
		windows.TokenImpersonation,
		&imp,
	); err != nil {
		t.Fatalf("DuplicateTokenEx(TokenImpersonation): %v", err)
	}
	defer imp.Close()

	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if err := windows.SetThreadToken(nil, imp); err != nil {
		t.Fatalf("SetThreadToken: %v", err)
	}
	defer func() {
		if err := windows.RevertToSelf(); err != nil {
			t.Fatalf("RevertToSelf: %v", err)
		}
	}()
	fn()
}

// TestCompilerEndsWithItsWorker ends a worker with TerminateProcess while its compiler process is in a
// compile. The compiler role reads no request, so the end of its input does not end it. Only the close of
// the last handle of its job ends it.
func TestCompilerEndsWithItsWorker(t *testing.T) {
	c := startClientChild(t, compilerHangRole)
	if _, err := io.WriteString(c.in, "go\n"); err != nil {
		t.Fatal(err)
	}
	line := c.line(t, "compiler process ")
	var pid uint32
	if _, rest, _ := strings.Cut(line, "compiler process "); rest == "" {
		t.Fatalf("no process ID in %q", line)
	} else if _, err := fmt.Sscanf(rest, "%d started", &pid); err != nil {
		t.Fatalf("no process ID in %q: %v", line, err)
	}
	var proc windows.Handle
	withPrivilegeStrippedSameUserToken(t, func() {
		for _, access := range []uint32{windows.WRITE_DAC, windows.PROCESS_TERMINATE | windows.PROCESS_VM_WRITE} {
			h, openErr := windows.OpenProcess(access, false, pid)
			if openErr == nil {
				_ = windows.CloseHandle(h)
				t.Fatalf("OpenProcess(%#x) succeeded on confined compiler %d, want ERROR_ACCESS_DENIED", access, pid)
			}
			if !errors.Is(openErr, windows.ERROR_ACCESS_DENIED) {
				t.Errorf("OpenProcess(%#x) err = %v, want ERROR_ACCESS_DENIED", access, openErr)
			}
		}
		var err error
		proc, err = windows.OpenProcess(windows.SYNCHRONIZE, false, pid)
		if err != nil {
			t.Fatalf("open the compiler process with SYNCHRONIZE: %v", err)
		}
	})
	defer windows.CloseHandle(proc)

	if err := c.cmd.Process.Kill(); err != nil {
		t.Fatalf("TerminateProcess of the worker: %v", err)
	}
	if event, err := windows.WaitForSingleObject(proc, uint32(compilerEndWait.Milliseconds())); err != nil || event != windows.WAIT_OBJECT_0 {
		t.Fatalf("the compiler process runs %v after the end of its worker: %#x, %v", compilerEndWait, event, err)
	}
}

// TestCompilerJobUnderPartOfTheUILimits runs a worker in a job that has one of the three UI limits.
// Windows refuses UI limits on a job inside it, so the first assign of the compiler process fails. The
// worker then gives the process a job without UI limits, writes one log line, and the compile works.
func TestCompilerJobUnderPartOfTheUILimits(t *testing.T) {
	job, err := windows.CreateJobObject(nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	// The close of the job ends the child and its compiler process.
	defer windows.CloseHandle(job)
	var limits windows.JOBOBJECT_EXTENDED_LIMIT_INFORMATION
	limits.BasicLimitInformation.LimitFlags = windows.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
	if _, err := windows.SetInformationJobObject(job, windows.JobObjectExtendedLimitInformation, uintptr(unsafe.Pointer(&limits)), uint32(unsafe.Sizeof(limits))); err != nil {
		t.Fatal(err)
	}
	ui := windows.JOBOBJECT_BASIC_UI_RESTRICTIONS{UIRestrictionsClass: windows.JOB_OBJECT_UILIMIT_HANDLES}
	if _, err := windows.SetInformationJobObject(job, windows.JobObjectBasicUIRestrictions, uintptr(unsafe.Pointer(&ui)), uint32(unsafe.Sizeof(ui))); err != nil {
		t.Fatal(err)
	}

	c := startClientChild(t, "worker")
	proc, err := windows.OpenProcess(windows.PROCESS_SET_QUOTA|windows.PROCESS_TERMINATE, false, uint32(c.cmd.Process.Pid))
	if err != nil {
		t.Fatal(err)
	}
	defer windows.CloseHandle(proc)
	if err := windows.AssignProcessToJobObject(job, proc); err != nil {
		t.Fatalf("assign the client child to the job: %v", err)
	}
	if _, err := io.WriteString(c.in, "go\n"); err != nil {
		t.Fatal(err)
	}
	if result := c.line(t, "result: "); !strings.HasSuffix(result, " bytes") {
		t.Fatalf("the compile in a job with part of the UI limits: %q, want bytecode", result)
	}
	if !c.saw("log: compiler job: ") {
		t.Error("the worker wrote no log line about the job without UI limits")
	}
}

// TestCompilerJobHoldsOneProcess runs a role of the compiler process that starts a process. The job of
// the compiler process holds one process, so its quota refuses the start.
func TestCompilerJobHoldsOneProcess(t *testing.T) {
	cl, _ := newTestCompiler(t, compilerSpawnRole, nil)
	_, err := cl.compile(smallText, "main", "ps_5_0")
	if err == nil || !strings.HasPrefix(err.Error(), "start a process: the quota of the job refused it") {
		t.Fatalf("the role of the compiler process: %v, want a start that the quota of the job refuses", err)
	}
}

// TestCompilerStartsAgainAfterAnEndBetweenCompiles runs a role of the compiler process that exits after
// its reply. The next compile finds the end, writes one log line, and compiles in a new process.
func TestCompilerStartsAgainAfterAnEndBetweenCompiles(t *testing.T) {
	cl, logs := newTestCompiler(t, compilerExitAfterReplyRole, nil)
	if _, err := cl.compile(exitAfterReplyMarker+smallText, "main", "ps_5_0"); err != nil {
		t.Fatalf("the compile before the end: %v", err)
	}
	proc, err := windows.OpenProcess(windows.SYNCHRONIZE, false, compilerPID(t, logs))
	if err != nil {
		t.Fatalf("open the compiler process: %v", err)
	}
	defer windows.CloseHandle(proc)
	if event, err := windows.WaitForSingleObject(proc, uint32(waitLong.Milliseconds())); err != nil || event != windows.WAIT_OBJECT_0 {
		t.Fatalf("the compiler process did not exit after its reply: %#x, %v", event, err)
	}
	if _, err := cl.compile(smallText, "main", "ps_5_0"); err != nil {
		t.Fatalf("the compile after the end: %v", err)
	}
	if starts, requests := cl.compilerCounts(); starts != 2 || requests != 2 {
		t.Errorf("%d requests in %d processes, want 2 requests in 2 processes", requests, starts)
	}
	if n := logs.count("ended between two compiles"); n != 1 {
		t.Errorf("%d lines of an end between two compiles in the log %q, want 1", n, logs.all())
	}
}

// TestCompilerEnvironmentHasNoHandleList gives the client an environment with the handle list of a
// worker. The handle values of that list are not valid in the compiler process, so the client removes
// the variable.
func TestCompilerEnvironmentHasNoHandleList(t *testing.T) {
	cl, _ := newTestCompiler(t, compilerEnvRole, func(cfg *compilerConfig) {
		cfg.env = append(cfg.env, helperhandles.Env+"="+helperhandles.Format([]uintptr{0x10, 0x14}))
	})
	_, err := cl.compile(smallText, "main", "ps_5_0")
	if err == nil || err.Error() != "handle list: not set" {
		t.Fatalf("the role of the compiler process: %v, want no handle list", err)
	}
}
