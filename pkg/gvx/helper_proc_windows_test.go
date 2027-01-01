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

//go:build windows

package gvx

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"

	"z.gfire.dev/gvx/pkg/gvx/helperhandles"
	"z.gfire.dev/gvx/pkg/hostlockdown"
)

const (
	helperTestRoleEnv   = "GVX_HELPER_TEST_ROLE"
	helperTestResultEnv = "GVX_HELPER_TEST_RESULT"
	helperTestCodeEnv   = "GVX_HELPER_TEST_CODE"
	helperTestWait      = 20 * time.Second
	helperTestEOFWait   = 3 * time.Second
	helperTestPIDDigits = 10
)

var errHelperReadTimeout = errors.New("read timed out")

// helperTestKeep holds files that must never be finalized.
var helperTestKeep []*os.File

// helperTestEnv returns the scrubbed environment of a test child.
func helperTestEnv(role string, extra ...string) []string {
	env := []string{helperTestRoleEnv + "=" + role}
	if root := os.Getenv("SystemRoot"); root != "" {
		env = append(env, "SystemRoot="+root)
	}
	return append(env, extra...)
}

// helperReadWithin reads n bytes from r. It returns errHelperReadTimeout when
// the bytes do not arrive in time. The reader goroutine ends when the pipe
// breaks, so the caller must kill the child after a timeout.
func helperReadWithin(r io.Reader, n int, d time.Duration) ([]byte, error) {
	type result struct {
		data []byte
		err  error
	}
	done := make(chan result, 1)
	go func() {
		buf := make([]byte, n)
		_, err := io.ReadFull(r, buf)
		done <- result{buf, err}
	}()
	select {
	case res := <-done:
		return res.data, res.err
	case <-time.After(d):
		return nil, errHelperReadTimeout
	}
}

func helperWaitWithin(t *testing.T, hp *HelperProcess, d time.Duration) error {
	t.Helper()
	select {
	case <-hp.Done():
		return hp.Wait()
	case <-time.After(d):
		_ = hp.Kill()
		t.Fatalf("helper %q did not exit within %s", hp.Name(), d)
		return nil
	}
}

func helperTestExecutable(t *testing.T) string {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}
	return exe
}

// helperTestSpec returns the spec of a child that runs role.
func helperTestSpec(t *testing.T, name, role string, extraEnv ...string) HelperSpec {
	t.Helper()
	return HelperSpec{
		Name: name,
		Path: helperTestExecutable(t),
		Args: []string{"-test.run=^TestHelperProcessChild$"},
		Env:  helperTestEnv(role, extraEnv...),
	}
}

// helperProcessAlive reports whether the process pid is running.
func helperProcessAlive(pid uint32) bool {
	h, err := windows.OpenProcess(windows.SYNCHRONIZE, false, pid)
	if err != nil {
		return false
	}
	defer windows.CloseHandle(h)
	event, _ := windows.WaitForSingleObject(h, 0)
	return event != windows.WAIT_OBJECT_0
}

// helperChildPipes opens the two pipe ends of a child from its handle list in
// GVX_HELPER_HANDLES.
func helperChildPipes() (in, out *os.File, err error) {
	handles, err := helperhandles.Parse(os.Getenv(helperhandles.Env))
	if err != nil {
		return nil, nil, err
	}
	if len(handles) != 2 {
		return nil, nil, fmt.Errorf("%s has %d values, want 2", helperhandles.Env, len(handles))
	}
	in = os.NewFile(handles[0], "helper-in")
	out = os.NewFile(handles[1], "helper-out")
	if in == nil || out == nil {
		return nil, nil, errors.New("a listed value is not a handle")
	}
	return in, out, nil
}

// TestHelperProcessChild is the entry of every test child. It does nothing
// unless the parent sets the role variable.
func TestHelperProcessChild(t *testing.T) {
	role := os.Getenv(helperTestRoleEnv)
	if role == "" {
		return
	}
	os.Exit(runHelperTestChild(role))
}

func runHelperTestChild(role string) int {
	switch role {
	case "handles":
		return helperChildHandles()
	case "nohandles":
		if _, found := os.LookupEnv(helperhandles.Env); found {
			return 3
		}
		return 0
	case "exit":
		code, _ := strconv.Atoi(os.Getenv(helperTestCodeEnv))
		return code
	case "sleeper":
		time.Sleep(60 * time.Second)
		return 0
	case "grandchild":
		return helperChildGrandchild()
	case "stdio":
		wd, err := os.Getwd()
		if err != nil {
			return 4
		}
		if _, err := fmt.Fprint(os.Stderr, wd); err != nil {
			return 5
		}
		return 0
	case "lockdown":
		return helperChildLockdown()
	}
	return 99
}

// helperChildHandles answers "ping" with "pong" on its two pipes, then waits
// for "quit" or end of file. A failure writes "fail: ..." to the reply pipe.
func helperChildHandles() int {
	in, out, err := helperChildPipes()
	if err != nil {
		return 10
	}
	fail := func(code int, format string, args ...any) int {
		_, _ = fmt.Fprintf(out, "fail: "+format, args...)
		return code
	}
	buf := make([]byte, 4)
	if _, err := io.ReadFull(in, buf); err != nil {
		return fail(11, "read request: %v", err)
	}
	if string(buf) != "ping" {
		return fail(12, "request %q", buf)
	}
	if _, err := out.Write([]byte("pong")); err != nil {
		return 13
	}
	// Stay alive until the parent sends "quit" or closes its end, so the
	// parent can inspect the handles that this child holds.
	_, _ = io.ReadFull(in, buf)
	return 0
}

// helperChildGrandchild starts a sleeping descendant, reports its process
// identifier on the reply pipe, and exits. The descendant stays alive.
func helperChildGrandchild() int {
	_, out, err := helperChildPipes()
	if err != nil {
		return 10
	}
	exe, err := os.Executable()
	if err != nil {
		return 11
	}
	cmd := exec.Command(exe, "-test.run=^TestHelperProcessChild$")
	cmd.Env = helperTestEnv("sleeper")
	if err := cmd.Start(); err != nil {
		return 12
	}
	if _, err := fmt.Fprintf(out, "%0*d", helperTestPIDDigits, cmd.Process.Pid); err != nil {
		return 13
	}
	return 0
}

// helperChildLockdown applies the real host lockdown and verifies that the
// spawn is refused after it. It reports the failure in the result file.
func helperChildLockdown() int {
	// Open the result file before the lockdown, because the lockdown refuses
	// new host files.
	result, err := os.Create(os.Getenv(helperTestResultEnv))
	if err != nil {
		return 20
	}
	fail := func(code int, format string, args ...any) int {
		_, _ = fmt.Fprintf(result, format, args...)
		_ = result.Sync()
		return code
	}
	exe, err := os.Executable()
	if err != nil {
		return fail(21, "os.Executable: %v", err)
	}
	if _, err := hostlockdown.Apply(hostlockdown.Options{}); err != nil {
		return fail(22, "hostlockdown.Apply: %v", err)
	}
	hp, err := spawnHelperProcess(context.Background(), HelperSpec{Name: "late", Path: exe})
	if !errors.Is(err, ErrLockdownActive) {
		if hp != nil {
			_ = hp.Kill()
		}
		return fail(23, "spawnHelperProcess after lockdown = %v, want ErrLockdownActive", err)
	}

	// The hook that an extension receives must refuse the spawn as well.
	sb := &Sandbox{
		cfg:      Config{Extensions: []Extension{&conformanceExtension{name: "late-spawn", spawnRealHelper: true}}},
		platName: "whpx",
	}
	err = sb.openExtensions(context.Background())
	_ = sb.Close()
	if !errors.Is(err, ErrLockdownActive) {
		return fail(24, "SpawnHelper hook after lockdown = %v, want ErrLockdownActive", err)
	}
	return 0
}

func TestHelperProcessInheritsOnlyExtraFiles(t *testing.T) {
	toChildR, toChildW, err := os.Pipe()
	if err != nil {
		t.Fatalf("os.Pipe: %v", err)
	}
	defer toChildW.Close()
	fromChildR, fromChildW, err := os.Pipe()
	if err != nil {
		t.Fatalf("os.Pipe: %v", err)
	}
	defer fromChildR.Close()

	// This pipe is inheritable but not listed in ExtraFiles. The child must
	// not hold its write end.
	sa := windows.SecurityAttributes{InheritHandle: 1}
	sa.Length = uint32(unsafe.Sizeof(sa))
	var unlistedR, unlistedW windows.Handle
	if err := windows.CreatePipe(&unlistedR, &unlistedW, &sa, 0); err != nil {
		t.Fatalf("CreatePipe: %v", err)
	}
	unlistedReader := os.NewFile(uintptr(unlistedR), "unlisted-read")
	defer unlistedReader.Close()
	unlistedWriter := os.NewFile(uintptr(unlistedW), "unlisted-write")
	defer unlistedWriter.Close()

	spec := helperTestSpec(t, "handles-test", "handles")
	spec.ExtraFiles = []*os.File{toChildR, fromChildW}
	hp, err := spawnHelperProcess(context.Background(), spec)
	// The parent closes its copies of the child ends after the spawn.
	_ = toChildR.Close()
	_ = fromChildW.Close()
	if err != nil {
		t.Fatalf("spawnHelperProcess: %v", err)
	}
	defer hp.Close()

	if _, err := toChildW.Write([]byte("ping")); err != nil {
		t.Fatalf("write to child: %v", err)
	}
	reply, err := helperReadWithin(fromChildR, 4, helperTestWait)
	if err != nil {
		_ = hp.Kill()
		t.Fatalf("read reply from child: %v", err)
	}
	if string(reply) != "pong" {
		t.Fatalf("reply = %q, want %q", reply, "pong")
	}

	// The child is alive and reads its input. When it holds no copy of the
	// unlisted write end, the read ends with end of file after the parent
	// closes its own copy.
	_ = unlistedWriter.Close()
	if _, err := helperReadWithin(unlistedReader, 1, helperTestEOFWait); !errors.Is(err, io.EOF) {
		_ = hp.Kill()
		t.Fatalf("read of unlisted pipe = %v, want io.EOF (the child holds an unlisted handle)", err)
	}

	if _, err := toChildW.Write([]byte("quit")); err != nil {
		t.Fatalf("write quit: %v", err)
	}
	if err := helperWaitWithin(t, hp, helperTestWait); err != nil {
		t.Fatalf("child exit: %v", err)
	}

	// The child has exited. A duplicate that the parent kept would still be
	// an end of each pipe. The reply pipe then has no end of file, and a write
	// to the request pipe does not fail.
	if _, err := helperReadWithin(fromChildR, 1, helperTestEOFWait); !errors.Is(err, io.EOF) {
		t.Fatalf("read of the reply pipe after the exit = %v, want io.EOF (the parent kept a duplicate of the write end)", err)
	}
	if _, err := toChildW.Write([]byte("late")); err == nil {
		t.Fatal("write to the request pipe after the exit succeeded (the parent kept a duplicate of the read end)")
	}
}

func TestHelperProcessDropsStaleHandlesVariable(t *testing.T) {
	hp, err := spawnHelperProcess(context.Background(), helperTestSpec(t, "nohandles-test", "nohandles", helperhandles.Env+"=4,8"))
	if err != nil {
		t.Fatalf("spawnHelperProcess: %v", err)
	}
	defer hp.Close()
	if err := helperWaitWithin(t, hp, helperTestWait); err != nil {
		t.Fatalf("child exit: %v (the child saw a stale %s)", err, helperhandles.Env)
	}
}

func TestHelperProcessRejectsBadExtraFiles(t *testing.T) {
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatalf("os.Pipe: %v", err)
	}
	defer w.Close()
	_ = r.Close()

	for name, files := range map[string][]*os.File{
		"closed": {w, r},
		"nil":    {nil},
	} {
		t.Run(name, func(t *testing.T) {
			spec := helperTestSpec(t, "bad-extra-file", "nohandles")
			spec.ExtraFiles = files
			hp, err := spawnHelperProcess(context.Background(), spec)
			if err == nil {
				_ = hp.Close()
				t.Fatal("spawnHelperProcess accepted an ExtraFiles entry that is not an open file")
			}
			if !errors.Is(err, ErrInvalidConfig) {
				t.Fatalf("spawnHelperProcess error = %v, want ErrInvalidConfig", err)
			}
			if strings.Contains(err.Error(), "CreateProcessAsUser") || !strings.Contains(err.Error(), "ExtraFiles[") {
				t.Fatalf("spawnHelperProcess error = %q, want a message that names ExtraFiles and not the spawn call", err)
			}
		})
	}
}

func TestHelperProcessReportsADuplicateFailureAsPlainError(t *testing.T) {
	// A handle value that is not open makes DuplicateHandle fail while Go still
	// treats the file as open. Windows allows at most 2^24 handles in a process,
	// so no handle gets this value. GetFileType is no guard: it also fails for an
	// open handle that is not a file, such as an event. Keep the file, so no
	// finalizer closes the value.
	const bogus = 0x7ffffff8
	self := windows.CurrentProcess()
	var dup windows.Handle
	if err := windows.DuplicateHandle(self, windows.Handle(bogus), self, &dup, 0, false, windows.DUPLICATE_SAME_ACCESS); err == nil {
		_ = windows.CloseHandle(dup)
		t.Skipf("handle %#x is open in this process", bogus)
	}
	f := os.NewFile(bogus, "bogus")
	helperTestKeep = append(helperTestKeep, f)

	spec := helperTestSpec(t, "bogus-extra-file", "nohandles")
	spec.ExtraFiles = []*os.File{f}
	hp, err := spawnHelperProcess(context.Background(), spec)
	if err == nil {
		_ = hp.Close()
		t.Fatal("spawnHelperProcess accepted a handle that is not open")
	}
	if errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("spawnHelperProcess error = %v, want an error that is not ErrInvalidConfig", err)
	}
	if !strings.Contains(err.Error(), "duplicate") || !strings.Contains(err.Error(), "ExtraFiles[0]") {
		t.Fatalf("spawnHelperProcess error = %q, want a message that names the duplicate and ExtraFiles[0]", err)
	}
}

func TestHelperProcessRejectsAStreamThatIsNotAFile(t *testing.T) {
	var nilFile *os.File
	for name, mutate := range map[string]func(*HelperSpec){
		"stdin reader":  func(s *HelperSpec) { s.Stdin = strings.NewReader("") },
		"stdout buffer": func(s *HelperSpec) { s.Stdout = &bytes.Buffer{} },
		"stderr buffer": func(s *HelperSpec) { s.Stderr = &bytes.Buffer{} },
		"nil file":      func(s *HelperSpec) { s.Stdout = nilFile },
	} {
		t.Run(name, func(t *testing.T) {
			spec := helperTestSpec(t, "bad-stream", "nohandles")
			mutate(&spec)
			hp, err := spawnHelperProcess(context.Background(), spec)
			if err == nil {
				_ = hp.Close()
				t.Fatal("spawnHelperProcess accepted a stream that is not an open *os.File")
			}
			if !errors.Is(err, ErrInvalidConfig) {
				t.Fatalf("spawnHelperProcess error = %v, want ErrInvalidConfig", err)
			}
		})
	}
}

func TestHelperProcessHonorsDirAndStderr(t *testing.T) {
	dir := t.TempDir()
	errR, errW, err := os.Pipe()
	if err != nil {
		t.Fatalf("os.Pipe: %v", err)
	}
	defer errR.Close()
	spec := helperTestSpec(t, "stdio-test", "stdio")
	spec.Dir = dir
	spec.Stderr = errW
	hp, err := spawnHelperProcess(context.Background(), spec)
	_ = errW.Close()
	if err != nil {
		t.Fatalf("spawnHelperProcess: %v", err)
	}
	defer hp.Close()
	if err := helperWaitWithin(t, hp, helperTestWait); err != nil {
		t.Fatalf("child exit: %v", err)
	}
	got, err := io.ReadAll(errR)
	if err != nil {
		t.Fatalf("read stderr: %v", err)
	}
	gotInfo, err1 := os.Stat(string(got))
	wantInfo, err2 := os.Stat(dir)
	if err1 != nil || err2 != nil || !os.SameFile(gotInfo, wantInfo) {
		t.Fatalf("child stderr = %q, want its working directory %q", got, dir)
	}
}

func TestHelperProcessReportsTheExitCode(t *testing.T) {
	for _, tc := range []struct {
		code       int
		wantKilled bool
	}{
		{code: 7},
		// Exit code 1 is what the old kill produced. It is a plain exit code now.
		{code: 1},
		// A helper can exit with the kill code by itself. Only Kill makes a kill.
		{code: HelperKillExitCode},
	} {
		hp, err := spawnHelperProcess(context.Background(), helperTestSpec(t, "exit-test", "exit", helperTestCodeEnv+"="+strconv.Itoa(tc.code)))
		if err != nil {
			t.Fatalf("spawnHelperProcess: %v", err)
		}
		err = helperWaitWithin(t, hp, helperTestWait)
		_ = hp.Close()
		var exit *HelperExitError
		if !errors.As(err, &exit) {
			t.Fatalf("exit code %d: Wait = %v, want *HelperExitError", tc.code, err)
		}
		if exit.Code != uint32(tc.code) || exit.Killed != tc.wantKilled {
			t.Fatalf("exit code %d: Wait = %+v, want Code %d and Killed %v", tc.code, *exit, tc.code, tc.wantKilled)
		}
	}
}

func TestConcurrentHelperCloseWaitsForJobCleanup(t *testing.T) {
	hp, err := spawnHelperProcess(t.Context(), helperTestSpec(t, "close-test", "sleeper"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = hp.Close() })
	const callers = 8
	start := make(chan struct{})
	results := make(chan error, callers)
	for range callers {
		go func() {
			<-start
			err := hp.Close()
			hp.mu.Lock()
			if hp.job != 0 || hp.proc != 0 {
				err = errors.Join(err, errors.New("helper handles still owned after Close"))
			}
			hp.mu.Unlock()
			results <- err
		}()
	}
	close(start)
	ctx, cancel := context.WithTimeout(t.Context(), helperTestWait)
	defer cancel()
	for range callers {
		select {
		case err := <-results:
			if err != nil {
				t.Errorf("Close: %v", err)
			}
		case <-ctx.Done():
			t.Fatal("concurrent Close calls did not finish")
		}
	}
}

func TestHelperProcessReportsAKill(t *testing.T) {
	hp, err := spawnHelperProcess(context.Background(), helperTestSpec(t, "kill-test", "sleeper"))
	if err != nil {
		t.Fatalf("spawnHelperProcess: %v", err)
	}
	defer hp.Close()
	if err := hp.Kill(); err != nil {
		t.Fatalf("Kill: %v", err)
	}
	err = helperWaitWithin(t, hp, helperTestWait)
	var exit *HelperExitError
	if !errors.As(err, &exit) || !exit.Killed {
		t.Fatalf("Wait after Kill = %v, want *HelperExitError with Killed", err)
	}
	if exit.Code != HelperKillExitCode {
		t.Fatalf("Wait after Kill = %+v, want the code %#x of a kill", *exit, uint32(HelperKillExitCode))
	}
}

func TestHelperProcessKillEndsDescendantsAfterTheChildExited(t *testing.T) {
	fromChildR, fromChildW, err := os.Pipe()
	if err != nil {
		t.Fatalf("os.Pipe: %v", err)
	}
	defer fromChildR.Close()
	toChildR, toChildW, err := os.Pipe()
	if err != nil {
		t.Fatalf("os.Pipe: %v", err)
	}
	defer toChildW.Close()
	spec := helperTestSpec(t, "grandchild-test", "grandchild")
	spec.MaxProcesses = 2
	spec.ExtraFiles = []*os.File{toChildR, fromChildW}
	hp, err := spawnHelperProcess(context.Background(), spec)
	_ = toChildR.Close()
	_ = fromChildW.Close()
	if err != nil {
		t.Fatalf("spawnHelperProcess: %v", err)
	}
	defer hp.Close()

	raw, err := helperReadWithin(fromChildR, helperTestPIDDigits, helperTestWait)
	if err != nil {
		_ = hp.Kill()
		t.Fatalf("read the descendant pid: %v", err)
	}
	pid, err := strconv.ParseUint(string(raw), 10, 32)
	if err != nil {
		_ = hp.Kill()
		t.Fatalf("descendant pid %q: %v", raw, err)
	}
	if err := helperWaitWithin(t, hp, helperTestWait); err != nil {
		t.Fatalf("child exit: %v", err)
	}
	if !helperProcessAlive(uint32(pid)) {
		t.Fatalf("descendant %d is not running after the child exited, so the test proves nothing", pid)
	}

	if err := hp.Kill(); err != nil {
		t.Fatalf("Kill after the child exited: %v", err)
	}
	deadline := time.Now().Add(helperTestWait)
	for helperProcessAlive(uint32(pid)) {
		if time.Now().After(deadline) {
			t.Fatalf("descendant %d is still running after Kill", pid)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func withPrivilegeStrippedSameUserToken(t *testing.T, fn func()) {
	t.Helper()
	var primary windows.Token
	if err := windows.OpenProcessToken(windows.CurrentProcess(), windows.TOKEN_DUPLICATE|windows.TOKEN_QUERY, &primary); err != nil {
		t.Fatalf("OpenProcessToken: %v", err)
	}
	defer primary.Close()

	var restricted windows.Token
	r1, _, callErr := helperProcCreateRestrictedTok.Call(
		uintptr(primary),
		uintptr(helperDisableMaxPrivilege),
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

func TestHelperProcessDeniesWriteDACAndTerminateOpenProcess(t *testing.T) {
	spec := helperTestSpec(t, "dacl-test", "sleeper")
	hp, err := spawnHelperProcess(context.Background(), spec)
	if err != nil {
		t.Fatalf("spawnHelperProcess: %v", err)
	}
	defer hp.Close()

	var sddl string
	if sd, err := windows.GetSecurityInfo(hp.proc, windows.SE_KERNEL_OBJECT, windows.DACL_SECURITY_INFORMATION); err == nil {
		ctrl, _, ctrlErr := sd.Control()
		sddl = sd.String()
		if ctrlErr != nil || ctrl&windows.SE_DACL_PROTECTED == 0 {
			t.Fatalf("helper process DACL is not protected: control=%#x err=%v sddl=%q", ctrl, ctrlErr, sddl)
		}
		if !strings.Contains(sddl, ";;;OW)") && !strings.Contains(sddl, ";;;S-1-3-4)") {
			t.Fatalf("helper process DACL = %q, want explicit OWNER RIGHTS ACE", sddl)
		}
	} else if !errors.Is(err, windows.ERROR_ACCESS_DENIED) {
		t.Fatalf("GetSecurityInfo(helper proc): %v", err)
	}

	withPrivilegeStrippedSameUserToken(t, func() {
		for _, tc := range []struct {
			name   string
			access uint32
		}{
			{"WRITE_DAC", windows.WRITE_DAC},
			{"PROCESS_TERMINATE|PROCESS_VM_WRITE", windows.PROCESS_TERMINATE | windows.PROCESS_VM_WRITE},
		} {
			h, err := windows.OpenProcess(tc.access, false, uint32(hp.PID()))
			if err == nil {
				_ = windows.CloseHandle(h)
				t.Fatalf("OpenProcess(%s) succeeded on confined helper %d (sddl=%q), want ERROR_ACCESS_DENIED", tc.name, hp.PID(), sddl)
			}
			if !errors.Is(err, windows.ERROR_ACCESS_DENIED) {
				t.Errorf("OpenProcess(%s) err = %v, want ERROR_ACCESS_DENIED", tc.name, err)
			}
		}
		h, err := windows.OpenProcess(windows.SYNCHRONIZE|windows.PROCESS_QUERY_LIMITED_INFORMATION, false, uint32(hp.PID()))
		if err != nil {
			t.Fatalf("OpenProcess(SYNCHRONIZE|PROCESS_QUERY_LIMITED_INFORMATION) = %v, want nil (sddl=%q)", err, sddl)
		}
		_ = windows.CloseHandle(h)
	})
}

func TestHelperProcessNoSpawnAfterLockdown(t *testing.T) {
	// The child runs at the integrity level of the test, so it can write its
	// result file. It applies the lockdown to itself.
	resultPath := filepath.Join(t.TempDir(), "result.txt")
	ctx, cancel := context.WithTimeout(context.Background(), helperTestWait)
	defer cancel()
	cmd := exec.CommandContext(ctx, helperTestExecutable(t), "-test.run=^TestHelperProcessChild$")
	cmd.Env = helperTestEnv("lockdown", helperTestResultEnv+"="+resultPath)
	if err := cmd.Run(); err != nil {
		detail, _ := os.ReadFile(resultPath)
		t.Fatalf("lockdown child: %v: %s", err, detail)
	}
}
