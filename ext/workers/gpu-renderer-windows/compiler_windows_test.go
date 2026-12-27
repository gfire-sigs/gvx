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
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"
	"unsafe"

	"github.com/ironpark/ggfx/virgl"
	"github.com/ironpark/ggfx/virgl/proto"
	"github.com/ironpark/ggfx/virgl/vtest"
	"golang.org/x/sys/windows"
	"z.gfire.dev/gvx/pkg/gvx/helperhandles"
)

// The roles of the test binary as a compiler process. Each role serves the compiler protocol.
const (
	// compilerExitRole compiles each text, but it exits with roleExitCode during the compile of a text
	// that holds exitMarker.
	compilerExitRole = "compiler-exit"
	// compilerAllocRole commits roleAllocBytes before each compile.
	compilerAllocRole = "compiler-alloc"
	// compilerHandleRole tries the section handle of the worker that testHandleEnv names, and replies
	// with the result as a compile error.
	compilerHandleRole = "compiler-handle"
	// compilerClosedInputRole closes its standard input at once and then waits, so a long request does
	// not go out.
	compilerClosedInputRole = "compiler-closed-input"
	// compilerExitFirstRole exits with roleExitCode during each compile until the file firstEndFile is
	// in its working folder. Then it compiles each text.
	compilerExitFirstRole = "compiler-exit-first"
	// compilerExitAfterReplyRole compiles each text. After the reply to a text that holds
	// exitAfterReplyMarker, it exits.
	compilerExitAfterReplyRole = "compiler-exit-after-reply"
	// compilerHangRole reads no request and waits. So only the end of its job ends it early.
	compilerHangRole = "compiler-hang"
	// compilerOpenParentRole tries to open its parent process with parentRights at each compile, and
	// replies with the result as a compile error.
	compilerOpenParentRole = "compiler-open-parent"
	// compilerSpawnRole tries to start the test binary in exitRole at each compile, and replies with the
	// result as a compile error.
	compilerSpawnRole = "compiler-spawn"
	// compilerEnvRole replies to each compile with a compile error that tells whether the variable
	// helperhandles.Env (GVX_HELPER_HANDLES) is set.
	compilerEnvRole = "compiler-env"
	// compilerClientRole is a worker for a test. It compiles one text with a compiler client and writes
	// the log lines and the result to its standard output.
	compilerClientRole = "compiler-client"
	// exitRole exits at once with the code 0.
	exitRole = "exit"
)

const (
	// exitMarker is the comment that makes compilerExitRole exit.
	exitMarker = "// gvx test: exit during the compile\n"
	// roleExitCode is the exit code of compilerExitRole.
	roleExitCode = 7
	// roleAllocBytes is the memory that compilerAllocRole commits before each compile.
	roleAllocBytes = 256 << 20
	// roleWait is the longest wait of compilerClosedInputRole. The worker ends the job before it.
	roleWait = time.Minute
	// testHandleEnv holds the value of the section handle and the hex bytes that the section holds.
	testHandleEnv = "GVX_GPU_RENDERER_WINDOWS_TEST_HANDLE"
	// testCompilerRoleEnv names the role of the compiler process of a worker child. The worker gives
	// its environment to its compiler process, so the variable reaches that process.
	testCompilerRoleEnv = "GVX_GPU_RENDERER_WINDOWS_TEST_COMPILER_ROLE"
	// firstEndFile is the file that tells compilerExitFirstRole to compile.
	firstEndFile = "first-end"
	// exitAfterReplyMarker is the comment that makes compilerExitAfterReplyRole exit after its reply.
	exitAfterReplyMarker = "// gvx test: exit after the reply\n"
	// parentRights are the rights that compilerOpenParentRole asks for. Each one lets a process change
	// or end its parent.
	parentRights = windows.PROCESS_TERMINATE | windows.PROCESS_VM_WRITE | windows.PROCESS_VM_OPERATION |
		windows.PROCESS_CREATE_THREAD | windows.PROCESS_DUP_HANDLE
	// smallText is a pixel shader that compiles at once.
	smallText = "float4 main() : SV_Target { return 1; }"
)

// compilerRoles are the roles of the test binary as a compiler process.
var compilerRoles = map[string]func() int{
	compilerExitRole: func() int {
		return runCompiler(os.Stdin, os.Stdout, func(src, entry, target string) ([]byte, error) {
			if strings.Contains(src, exitMarker) {
				os.Exit(roleExitCode)
			}
			return virgl.CompileStage(src, entry, target)
		})
	},
	compilerAllocRole: func() int {
		return runCompiler(os.Stdin, os.Stdout, func(src, entry, target string) ([]byte, error) {
			b := make([]byte, roleAllocBytes)
			for i := 0; i < len(b); i += 4096 {
				b[i] = 1
			}
			runtime.KeepAlive(b)
			return virgl.CompileStage(src, entry, target)
		})
	},
	compilerHandleRole: func() int {
		return runCompiler(os.Stdin, os.Stdout, func(string, string, string) ([]byte, error) {
			return nil, errors.New(useWorkerHandle(os.Getenv(testHandleEnv)))
		})
	},
	compilerClosedInputRole: func() int {
		_ = os.Stdin.Close()
		time.Sleep(roleWait)
		return 0
	},
	compilerExitFirstRole: func() int {
		return runCompiler(os.Stdin, os.Stdout, func(src, entry, target string) ([]byte, error) {
			if _, err := os.Stat(firstEndFile); err != nil {
				os.Exit(roleExitCode)
			}
			return virgl.CompileStage(src, entry, target)
		})
	},
	compilerExitAfterReplyRole: func() int {
		exitNext := false
		out := writerFunc(func(b []byte) (int, error) {
			n, err := os.Stdout.Write(b)
			if exitNext {
				os.Exit(roleExitCode)
			}
			return n, err
		})
		return runCompiler(os.Stdin, out, func(src, entry, target string) ([]byte, error) {
			exitNext = strings.Contains(src, exitAfterReplyMarker)
			return virgl.CompileStage(src, entry, target)
		})
	},
	compilerHangRole: func() int {
		time.Sleep(roleWait)
		return 0
	},
	compilerOpenParentRole: func() int {
		return runCompiler(os.Stdin, os.Stdout, func(string, string, string) ([]byte, error) {
			return nil, errors.New(openParent())
		})
	},
	compilerSpawnRole: func() int {
		return runCompiler(os.Stdin, os.Stdout, func(string, string, string) ([]byte, error) {
			return nil, errors.New(startExitRole())
		})
	},
	compilerEnvRole: func() int {
		return runCompiler(os.Stdin, os.Stdout, func(string, string, string) ([]byte, error) {
			if _, ok := os.LookupEnv(helperhandles.Env); ok {
				return nil, errors.New("handle list: set")
			}
			return nil, errors.New("handle list: not set")
		})
	},
	compilerClientRole: runCompilerClient,
	exitRole:           func() int { return 0 },
}

// writerFunc is an io.Writer that calls the function.
type writerFunc func([]byte) (int, error)

func (f writerFunc) Write(b []byte) (int, error) { return f(b) }

// openParent opens the parent process with parentRights. It returns a text with the process ID of the
// parent and the result.
func openParent() string {
	var info windows.PROCESS_BASIC_INFORMATION
	if err := windows.NtQueryInformationProcess(windows.CurrentProcess(), windows.ProcessBasicInformation, unsafe.Pointer(&info), uint32(unsafe.Sizeof(info)), nil); err != nil {
		return "find the parent: " + err.Error()
	}
	pid := uint32(info.InheritedFromUniqueProcessId)
	h, err := windows.OpenProcess(parentRights, false, pid)
	switch {
	case err == nil:
		_ = windows.CloseHandle(h)
		return fmt.Sprintf("open the parent %d: the parent opened", pid)
	case errors.Is(err, windows.ERROR_ACCESS_DENIED):
		return fmt.Sprintf("open the parent %d: access denied", pid)
	}
	return fmt.Sprintf("open the parent %d: %v", pid, err)
}

// startExitRole starts the test binary in exitRole and waits for its end. It returns a text with the
// result. The text names the quota of a job when the job refused the process. The start passes no
// standard handles, because an untrusted process cannot open the NUL device for them.
func startExitRole() string {
	exe, err := os.Executable()
	if err != nil {
		return "start a process: " + err.Error()
	}
	app, err := windows.UTF16PtrFromString(exe)
	if err != nil {
		return "start a process: " + err.Error()
	}
	cmdLine, err := windows.UTF16PtrFromString(windows.ComposeCommandLine([]string{exe}))
	if err != nil {
		return "start a process: " + err.Error()
	}
	block, err := envBlock([]string{"SystemRoot=" + os.Getenv("SystemRoot"), workerRoleEnv + "=" + exitRole})
	if err != nil {
		return "start a process: " + err.Error()
	}
	var si windows.StartupInfo
	si.Cb = uint32(unsafe.Sizeof(si))
	var pi windows.ProcessInformation
	flags := uint32(windows.CREATE_NO_WINDOW | windows.CREATE_UNICODE_ENVIRONMENT)
	err = windows.CreateProcess(app, cmdLine, nil, nil, false, flags, &block[0], nil, &si, &pi)
	switch {
	case err == nil:
		_, _ = windows.WaitForSingleObject(pi.Process, uint32(roleWait.Milliseconds()))
		_ = windows.CloseHandle(pi.Thread)
		_ = windows.CloseHandle(pi.Process)
		return "start a process: the process ran"
	case errors.Is(err, windows.ERROR_NOT_ENOUGH_QUOTA):
		return "start a process: the quota of the job refused it: " + err.Error()
	}
	return "start a process: " + err.Error()
}

// runCompilerClient is a worker for a test. It reads one line from its standard input. Then it compiles
// smallText with a compiler client and writes each log line and the result to its standard output. The
// compiler process has the role that testCompilerRoleEnv names. At the end of its input, it closes the
// client and exits.
func runCompilerClient() int {
	exe, err := os.Executable()
	if err != nil {
		return 1
	}
	dir, err := os.Getwd()
	if err != nil {
		return 1
	}
	cl := newCompiler(compilerConfig{
		path:        exe,
		args:        []string{compilerArg},
		env:         []string{"SystemRoot=" + os.Getenv("SystemRoot"), workerRoleEnv + "=" + os.Getenv(testCompilerRoleEnv), childWARP},
		dir:         dir,
		timeLimit:   compilerTimeLimit,
		memoryLimit: compilerMemoryLimit,
		log: func(kind, format string, args ...any) {
			fmt.Printf("log: "+kind+": "+format+"\n", args...)
		},
	})
	defer cl.close()
	in := bufio.NewReader(os.Stdin)
	if _, err := in.ReadString('\n'); err != nil {
		return 1
	}
	if code, err := cl.compile(smallText, "main", "ps_5_0"); err != nil {
		fmt.Printf("result: error %v\n", err)
	} else {
		fmt.Printf("result: %d bytes\n", len(code))
	}
	_, _ = io.Copy(io.Discard, in)
	return 0
}

// useWorkerHandle maps the section handle of the value "handle:hexbytes" and compares its first bytes
// with the hex bytes. It returns a text with the result.
func useWorkerHandle(value string) string {
	handle, want, _ := strings.Cut(value, ":")
	h, err := strconv.ParseUint(handle, 10, 64)
	if err != nil {
		return "bad handle value: " + err.Error()
	}
	magic, err := hex.DecodeString(want)
	if err != nil || len(magic) == 0 {
		return "bad hex bytes"
	}
	addr, err := windows.MapViewOfFile(windows.Handle(h), windows.FILE_MAP_READ, 0, 0, uintptr(len(magic)))
	if err != nil {
		return "the handle of the worker is not usable: " + err.Error()
	}
	defer windows.UnmapViewOfFile(addr)
	got := make([]byte, len(magic))
	if err := windows.ReadProcessMemory(windows.CurrentProcess(), addr, &got[0], uintptr(len(got)), nil); err != nil {
		return "the view of the handle is not readable: " + err.Error()
	}
	if bytes.Equal(got, magic) {
		return "the handle of the worker is usable"
	}
	return "the handle of the worker is not usable: the view holds other bytes"
}

// compilerCounts returns the processes that started and the requests that went out.
func (c *compiler) compilerCounts() (starts, requests int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.starts, c.requests
}

// newTestCompiler returns a compiler client whose process is the test binary in the role. The process
// gets the WARP variable and a temporary working folder. edit changes the config before the client
// exists; nil changes nothing. The cleanup of the test closes the client.
func newTestCompiler(t *testing.T, role string, edit func(*compilerConfig)) (*compiler, *lineLog) {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	logs := &lineLog{}
	cfg := compilerConfig{
		path:        exe,
		args:        []string{compilerArg},
		env:         []string{"SystemRoot=" + os.Getenv("SystemRoot"), workerRoleEnv + "=" + role, childWARP},
		dir:         t.TempDir(),
		timeLimit:   compilerTimeLimit,
		memoryLimit: compilerMemoryLimit,
		log: func(kind, format string, args ...any) {
			logs.logf(kind+": "+format, args...)
			t.Logf("compiler: "+kind+": "+format, args...)
		},
	}
	if edit != nil {
		edit(&cfg)
	}
	c := newCompiler(cfg)
	t.Cleanup(c.close)
	return c, logs
}

// compileCall is one call of a compile option.
type compileCall struct {
	src, entry, target string
}

// compileSpy is a compile option for a test. It records each call and calls compile. When swap is set,
// the compiler gets swap of each call in place of the text of the device.
type compileSpy struct {
	compile func(src, entry, target string) ([]byte, error)
	swap    func(src, entry, target string) string

	mu    sync.Mutex
	calls []compileCall
}

func (s *compileSpy) option(src, entry, target string) ([]byte, error) {
	s.mu.Lock()
	s.calls = append(s.calls, compileCall{src: src, entry: entry, target: target})
	s.mu.Unlock()
	if s.swap != nil {
		src = s.swap(src, entry, target)
	}
	return s.compile(src, entry, target)
}

// count returns the calls for the text src.
func (s *compileSpy) count(src string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for _, c := range s.calls {
		if c.src == src {
			n++
		}
	}
	return n
}

// first returns the text of the first call for the target, or an empty text. The empty target selects
// any target.
func (s *compileSpy) first(target string) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, c := range s.calls {
		if target == "" || c.target == target {
			return c.src
		}
	}
	return ""
}

// swapFirst returns a swap function for the first text of the target. The function gives bad of the
// entry point in place of that text, at each call with it.
func swapFirst(target string, bad func(entry string) string) func(src, entry, target string) string {
	var victim string
	return func(src, entry, t string) string {
		if t == target && victim == "" {
			victim = src
		}
		if src == victim {
			return bad(entry)
		}
		return src
	}
}

// familyThread runs one decoder family on a goroutine that stays on its OS thread, as the device needs.
type familyThread struct {
	work chan func()
	root *virgl.Decoder
}

// startFamily opens a WARP device with the compile option and runs its family on a new goroutine. The
// cleanup of the test closes the family.
func startFamily(t *testing.T, compile func(src, entry, target string) ([]byte, error)) *familyThread {
	t.Helper()
	f := &familyThread{work: make(chan func())}
	opened := make(chan error, 1)
	ended := make(chan struct{})
	go func() {
		defer close(ended)
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()
		root, _, err := virgl.NewDeviceDecoder(virgl.DeviceOptions{WARP: true, Compile: compile})
		if err != nil {
			opened <- err
			return
		}
		defer root.Close()
		f.root = root
		opened <- nil
		for fn := range f.work {
			fn()
		}
	}()
	if err := <-opened; err != nil {
		t.Fatalf("NewDeviceDecoder: %v", err)
	}
	t.Cleanup(func() {
		close(f.work)
		<-ended
	})
	return f
}

// recordingClient returns the client messages of the recording at path, which is relative to the
// directory of the module of ggfx.
func recordingClient(t *testing.T, path string) []byte {
	t.Helper()
	msgs, err := proto.ReadStream(filepath.Join(ggfxDir(t), filepath.FromSlash(path)))
	if err != nil {
		t.Fatal(err)
	}
	var client []byte
	for _, m := range msgs {
		if !m.Server {
			client = append(client, m.Data...)
		}
	}
	return client
}

// draw replays the recording at path through the vtest server of ggfx into a new sibling of the root.
// It returns the first error and the time of the replay. The end of the replay closes the sibling, so
// its resources leave the device. When the replay does not end within limit, draw fails the test and
// calls stop, which must end the compile.
func (f *familyThread) draw(t *testing.T, path string, limit time.Duration, stop func()) (error, time.Duration) {
	t.Helper()
	client := recordingClient(t, path)
	type result struct {
		err  error
		took time.Duration
	}
	done := make(chan result, 1)
	f.work <- func() {
		start := time.Now()
		sib, err := f.root.NewSibling()
		if err == nil {
			rw := struct {
				io.Reader
				io.Writer
			}{bytes.NewReader(client), io.Discard}
			err = vtest.Serve(rw, sib)
		}
		done <- result{err, time.Since(start)}
	}
	select {
	case r := <-done:
		return r.err, r.took
	case <-time.After(limit):
		t.Errorf("the replay of %s did not end within %v", path, limit)
		stop()
	}
	select {
	case r := <-done:
		return r.err, r.took
	case <-time.After(waitLong):
		t.Fatalf("the replay of %s did not end after the stop", path)
	}
	return nil, 0
}

// The recordings of the compiler tests. Each one draws with its own pair of shaders.
const (
	trianglePath = "virgl/testdata/limited/triangle.stream"
	scenePath    = "virgl/testdata/limited/scene.stream"
)

// TestCompilerGivesTheBytesOfCompileStage replays recordings through a device whose compiles go to the
// compiler process. Each bytecode of the process must equal the bytecode of virgl.CompileStage in the
// test process. The recordings hold pipelines and the built-in pairs of the depth clear and the copy.
func TestCompilerGivesTheBytesOfCompileStage(t *testing.T) {
	cl, _ := newTestCompiler(t, "worker", nil)
	var mu sync.Mutex
	var compared int
	same := func(src, entry, target string) ([]byte, error) {
		got, err := cl.compile(src, entry, target)
		if err != nil {
			return nil, err
		}
		want, err := virgl.CompileStage(src, entry, target)
		if err != nil {
			t.Errorf("CompileStage of a %s text in the test process: %v", target, err)
		} else if !bytes.Equal(got, want) {
			t.Errorf("the %s bytecode of the entry %s has %d bytes from the compiler process, %d bytes in the test process, and they differ", target, entry, len(got), len(want))
		}
		mu.Lock()
		compared++
		mu.Unlock()
		return got, nil
	}
	f := startFamily(t, same)
	for _, path := range []string{trianglePath, "virgl/testdata/limited/texture.stream", "virgl/testdata/limited/dsclear.stream", "virgl/testdata/limited/copypb.stream"} {
		if err, _ := f.draw(t, path, waitLong, cl.close); err != nil {
			t.Fatalf("replay %s: %v", path, err)
		}
	}
	if starts, requests := cl.compilerCounts(); compared == 0 || requests != compared || starts != 1 {
		t.Fatalf("%d bytecodes compared, %d requests in %d processes, want each request compared in one process", compared, requests, starts)
	}
	t.Logf("%d bytecodes of the compiler process equal the bytecodes of the test process", compared)
}

// TestCompilerTimeLimit gives a time limit of 2 s and a real text of 10000 statements. A timeout does
// not retry (so a slow shader cannot exceed the client submit timeout), so the pipeline fails after
// about 2 s. A second pipeline with that text fails at once without a compile, and a third text
// compiles in a new process.
func TestCompilerTimeLimit(t *testing.T) {
	const limit = 2 * time.Second
	cl, logs := newTestCompiler(t, "worker", func(cfg *compilerConfig) { cfg.timeLimit = limit })
	spy := &compileSpy{compile: cl.compile, swap: swapFirst("ps_5_0", slowText)}
	f := startFamily(t, spy.option)

	err, took := f.draw(t, trianglePath, limit+waitSlack, cl.close)
	if err == nil || !strings.Contains(err.Error(), "took more than 2s") {
		t.Fatalf("the pipeline of the slow text: error %v, want the time limit", err)
	}
	if took < limit || took > limit+waitSlack {
		t.Errorf("the pipeline of the slow text failed after %v, want about one time limit of %v", took, limit)
	}
	if starts, requests := cl.compilerCounts(); starts != 1 || requests != 2 {
		t.Errorf("%d requests in %d processes, want the vertex text and one try of the slow text in 1 process", requests, starts)
	}
	victim := spy.first("ps_5_0")
	err2, took2 := f.draw(t, trianglePath, waitLong, cl.close)
	if err2 == nil || err2.Error() != err.Error() {
		t.Errorf("the second pipeline of the slow text: error %v, want the error of the first pipeline", err2)
	}
	if n := spy.count(victim); n != 1 || took2 > time.Second {
		t.Errorf("the second pipeline compiled the slow text again: %d compiles, %v", n, took2)
	}
	if err, _ := f.draw(t, scenePath, waitLong, cl.close); err != nil {
		t.Fatalf("the pipeline of a third text: %v", err)
	}
	if starts, _ := cl.compilerCounts(); starts != 2 {
		t.Errorf("%d compiler processes started, want 2: the third text needs a new process", starts)
	}
	if n := logs.count("compiler timeout"); n != 1 {
		t.Errorf("%d timeout lines in the log %q, want 1", n, logs.all())
	}
}

// TestCompilerCrash gives the compiler a real expression of 4000 terms. On the test host that expression
// overflows the stack of d3dcompiler_47 (exception 0xc00000fd), and the compiler process ends. When
// another compiler does not crash, the test uses a role of the compiler process that exits during a
// compile. The client tries the text in two processes, and then the pipeline fails. A second pipeline
// with that text fails without a compile, and the next text compiles in a new process.
func TestCompilerCrash(t *testing.T) {
	bad, role := crashText, "worker"
	probe, _ := newTestCompiler(t, "worker", func(cfg *compilerConfig) { cfg.timeLimit = crashProbeLimit })
	if _, err := probe.compile(crashText("main"), "main", "ps_5_0"); err == nil || !strings.Contains(err.Error(), "ended during the compile") {
		t.Logf("the expression of 4000 terms does not crash d3dcompiler_47 on this host (error %v), so the test uses the role %s", err, compilerExitRole)
		bad = func(entry string) string { return exitMarker + crashText(entry) }
		role = compilerExitRole
	}
	probe.close()

	cl, logs := newTestCompiler(t, role, nil)
	spy := &compileSpy{compile: cl.compile, swap: swapFirst("ps_5_0", bad)}
	f := startFamily(t, spy.option)
	err, _ := f.draw(t, trianglePath, 2*(compilerTimeLimit+waitSlack), cl.close)
	if err == nil || !strings.Contains(err.Error(), "ended during the compile with exit code") {
		t.Fatalf("the pipeline of the bad text: error %v, want the end of the compiler process", err)
	}
	victim := spy.first("ps_5_0")
	err2, took2 := f.draw(t, trianglePath, waitLong, cl.close)
	if err2 == nil || err2.Error() != err.Error() {
		t.Errorf("the second pipeline of the bad text: error %v, want the error of the first pipeline", err2)
	}
	if n := spy.count(victim); n != 1 || took2 > time.Second {
		t.Errorf("the second pipeline compiled the bad text again: %d compiles, %v", n, took2)
	}
	if err, _ := f.draw(t, scenePath, waitLong, cl.close); err != nil {
		t.Fatalf("the pipeline of the next text: %v", err)
	}
	if starts, _ := cl.compilerCounts(); starts != 3 {
		t.Errorf("%d compiler processes started, want 3: the next text needs a new process", starts)
	}
	if n := logs.count("compiler end"); n != 2 {
		t.Errorf("%d end lines in the log %q, want 2: one for each try", n, logs.all())
	}
}

// TestCompilerMemoryLimit gives a memory limit of 64 MiB to a compiler process that commits 256 MiB
// before each compile. The process ends during the compile, and the device records the failure.
func TestCompilerMemoryLimit(t *testing.T) {
	cl, _ := newTestCompiler(t, compilerAllocRole, func(cfg *compilerConfig) { cfg.memoryLimit = 64 << 20 })
	spy := &compileSpy{compile: cl.compile}
	f := startFamily(t, spy.option)
	err, _ := f.draw(t, trianglePath, compilerTimeLimit+waitSlack, cl.close)
	if err == nil || !strings.Contains(err.Error(), "ended during the compile with exit code") {
		t.Fatalf("the pipeline in a compiler process of 64 MiB: error %v, want the end of the compiler process", err)
	}
	first := spy.first("")
	err2, _ := f.draw(t, trianglePath, waitLong, cl.close)
	if err2 == nil || err2.Error() != err.Error() {
		t.Errorf("the second pipeline: error %v, want the error of the first pipeline", err2)
	}
	if n := spy.count(first); n != 1 {
		t.Errorf("the text of the failed compile compiled %d times, want 1: the device did not record the failure", n)
	}
}

// TestCompilerHandles makes an inheritable section in the worker and gives its value to a role of the
// compiler process. The handle list of the start holds only the two pipes, so the role cannot use it.
func TestCompilerHandles(t *testing.T) {
	magic := make([]byte, 32)
	if _, err := rand.Read(magic); err != nil {
		t.Fatal(err)
	}
	sa := windows.SecurityAttributes{InheritHandle: 1}
	sa.Length = uint32(unsafe.Sizeof(sa))
	section, err := windows.CreateFileMapping(windows.InvalidHandle, &sa, windows.PAGE_READWRITE, 0, 4096, nil)
	if err != nil {
		t.Fatalf("CreateFileMapping: %v", err)
	}
	defer windows.CloseHandle(section)
	view, err := windows.MapViewOfFile(section, windows.FILE_MAP_WRITE, 0, 0, uintptr(len(magic)))
	if err != nil {
		t.Fatalf("MapViewOfFile: %v", err)
	}
	if err := windows.WriteProcessMemory(windows.CurrentProcess(), view, &magic[0], uintptr(len(magic)), nil); err != nil {
		t.Fatalf("WriteProcessMemory: %v", err)
	}
	_ = windows.UnmapViewOfFile(view)
	// The test process itself can use the handle through the function of the role.
	value := strconv.FormatUint(uint64(section), 10) + ":" + hex.EncodeToString(magic)
	if got := useWorkerHandle(value); got != "the handle of the worker is usable" {
		t.Fatalf("useWorkerHandle in the test process: %s", got)
	}

	cl, _ := newTestCompiler(t, compilerHandleRole, func(cfg *compilerConfig) {
		cfg.env = append(cfg.env, testHandleEnv+"="+value)
	})
	_, err = cl.compile("float4 main() : SV_Target { return 1; }", "main", "ps_5_0")
	if err == nil || !strings.HasPrefix(err.Error(), "the handle of the worker is not usable") {
		t.Fatalf("the role of the compiler process: %v, want a handle that it cannot use", err)
	}
}

// TestCompilerUnavailable verifies that a process that does not start, and a request that does not go
// out, give an error that wraps virgl.ErrCompilerUnavailable. The device does not record it, so the next
// pipeline compiles again.
func TestCompilerUnavailable(t *testing.T) {
	t.Run("start", func(t *testing.T) {
		cl, _ := newTestCompiler(t, "worker", func(cfg *compilerConfig) {
			cfg.path = filepath.Join(t.TempDir(), "missing.exe")
		})
		spy := &compileSpy{compile: cl.compile}
		f := startFamily(t, spy.option)
		for i := range 2 {
			err, _ := f.draw(t, trianglePath, waitLong, cl.close)
			if err == nil || !strings.Contains(err.Error(), virgl.ErrCompilerUnavailable.Error()) {
				t.Fatalf("pipeline %d without a compiler process: error %v, want the unavailable compiler", i, err)
			}
		}
		if n := spy.count(spy.first("")); n != 2 {
			t.Errorf("the text compiled %d times, want 2: the device recorded an unavailable compiler", n)
		}
		_, err := cl.compile("float4 main() : SV_Target { return 1; }", "main", "ps_5_0")
		if !errors.Is(err, virgl.ErrCompilerUnavailable) {
			t.Errorf("compile without a compiler process: %v, want an error that wraps virgl.ErrCompilerUnavailable", err)
		}
	})
	t.Run("write", func(t *testing.T) {
		cl, _ := newTestCompiler(t, compilerClosedInputRole, func(cfg *compilerConfig) { cfg.timeLimit = waitLong })
		// The request is larger than the buffer of the pipe, so it goes out only to a reader.
		src := "float4 main() : SV_Target { return 1; }\n" + strings.Repeat("// padding of the request\n", 4096)
		_, err := cl.compile(src, "main", "ps_5_0")
		if !errors.Is(err, virgl.ErrCompilerUnavailable) {
			t.Errorf("compile to a process that closed its input: %v, want an error that wraps virgl.ErrCompilerUnavailable", err)
		}
	})
}

// TestCompileFrames verifies the frames of the compiler protocol. A request and a reply keep their
// parts. A length above its limit gives an error before the reader allocates the frame.
func TestCompileFrames(t *testing.T) {
	req := compileRequest{src: "float4 main() : SV_Target { return 1; }", entry: "main", target: "ps_5_0"}
	frame, err := appendCompileRequest(nil, req)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := readCompileRequest(bytes.NewReader(frame)); err != nil || got != req {
		t.Fatalf("readCompileRequest = %+v, %v, want %+v", got, err, req)
	}
	if _, err := appendCompileRequest(nil, compileRequest{src: strings.Repeat("x", virgl.MaxCompileTextBytes+1), entry: "main", target: "ps_5_0"}); err == nil {
		t.Fatal("appendCompileRequest took a text above the limit")
	}
	// A whole request one byte above the limit, so only the limit refuses it.
	long := binary.LittleEndian.AppendUint32(nil, maxCompileRequestBytes+1)
	long = append(long, byte(len("main")), byte(len("ps_5_0")))
	long = append(long, "mainps_5_0"...)
	long = append(long, strings.Repeat("x", maxCompileRequestBytes+1-2-len("mainps_5_0"))...)
	if got, err := readCompileRequest(bytes.NewReader(long)); err == nil || errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("readCompileRequest of a request of %d bytes: %d bytes of text, %v, want an error of the limit", maxCompileRequestBytes+1, len(got.src), err)
	}
	if _, err := readCompileRequest(bytes.NewReader([]byte{4, 0, 0, 0, 9, 9, 0, 0})); err == nil {
		t.Fatal("readCompileRequest took names that do not fit in the request")
	}

	code := []byte{1, 2, 3}
	if got, err := readCompileReply(bytes.NewReader(appendCompileReply(nil, code, nil))); err != nil || !bytes.Equal(got.code, code) || got.failed {
		t.Fatalf("readCompileReply of bytecode = %+v, %v", got, err)
	}
	text := strings.Repeat("é", maxCompileErrorBytes)
	got, err := readCompileReply(bytes.NewReader(appendCompileReply(nil, nil, errors.New(text))))
	if err != nil || !got.failed || len(got.message) > maxCompileErrorBytes || !strings.HasPrefix(text, got.message) || !utf8.ValidString(got.message) {
		t.Fatalf("readCompileReply of a long error: %d bytes, %v, want the start of the text with at most %d bytes", len(got.message), err, maxCompileErrorBytes)
	}
	for _, head := range [][]byte{
		append([]byte{compileOK}, binary.LittleEndian.AppendUint32(nil, maxCompileCodeBytes+1)...),
		append([]byte{compileOK}, 0, 0, 0, 0),
		append([]byte{compileFailed}, binary.LittleEndian.AppendUint32(nil, maxCompileErrorBytes+1)...),
		{2, 0, 0, 0, 0},
	} {
		if _, err := readCompileReply(bytes.NewReader(head)); err == nil || errors.Is(err, io.ErrUnexpectedEOF) {
			t.Fatalf("readCompileReply of the header % x: %v, want a frame error", head, err)
		}
	}
}

// waitSlack is the time that a test allows above a time limit of the compiler. It holds the start of a
// process, the compile of the other stage, and the end of the job.
const waitSlack = 3 * time.Second

// crashProbeLimit is the time limit of the probe of the expression of 4000 terms.
const crashProbeLimit = 20 * time.Second

// slowText returns a pixel shader of 10000 statements with the entry point entry. On the test host,
// D3DCompile did not end within 150 s for it.
func slowText(entry string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "float4 %s(float4 p : SV_Position) : SV_Target {\n\tfloat a = p.x;\n\tfloat b = p.y;\n", entry)
	for i := range 10000 {
		fmt.Fprintf(&b, "\tif (a > %d) a = b;\n", i%10)
	}
	b.WriteString("\treturn float4(a, b, 0, 1);\n}\n")
	return b.String()
}

// crashText returns a pixel shader with one expression of 4000 terms and the entry point entry.
func crashText(entry string) string {
	return "float4 " + entry + "(float4 p : SV_Position) : SV_Target {\n\tfloat x = p.x;\n\treturn float4(" +
		strings.Repeat("x+", 3999) + "x, 0, 0, 1);\n}\n"
}
