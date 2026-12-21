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

package gpurender

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"z.gfire.dev/gvx/ext/extensions/gpu/gpuproto"
	"z.gfire.dev/gvx/pkg/gvx"
	"z.gfire.dev/gvx/pkg/gvx/helperhandles"
)

const (
	childRoleEnv    = "GVX_GPU_TEST_CHILD"
	childPIDFileEnv = "GVX_GPU_TEST_PIDFILE"
	grandPIDFileEnv = "GVX_GPU_TEST_GRANDCHILD_PIDFILE"
	childStderrEnv  = "GVX_GPU_TEST_STDERR"
	testWait        = 20 * time.Second
	shortTimeout    = 400 * time.Millisecond
)

// The test child is this test binary. TestMain selects the child role from the
// environment variable that the test puts into defaultDriverEnv.
func TestMain(m *testing.M) {
	if role := os.Getenv(childRoleEnv); role != "" {
		os.Exit(runTestChild(role))
	}
	os.Exit(m.Run())
}

// childCaps is the capset table of a test child in virgl mode.
var childCaps = []gpuproto.CapsetInfo{
	{ID: gpuproto.CapsetVirgl, MaxVersion: 1, MaxSize: 16},
	{ID: gpuproto.CapsetVirgl2, MaxVersion: 2, MaxSize: 32},
}

// childCapsetData returns the bytes that a test child sends for one capset.
func childCapsetData(id, version, size uint32) []byte {
	data := make([]byte, size)
	for i := range data {
		data[i] = byte(id*31 + version*7 + uint32(i))
	}
	return data
}

func childPipes() (in, out *os.File, err error) {
	handles, err := helperhandles.Parse(os.Getenv(helperhandles.Env))
	if err != nil {
		return nil, nil, err
	}
	if len(handles) != gpuproto.PipeCount {
		return nil, nil, fmt.Errorf("%s has %d values, want %d", helperhandles.Env, len(handles), gpuproto.PipeCount)
	}
	in = os.NewFile(handles[gpuproto.PipeRequests], "child-requests")
	out = os.NewFile(handles[gpuproto.PipeReplies], "child-replies")
	if in == nil || out == nil {
		return nil, nil, errors.New("a listed value is not a handle")
	}
	return in, out, nil
}

func childReadRequest(in io.Reader) (gpuproto.Header, []byte, error) {
	var buf [gpuproto.HeaderSize]byte
	if _, err := io.ReadFull(in, buf[:]); err != nil {
		return gpuproto.Header{}, nil, err
	}
	hdr, err := gpuproto.ParseHeader(buf[:], gpuproto.ToRenderer)
	if err != nil {
		return gpuproto.Header{}, nil, err
	}
	payload := make([]byte, hdr.PayloadLen)
	if _, err := io.ReadFull(in, payload); err != nil {
		return gpuproto.Header{}, nil, err
	}
	return hdr, payload, nil
}

func childReply(out io.Writer, req gpuproto.Header, status gpuproto.Status, payload []byte) error {
	frame := gpuproto.AppendHeader(nil, gpuproto.Header{
		Magic:      gpuproto.Magic,
		Op:         req.Op,
		Flags:      gpuproto.FlagReply,
		Seq:        req.Seq,
		CtxID:      req.CtxID,
		PayloadLen: uint32(len(payload)),
		Status:     status,
	})
	_, err := out.Write(append(frame, payload...))
	return err
}

func childFenceDone(out io.Writer, ctxID, ringIdx uint32, fenceID uint64) error {
	payload := gpuproto.AppendPayload(nil, gpuproto.FenceDoneEvent{RingIdx: ringIdx, FenceID: fenceID})
	frame := gpuproto.AppendHeader(nil, gpuproto.Header{
		Magic:      gpuproto.Magic,
		Op:         gpuproto.OpFenceDone,
		Flags:      gpuproto.FlagEvent,
		CtxID:      ctxID,
		PayloadLen: uint32(len(payload)),
	})
	_, err := out.Write(append(frame, payload...))
	return err
}

// runTestChild serves the protocol on the inherited pipes and returns the exit
// code. It exits with 0 when the client closes the request pipe.
func runTestChild(role string) int {
	if path := os.Getenv(childPIDFileEnv); path != "" {
		_ = os.WriteFile(path, []byte(strconv.Itoa(os.Getpid())), 0o600)
	}
	if os.Getenv(childStderrEnv) != "" {
		wd, _ := os.Getwd()
		fmt.Fprintf(os.Stderr, "child started cwd=%s\n", wd)
	}
	switch role {
	case "exit-now":
		return 5
	case "sleeper":
		time.Sleep(30 * time.Second)
		return 0
	}
	in, out, err := childPipes()
	if err != nil {
		return 10
	}
	if role == "holder" {
		// Hold the pipe ends until the client closes the request pipe.
		time.AfterFunc(30*time.Second, func() { os.Exit(0) })
		_, _ = io.Copy(io.Discard, in)
		return 0
	}
	for {
		hdr, payload, err := childReadRequest(in)
		if err != nil {
			if errors.Is(err, io.EOF) {
				return 0
			}
			return 11
		}
		switch hdr.Op {
		case gpuproto.OpHello:
			if role == "silent-hello" {
				_, _ = io.Copy(io.Discard, in)
				return 0
			}
			req, err := gpuproto.DecodePayload[gpuproto.HelloRequest](payload)
			if err != nil {
				return 12
			}
			reply, err := gpuproto.AppendHello(nil, gpuproto.HelloInfo{Mode: req.Mode, Build: "test-child", Caps: childCaps})
			if err != nil || childReply(out, hdr, gpuproto.StatusOK, reply) != nil {
				return 13
			}
		case gpuproto.OpGetCapset:
			req, err := gpuproto.DecodePayload[gpuproto.GetCapsetRequest](payload)
			if err != nil {
				return 14
			}
			status, data := gpuproto.StatusInvalid, []byte(nil)
			for _, info := range childCaps {
				if info.ID == req.ID && req.Version <= info.MaxVersion {
					status, data = gpuproto.StatusOK, childCapsetData(req.ID, req.Version, info.MaxSize)
				}
			}
			if childReply(out, hdr, status, data) != nil {
				return 15
			}
		default:
			if code, done := childAfterHandshake(role, in, out, hdr, payload); done {
				return code
			}
		}
	}
}

// startGrandchild starts a process that inherits both pipe ends of the child,
// and writes its process identifier to the grandchild file. It returns the
// exit code of the child.
func startGrandchild(grandRole string) int {
	value := os.Getenv(helperhandles.Env)
	handles, err := helperhandles.Parse(value)
	if err != nil {
		return 20
	}
	inherit := make([]syscall.Handle, len(handles))
	for i, h := range handles {
		if err := windows.SetHandleInformation(windows.Handle(h), windows.HANDLE_FLAG_INHERIT, windows.HANDLE_FLAG_INHERIT); err != nil {
			return 21
		}
		inherit[i] = syscall.Handle(h)
	}
	exe, err := os.Executable()
	if err != nil {
		return 22
	}
	cmd := exec.Command(exe)
	cmd.Env = []string{childRoleEnv + "=" + grandRole, helperhandles.Env + "=" + value, "SystemRoot=" + os.Getenv("SystemRoot")}
	cmd.SysProcAttr = &syscall.SysProcAttr{AdditionalInheritedHandles: inherit}
	if err := cmd.Start(); err != nil {
		return 23
	}
	if err := os.WriteFile(os.Getenv(grandPIDFileEnv), []byte(strconv.Itoa(cmd.Process.Pid)), 0o600); err != nil {
		return 24
	}
	return 9
}

// childAfterHandshake serves one request after the handshake. It returns done
// when the child must exit with code.
func childAfterHandshake(role string, in io.Reader, out io.Writer, hdr gpuproto.Header, payload []byte) (code int, done bool) {
	switch role {
	case "exit-after-handshake":
		return 7, true
	case "grandchild-sleep":
		return startGrandchild("sleeper"), true
	case "grandchild-hold":
		return startGrandchild("holder"), true
	case "bad-frame":
		_, _ = out.Write(bytes.Repeat([]byte{0xff}, gpuproto.HeaderSize))
		_, _ = io.Copy(io.Discard, in)
		return 0, true
	case "fd-reply":
		// A descriptor flag is valid for a blob reply. The Windows client has no descriptor.
		_, _ = out.Write(gpuproto.AppendHeader(nil, gpuproto.Header{
			Magic: gpuproto.Magic,
			Op:    gpuproto.OpBlobCreate,
			Flags: gpuproto.FlagReply | gpuproto.FlagFD,
			Seq:   hdr.Seq,
			CtxID: hdr.CtxID,
		}))
		_, _ = io.Copy(io.Discard, in)
		return 0, true
	case "silent":
		_, _ = io.Copy(io.Discard, in)
		return 0, true
	case "partial-frame":
		// The whole reply ends the request, so only the deadline of the frame runs after it.
		if err := childReply(out, hdr, gpuproto.StatusOK, nil); err != nil {
			return 25, true
		}
		_, _ = out.Write(make([]byte, gpuproto.HeaderSize/2))
		_, _ = io.Copy(io.Discard, in)
		return 0, true
	}
	if hdr.Op == gpuproto.OpSubmit {
		_, fence, err := gpuproto.DecodeSubmit(payload)
		if err != nil {
			return 16, true
		}
		if err := childReply(out, hdr, gpuproto.StatusOK, nil); err != nil {
			return 17, true
		}
		if fence != nil && childFenceDone(out, hdr.CtxID, fence.RingIdx, fence.ID) != nil {
			return 18, true
		}
		return 0, false
	}
	if err := childReply(out, hdr, gpuproto.StatusOK, nil); err != nil {
		return 19, true
	}
	return 0, false
}

// testChild is the renderer process of a test. It mimics the spawn of the
// sandbox: os/exec starts the process, and a Job Object can end its tree.
type testChild struct {
	cmd    *exec.Cmd
	job    windows.Handle // zero when the spawn has no Job Object
	exited atomic.Bool
}

func (c *testChild) PID() int { return c.cmd.Process.Pid }

func (c *testChild) Wait() error {
	err := c.cmd.Wait()
	c.exited.Store(true)
	var exit *exec.ExitError
	if errors.As(err, &exit) {
		code := uint32(exit.ExitCode())
		return &gvx.HelperExitError{Name: "test-child", Code: code, Killed: code == gvx.HelperKillExitCode}
	}
	return err
}

func (c *testChild) Kill() error {
	if c.job != 0 {
		return windows.TerminateJobObject(c.job, gvx.HelperKillExitCode)
	}
	if c.exited.Load() {
		return nil
	}
	h, err := windows.OpenProcess(windows.PROCESS_TERMINATE, false, uint32(c.cmd.Process.Pid))
	if err != nil {
		return nil
	}
	defer windows.CloseHandle(h)
	return windows.TerminateProcess(h, gvx.HelperKillExitCode)
}

// testSpawner starts test children. Without a Job Object a kill ends only the
// process itself.
type testSpawner struct {
	withJob bool

	mu   sync.Mutex
	jobs []windows.Handle
}

func (s *testSpawner) spawn(_ context.Context, spec gvx.HelperSpec) (child, error) {
	inherit := make([]syscall.Handle, 0, len(spec.ExtraFiles))
	values := make([]uintptr, 0, len(spec.ExtraFiles))
	for _, f := range spec.ExtraFiles {
		raw, err := f.SyscallConn()
		if err != nil {
			return nil, err
		}
		var setErr error
		var h windows.Handle
		ctlErr := raw.Control(func(fd uintptr) {
			h = windows.Handle(fd)
			setErr = windows.SetHandleInformation(h, windows.HANDLE_FLAG_INHERIT, windows.HANDLE_FLAG_INHERIT)
		})
		if err := errors.Join(ctlErr, setErr); err != nil {
			return nil, err
		}
		inherit = append(inherit, syscall.Handle(h))
		values = append(values, uintptr(h))
	}
	cmd := &exec.Cmd{
		Path:   spec.Path,
		Args:   append([]string{spec.Path}, spec.Args...),
		Env:    append(slices.Clone(spec.Env), helperhandles.Env+"="+helperhandles.Format(values)),
		Dir:    spec.Dir,
		Stdin:  spec.Stdin,
		Stdout: spec.Stdout,
		Stderr: spec.Stderr,
		SysProcAttr: &syscall.SysProcAttr{
			HideWindow:                 true,
			CreationFlags:              windows.CREATE_NO_WINDOW,
			AdditionalInheritedHandles: inherit,
		},
	}
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	tc := &testChild{cmd: cmd}
	if s.withJob {
		job, err := s.assignJob(cmd.Process.Pid)
		if err != nil {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
			return nil, err
		}
		tc.job = job
	}
	return tc, nil
}

// assignJob puts the process pid into a new Job Object. The job ends its
// processes when the test closes the job handle.
func (s *testSpawner) assignJob(pid int) (windows.Handle, error) {
	job, err := windows.CreateJobObject(nil, nil)
	if err != nil {
		return 0, err
	}
	var limits windows.JOBOBJECT_EXTENDED_LIMIT_INFORMATION
	limits.BasicLimitInformation.LimitFlags = windows.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
	if _, err := windows.SetInformationJobObject(job, windows.JobObjectExtendedLimitInformation, uintptr(unsafe.Pointer(&limits)), uint32(unsafe.Sizeof(limits))); err != nil {
		_ = windows.CloseHandle(job)
		return 0, err
	}
	proc, err := windows.OpenProcess(windows.PROCESS_SET_QUOTA|windows.PROCESS_TERMINATE, false, uint32(pid))
	if err != nil {
		_ = windows.CloseHandle(job)
		return 0, err
	}
	defer windows.CloseHandle(proc)
	if err := windows.AssignProcessToJobObject(job, proc); err != nil {
		_ = windows.CloseHandle(job)
		return 0, err
	}
	s.mu.Lock()
	s.jobs = append(s.jobs, job)
	s.mu.Unlock()
	return job, nil
}

func (s *testSpawner) close() {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, job := range s.jobs {
		_ = windows.CloseHandle(job)
	}
	s.jobs = nil
}

// useTestSpawner makes Start run its children through a test spawner.
func useTestSpawner(t *testing.T, withJob bool) {
	t.Helper()
	s := &testSpawner{withJob: withJob}
	old := spawnForTests
	spawnForTests = s.spawn
	t.Cleanup(func() {
		spawnForTests = old
		s.close()
	})
}

type testSink struct {
	fenceDone    chan uint64
	rendererLost chan error
}

func newTestSink() *testSink {
	return &testSink{fenceDone: make(chan uint64, 16), rendererLost: make(chan error, 4)}
}

func (s *testSink) FenceDone(_, _ uint32, fenceID uint64) {
	select {
	case s.fenceDone <- fenceID:
	default:
	}
}

func (s *testSink) ContextLost(uint32) {}

func (s *testSink) RendererLost(err error) {
	select {
	case s.rendererLost <- err:
	default:
	}
}

func (s *testSink) waitLost(t *testing.T) error {
	t.Helper()
	select {
	case err := <-s.rendererLost:
		return err
	case <-time.After(testWait):
		t.Fatal("RendererLost was not called")
		return nil
	}
}

// setChildRole makes the next renderer child run role, with extra variables.
func setChildRole(t *testing.T, role string, extra ...string) {
	t.Helper()
	old := defaultDriverEnv
	defaultDriverEnv = append([]string{childRoleEnv + "=" + role}, extra...)
	t.Cleanup(func() { defaultDriverEnv = old })
}

func testExecutable(t *testing.T) string {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}
	return exe
}

// closeWithin closes c and fails the test when Close does not return in time.
func closeWithin(t *testing.T, c *Client, d time.Duration) {
	t.Helper()
	done := make(chan struct{})
	go func() {
		_ = c.Close()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(d):
		t.Fatalf("Close did not return within %s", d)
	}
}

// startTestClientWith starts a child with role through a test spawner, and
// closes the client at cleanup. extra are more variables for the child.
func startTestClientWith(t *testing.T, role string, opts Options, withJob bool, extra ...string) (*Client, *testSink) {
	t.Helper()
	useTestSpawner(t, withJob)
	setChildRole(t, role, extra...)
	opts.Path = testExecutable(t)
	opts.Mode = gpuproto.ModeVirgl
	if opts.StartTimeout == 0 {
		opts.StartTimeout = testWait
	}
	c, err := Start(context.Background(), opts)
	if err != nil {
		t.Fatalf("Start(%s): %v", role, err)
	}
	t.Cleanup(func() {
		done := make(chan struct{})
		go func() {
			_ = c.Close()
			close(done)
		}()
		select {
		case <-done:
		case <-time.After(testWait):
		}
	})
	sink := newTestSink()
	c.SetEventSink(sink)
	return c, sink
}

func startTestClient(t *testing.T, role string, opts Options, extra ...string) (*Client, *testSink) {
	t.Helper()
	return startTestClientWith(t, role, opts, true, extra...)
}

// waitPIDFile returns the process identifier that a test child wrote to path.
func waitPIDFile(t *testing.T, path string) uint32 {
	t.Helper()
	deadline := time.Now().Add(testWait)
	for time.Now().Before(deadline) {
		if raw, err := os.ReadFile(path); err == nil && len(raw) > 0 {
			pid, err := strconv.ParseUint(strings.TrimSpace(string(raw)), 10, 32)
			if err != nil {
				t.Fatalf("pid %q in %s: %v", raw, path, err)
			}
			return uint32(pid)
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("no pid in %s", path)
	return 0
}

// processAlive reports whether the process pid is running.
func processAlive(pid uint32) bool {
	h, err := windows.OpenProcess(windows.SYNCHRONIZE, false, pid)
	if err != nil {
		return false
	}
	defer windows.CloseHandle(h)
	event, _ := windows.WaitForSingleObject(h, 0)
	return event != windows.WAIT_OBJECT_0
}

// assertProcessGone fails the test when the process pid is still running after
// a short wait.
func assertProcessGone(t *testing.T, pid uint32) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for processAlive(pid) {
		if time.Now().After(deadline) {
			t.Fatalf("process %d is still running", pid)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// terminatePID ends the process pid. Tests use it to clean up a descendant.
func terminatePID(pid uint32) {
	if h, err := windows.OpenProcess(windows.PROCESS_TERMINATE, false, pid); err == nil {
		_ = windows.TerminateProcess(h, 1)
		_ = windows.CloseHandle(h)
	}
}

func assertExited(t *testing.T, c *Client) {
	t.Helper()
	select {
	case <-c.proc.exited:
	case <-time.After(testWait):
		t.Fatal("the renderer child is still running")
	}
}

func TestStartHandshakeCachesCapsets(t *testing.T) {
	c, _ := startTestClient(t, "serve", Options{})

	if got := c.Mode(); got != gpuproto.ModeVirgl {
		t.Fatalf("Mode() = %v, want %v", got, gpuproto.ModeVirgl)
	}
	if got := c.Build(); got != "test-child" {
		t.Fatalf("Build() = %q, want %q", got, "test-child")
	}
	if c.PID() <= 0 {
		t.Fatalf("PID() = %d, want a process ID", c.PID())
	}
	for _, info := range childCaps {
		for version := range info.MaxVersion + 1 {
			got, ok := c.Capset(info.ID, version)
			if !ok {
				t.Fatalf("Capset(%d, %d) ok = false, want true", info.ID, version)
			}
			if want := childCapsetData(info.ID, version, info.MaxSize); !bytes.Equal(got, want) {
				t.Fatalf("Capset(%d, %d) = %x, want %x", info.ID, version, got, want)
			}
		}
		if _, ok := c.Capset(info.ID, info.MaxVersion+1); ok {
			t.Fatalf("Capset(%d, %d) ok = true, want false above the maximum version", info.ID, info.MaxVersion+1)
		}
	}
	if _, ok := c.Capset(gpuproto.CapsetVenus, 0); ok {
		t.Fatal("Capset(CapsetVenus, 0) ok = true, want false")
	}
	first, _ := c.Capset(gpuproto.CapsetVirgl2, 0)
	first[0] ^= 0xff
	if again, _ := c.Capset(gpuproto.CapsetVirgl2, 0); again[0] == first[0] {
		t.Fatal("a change of the returned capset slice changed the cache")
	}
}

func TestRequestsAndEventsCrossThePipes(t *testing.T) {
	c, sink := startTestClient(t, "serve", Options{})
	ctx := context.Background()

	var wg sync.WaitGroup
	errs := make(chan error, 8)
	for id := uint32(1); id <= 8; id++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			errs <- c.CreateContext(ctx, id, gpuproto.CapsetVirgl2, "ctx")
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatalf("CreateContext: %v", err)
		}
	}
	if err := c.Transfer(ctx, gpuproto.Transfer{CtxID: 1, ResID: 5, Direction: gpuproto.TransferToHost}); err != nil {
		t.Fatalf("Transfer: %v", err)
	}

	// The command is larger than the buffer of a pipe, so the write blocks until
	// the child reads.
	cmd := make([]byte, 4<<20)
	if err := c.Submit(1, cmd, &gpuproto.Fence{RingIdx: 3, ID: 77}); err != nil {
		t.Fatalf("Submit: %v", err)
	}
	select {
	case id := <-sink.fenceDone:
		if id != 77 {
			t.Fatalf("FenceDone id = %d, want 77", id)
		}
	case <-time.After(testWait):
		t.Fatal("FENCE_DONE did not arrive")
	}
	if err := c.UnrefResource(1, 5); err != nil {
		t.Fatalf("UnrefResource: %v", err)
	}
	if err := c.DestroyContext(1); err != nil {
		t.Fatalf("DestroyContext: %v", err)
	}
}

// TestEndOfFileEndsTheChild closes the pipes and ends no process. The child must
// then exit by itself, also when it needs more time than KillGrace.
func TestEndOfFileEndsTheChild(t *testing.T) {
	c, _ := startTestClient(t, "serve", Options{})
	c.lose(errClosed, false)
	assertExited(t, c)
	if code := exitCode(c.proc); code != 0 {
		t.Fatalf("exit code = %d, want 0 after end of file on the request pipe", code)
	}
}

// TestCloseEndsTheChildThroughThePipes accepts a killed child only after
// KillGrace. The race detector delays the exit of a child by about one second.
func TestCloseEndsTheChildThroughThePipes(t *testing.T) {
	c, _ := startTestClient(t, "serve", Options{})
	start := time.Now()
	if err := c.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	took := time.Since(start)
	assertExited(t, c)
	if code := exitCode(c.proc); code != 0 && took < KillGrace {
		t.Fatalf("exit code = %d after %v, want 0 before the end of KillGrace", code, took)
	}
	if err := c.CreateContext(context.Background(), 1, gpuproto.CapsetVirgl2, ""); !errors.Is(err, gpuproto.ErrRendererLost) {
		t.Fatalf("CreateContext after Close = %v, want ErrRendererLost", err)
	}
	if err := c.Close(); err != nil {
		t.Fatalf("second Close: %v", err)
	}
}

func TestCloseEndsADescendantThatKeepsTheJob(t *testing.T) {
	dir := t.TempDir()
	grandFile := filepath.Join(dir, "grandchild.pid")
	c, _ := startTestClient(t, "grandchild-sleep", Options{RequestTimeout: testWait}, grandPIDFileEnv+"="+grandFile)
	err := c.CreateContext(context.Background(), 1, gpuproto.CapsetVirgl2, "")
	if !errors.Is(err, gpuproto.ErrRendererLost) {
		t.Fatalf("CreateContext = %v, want ErrRendererLost", err)
	}
	grand := waitPIDFile(t, grandFile)
	t.Cleanup(func() { terminatePID(grand) })

	closeWithin(t, c, 10*time.Second)
	assertProcessGone(t, grand)
}

func TestCloseReturnsWhileADescendantHoldsThePipes(t *testing.T) {
	dir := t.TempDir()
	grandFile := filepath.Join(dir, "grandchild.pid")
	// The spawn has no Job Object, so only the pipes can free the client.
	c, _ := startTestClientWith(t, "grandchild-hold", Options{RequestTimeout: testWait}, false, grandPIDFileEnv+"="+grandFile)
	err := c.CreateContext(context.Background(), 1, gpuproto.CapsetVirgl2, "")
	if !errors.Is(err, gpuproto.ErrRendererLost) {
		t.Fatalf("CreateContext = %v, want ErrRendererLost", err)
	}
	grand := waitPIDFile(t, grandFile)
	t.Cleanup(func() { terminatePID(grand) })

	closeWithin(t, c, 10*time.Second)
}

func TestLossOfTheRenderer(t *testing.T) {
	for _, tc := range []struct {
		role     string
		wantText string
		wantErr  error
	}{
		{role: "exit-after-handshake", wantText: "exited"},
		{role: "bad-frame", wantText: "protocol error"},
		{role: "fd-reply", wantText: "FlagFD"},
		{role: "silent", wantText: "no reply", wantErr: ErrRendererHung},
	} {
		t.Run(tc.role, func(t *testing.T) {
			c, sink := startTestClient(t, tc.role, Options{RequestTimeout: shortTimeout})
			err := c.CreateContext(context.Background(), 1, gpuproto.CapsetVirgl2, "")
			if !errors.Is(err, gpuproto.ErrRendererLost) {
				t.Fatalf("CreateContext = %v, want an error that wraps ErrRendererLost", err)
			}
			if !strings.Contains(err.Error(), tc.wantText) {
				t.Fatalf("CreateContext = %q, want text %q", err, tc.wantText)
			}
			if tc.wantErr != nil && !errors.Is(err, tc.wantErr) {
				t.Fatalf("CreateContext = %v, want an error that wraps %v", err, tc.wantErr)
			}
			if lost := sink.waitLost(t); !errors.Is(lost, gpuproto.ErrRendererLost) {
				t.Fatalf("RendererLost(%v), want an error that wraps ErrRendererLost", lost)
			}
			if err := c.Submit(1, nil, nil); !errors.Is(err, gpuproto.ErrRendererLost) {
				t.Fatalf("Submit after loss = %v, want ErrRendererLost", err)
			}
			assertExited(t, c)
		})
	}
}

// TestLossByAnIncompleteFrame starts a child that answers one request and then sends half of a header.
// No request waits at that time, so the client loses the renderer only because the frame stays incomplete.
func TestLossByAnIncompleteFrame(t *testing.T) {
	// The timeout also limits the first request, so it leaves time for a slow host.
	c, sink := startTestClient(t, "partial-frame", Options{RequestTimeout: 2 * time.Second})
	if err := c.CreateContext(context.Background(), 1, gpuproto.CapsetVirgl2, ""); err != nil {
		t.Fatalf("CreateContext: %v", err)
	}
	lost := sink.waitLost(t)
	if !errors.Is(lost, gpuproto.ErrRendererLost) || !errors.Is(lost, ErrRendererHung) || !strings.Contains(lost.Error(), "incomplete frame") {
		t.Fatalf("RendererLost(%v), want an error that wraps ErrRendererLost and ErrRendererHung with the text %q", lost, "incomplete frame")
	}
	if err := c.Submit(1, nil, nil); !errors.Is(err, gpuproto.ErrRendererLost) {
		t.Fatalf("Submit after loss = %v, want ErrRendererLost", err)
	}
	assertExited(t, c)
}

func TestLossByExitReportsTheExitCode(t *testing.T) {
	c, _ := startTestClient(t, "exit-after-handshake", Options{})
	err := c.CreateContext(context.Background(), 1, gpuproto.CapsetVirgl2, "")
	var exit *ExitError
	if !errors.As(err, &exit) || exit.Code != 7 {
		t.Fatalf("CreateContext = %v, want *ExitError with code 7", err)
	}
}

func TestExitCauseMapsTheHelperError(t *testing.T) {
	for _, tc := range []struct {
		name     string
		waitErr  error
		wantCode int
		wantExit bool
		wantText string
	}{
		{name: "exit code 0", wantCode: 0, wantExit: true},
		{name: "exit code 7", waitErr: &gvx.HelperExitError{Name: "r", Code: 7}, wantCode: 7, wantExit: true},
		{name: "crash code", waitErr: &gvx.HelperExitError{Name: "r", Code: 0xC0000005}, wantCode: 0xC0000005, wantExit: true},
		{name: "killed", waitErr: &gvx.HelperExitError{Name: "r", Code: gvx.HelperKillExitCode, Killed: true}, wantCode: -1, wantText: "killed"},
		{name: "wait failure", waitErr: errors.New("wait failed"), wantCode: -1, wantText: "wait failed"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := &process{exited: make(chan struct{}), waitErr: tc.waitErr}
			close(p.exited)
			cause := exitCause(p)
			var exit *ExitError
			if got := errors.As(cause, &exit); got != tc.wantExit {
				t.Fatalf("exitCause = %v, ExitError = %v, want %v", cause, got, tc.wantExit)
			}
			if tc.wantExit && exit.Code != tc.wantCode {
				t.Fatalf("exitCause code = %d, want %d", exit.Code, tc.wantCode)
			}
			if tc.wantText != "" && !strings.Contains(cause.Error(), tc.wantText) {
				t.Fatalf("exitCause = %q, want text %q", cause, tc.wantText)
			}
			if got := exitCode(p); got != tc.wantCode {
				t.Fatalf("exitCode = %d, want %d", got, tc.wantCode)
			}
		})
	}
	if got := exitCode(&process{exited: make(chan struct{})}); got != -1 {
		t.Fatalf("exitCode of a running process = %d, want -1", got)
	}
}

func TestResourceAndBlobAreRefusedWithoutBacking(t *testing.T) {
	c, _ := startTestClient(t, "serve", Options{})
	ctx := context.Background()
	if err := c.CreateContext(ctx, 1, gpuproto.CapsetVirgl2, ""); err != nil {
		t.Fatalf("CreateContext: %v", err)
	}

	blob, err := c.CreateResource(ctx, gpuproto.ResourceCreate{CtxID: 1, ResID: 2, Size: 4096})
	if !errors.Is(err, ErrNoBacking) || !errors.Is(err, errors.ErrUnsupported) {
		t.Fatalf("CreateResource = %v, want ErrNoBacking that wraps errors.ErrUnsupported", err)
	}
	if blob.Shm != nil || blob.HostSize != 0 {
		t.Fatalf("CreateResource returned blob %+v, want zero", blob)
	}
	if !strings.Contains(err.Error(), "backing") {
		t.Fatalf("CreateResource error %q does not name the backing", err)
	}
	blob, err = c.CreateBlob(ctx, gpuproto.BlobCreate{
		CtxID: 1, ResID: 3, BlobMem: gpuproto.BlobMemHost3D, BlobFlags: gpuproto.BlobFlagMappable, Size: 4096,
	})
	if !errors.Is(err, ErrNoBacking) || blob.Shm != nil {
		t.Fatalf("CreateBlob = %+v, %v, want ErrNoBacking", blob, err)
	}
	// A refusal sends nothing and does not lose the renderer.
	if err := c.CreateContext(ctx, 2, gpuproto.CapsetVirgl2, ""); err != nil {
		t.Fatalf("CreateContext after the refusals: %v", err)
	}
}

func TestStderrAndDirOfTheRenderer(t *testing.T) {
	var mu sync.Mutex
	var lines []string
	logged := func() []string {
		mu.Lock()
		defer mu.Unlock()
		return slices.Clone(lines)
	}
	c, _ := startTestClient(t, "serve", Options{Log: func(line string) {
		mu.Lock()
		lines = append(lines, line)
		mu.Unlock()
	}}, childStderrEnv+"=1")
	_ = c

	// The renderer starts in the directory of its executable.
	want := filepath.Dir(testExecutable(t))
	deadline := time.Now().Add(testWait)
	var got string
	for time.Now().Before(deadline) {
		for _, line := range logged() {
			if rest, ok := strings.CutPrefix(line, "child started cwd="); ok {
				got = rest
			}
		}
		if got != "" {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if got == "" {
		t.Fatalf("Log got no stderr line of the renderer: %q", logged())
	}
	gotInfo, err1 := os.Stat(got)
	wantInfo, err2 := os.Stat(want)
	if err1 != nil || err2 != nil || !os.SameFile(gotInfo, wantInfo) {
		t.Fatalf("renderer directory = %q, want %q", got, want)
	}
}

func TestStartFailureEndsTheChild(t *testing.T) {
	t.Run("child exits before HELLO", func(t *testing.T) {
		useTestSpawner(t, true)
		setChildRole(t, "exit-now", childStderrEnv+"=1")
		c, err := Start(context.Background(), Options{Path: testExecutable(t), Mode: gpuproto.ModeVirgl, StartTimeout: testWait})
		if c != nil {
			_ = c.Close()
			t.Fatal("Start succeeded with a child that exits at once")
		}
		var se *StartError
		var exit *ExitError
		if !errors.As(err, &se) || !errors.As(err, &exit) || exit.Code != 5 {
			t.Fatalf("Start error = %v, want *StartError that wraps *ExitError with code 5", err)
		}
		if se.ExitCode != 5 {
			t.Fatalf("StartError.ExitCode = %d, want 5", se.ExitCode)
		}
		if len(se.Stderr) == 0 || !strings.HasPrefix(se.Stderr[len(se.Stderr)-1], "child started cwd=") {
			t.Fatalf("StartError.Stderr = %q, want the stderr line of the child", se.Stderr)
		}
	})
	t.Run("child does not answer HELLO", func(t *testing.T) {
		useTestSpawner(t, true)
		pidFile := filepath.Join(t.TempDir(), "child.pid")
		setChildRole(t, "silent-hello", childPIDFileEnv+"="+pidFile)
		// Cancel the start after the child exists, so the child cannot be killed
		// before it wrote its pid.
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		go func() {
			deadline := time.Now().Add(testWait)
			for time.Now().Before(deadline) {
				if raw, err := os.ReadFile(pidFile); err == nil && len(raw) > 0 {
					cancel()
					return
				}
				time.Sleep(5 * time.Millisecond)
			}
			cancel()
		}()
		c, err := Start(ctx, Options{Path: testExecutable(t), Mode: gpuproto.ModeVirgl, StartTimeout: testWait})
		if c != nil {
			_ = c.Close()
			t.Fatal("Start succeeded with a child that does not answer")
		}
		var se *StartError
		if !errors.As(err, &se) || !errors.Is(err, context.Canceled) {
			t.Fatalf("Start error = %v, want *StartError for the canceled start", err)
		}
		if se.ExitCode != -1 {
			t.Fatalf("StartError.ExitCode = %d, want -1 for a child that the client killed", se.ExitCode)
		}
		assertProcessGone(t, waitPIDFile(t, pidFile))
	})
	t.Run("unknown mode starts no child", func(t *testing.T) {
		c, err := Start(context.Background(), Options{Path: `C:\nonexistent\renderer.exe`, Mode: 99})
		if c != nil {
			_ = c.Close()
			t.Fatal("Start accepted mode 99")
		}
		var se *StartError
		if !errors.As(err, &se) || se.ExitCode != -1 || !strings.Contains(err.Error(), "unknown renderer mode 99") {
			t.Fatalf("Start error = %v, want *StartError for mode 99", err)
		}
	})
	t.Run("relative path", func(t *testing.T) {
		c, err := Start(context.Background(), Options{Path: `renderer.exe`, Mode: gpuproto.ModeVirgl})
		if c != nil {
			_ = c.Close()
			t.Fatal("Start accepted a relative path")
		}
		if !strings.Contains(err.Error(), "not absolute") {
			t.Fatalf("Start error = %v, want a path error", err)
		}
	})
}

func TestStartRefusesAMissingSpawnHelper(t *testing.T) {
	old := spawnForTests
	spawnForTests = nil
	t.Cleanup(func() { spawnForTests = old })
	c, err := Start(context.Background(), Options{Path: testExecutable(t), Mode: gpuproto.ModeVirgl})
	if c != nil {
		_ = c.Close()
		t.Fatal("Start succeeded without a spawn hook")
	}
	var se *StartError
	if !errors.As(err, &se) || !errors.Is(err, ErrNoSpawnHelper) || se.ExitCode != -1 {
		t.Fatalf("Start error = %v, want *StartError that wraps ErrNoSpawnHelper", err)
	}
}

func TestStartPassesTheSpecToTheSpawnHook(t *testing.T) {
	setChildRole(t, "serve")
	exe := testExecutable(t)
	refused := errors.New("spawn refused")
	var spec gvx.HelperSpec
	c, err := Start(context.Background(), Options{
		Path:        exe,
		Mode:        gpuproto.ModeVirgl,
		MemoryLimit: 1 << 20,
		SpawnHelper: func(_ context.Context, s gvx.HelperSpec) (*gvx.HelperProcess, error) {
			spec = s
			return nil, refused
		},
	})
	if c != nil {
		_ = c.Close()
		t.Fatal("Start succeeded although the spawn hook failed")
	}
	if !errors.Is(err, refused) {
		t.Fatalf("Start error = %v, want the error of the spawn hook", err)
	}
	if spec.Name != "gpu-renderer" || spec.Path != exe {
		t.Fatalf("spec name and path = %q, %q, want gpu-renderer and %q", spec.Name, spec.Path, exe)
	}
	if want := []string{"--mode=virgl", "--memory-limit=1048576"}; !slices.Equal(spec.Args, want) {
		t.Fatalf("spec args = %v, want %v", spec.Args, want)
	}
	if want := []string{childRoleEnv + "=serve", "SystemRoot=" + os.Getenv("SystemRoot")}; !slices.Equal(spec.Env, want) {
		t.Fatalf("spec env = %v, want %v", spec.Env, want)
	}
	if spec.Dir != filepath.Dir(exe) {
		t.Fatalf("spec dir = %q, want %q", spec.Dir, filepath.Dir(exe))
	}
	if len(spec.ExtraFiles) != gpuproto.PipeCount {
		t.Fatalf("spec has %d extra files, want the %d pipe ends of the child", len(spec.ExtraFiles), gpuproto.PipeCount)
	}
	if _, ok := spec.Stderr.(*os.File); !ok {
		t.Fatalf("spec stderr = %T, want the *os.File of the stderr pipe", spec.Stderr)
	}
	files := append(slices.Clone(spec.ExtraFiles), spec.Stderr.(*os.File))
	for i, f := range files {
		if _, err := f.Stat(); err == nil {
			t.Fatalf("child end %d is still open after the failed spawn", i)
		}
	}
}

func TestStartProcessClosesTheChildEnds(t *testing.T) {
	useTestSpawner(t, true)
	setChildRole(t, "exit-now")
	proc, req, rep, errR, err := startProcess(context.Background(), Options{Path: testExecutable(t), Mode: gpuproto.ModeVirgl})
	if err != nil {
		t.Fatalf("startProcess: %v", err)
	}
	t.Cleanup(func() {
		proc.kill()
		proc.wait()
		_ = req.Close()
		_ = rep.Close()
		_ = errR.Close()
	})
	proc.wait()

	// The child has exited. When the parent kept a copy of a child end, the
	// read does not end and the write does not fail.
	for name, r := range map[string]*os.File{"reply": rep, "stderr": errR} {
		readDone := make(chan error, 1)
		go func() {
			_, err := r.Read(make([]byte, 1))
			readDone <- err
		}()
		select {
		case err := <-readDone:
			if !errors.Is(err, io.EOF) {
				t.Fatalf("read of the %s pipe = %v, want io.EOF", name, err)
			}
		case <-time.After(testWait):
			t.Fatalf("the %s pipe has no end of file: the parent still holds the write end of the child", name)
		}
	}
	if _, err := req.Write([]byte{1}); err == nil {
		t.Fatal("write to the request pipe succeeded: the parent still holds the read end of the child")
	}
}

func TestRendererCommandLineOnWindows(t *testing.T) {
	const exe = `C:\gvx\gvx-gpu-renderer.exe`
	setChildRole(t, "serve")
	wantEnv := []string{childRoleEnv + "=serve", "SystemRoot=" + os.Getenv("SystemRoot")}

	args, env := rendererCommandLine(Options{Path: exe})
	if want := []string{exe, "--mode=venus"}; !slices.Equal(args, want) {
		t.Fatalf("default args = %v, want %v", args, want)
	}
	if env == nil || !slices.Equal(env, wantEnv) {
		t.Fatalf("default env = %v, want %v and not nil", env, wantEnv)
	}
	args, _ = rendererCommandLine(Options{Path: exe, Mode: gpuproto.ModeVirgl, MemoryLimit: 1024})
	if want := []string{exe, "--mode=virgl", "--memory-limit=1024"}; !slices.Equal(args, want) {
		t.Fatalf("virgl args = %v, want %v", args, want)
	}
	args, env = rendererCommandLine(Options{Path: exe, StallFences: true, TestWatchdogBytes: 4096})
	if want := []string{exe, "--mode=venus", gpuproto.ArgStallFences, gpuproto.ArgTestWatchdogBytes + "4096"}; !slices.Equal(args, want) {
		t.Fatalf("test args = %v, want %v", args, want)
	}
	if want := append(slices.Clone(wantEnv), gpuproto.EnvTestMode+"=1"); !slices.Equal(env, want) {
		t.Fatalf("test env = %v, want %v", env, want)
	}
}
