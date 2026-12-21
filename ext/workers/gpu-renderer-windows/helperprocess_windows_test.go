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
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"slices"
	"sync"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/windows"
	"z.gfire.dev/gvx/pkg/gvx"
	"z.gfire.dev/gvx/pkg/gvx/exttest"
	"z.gfire.dev/gvx/pkg/gvx/helperhandles"
)

// workerRoleEnv makes the test binary run as the worker program. The test binary is its own worker, so
// the tests need no build step.
const workerRoleEnv = "GVX_GPU_RENDERER_WINDOWS_TEST_ROLE"

// childWARP keeps each worker child of a test on the WARP adapter, as the in-memory tests are. So the
// pixels and the capsets of the tests do not depend on the GPU of the host. The role variable and this
// variable are the only differences from the program of a user.
const childWARP = directXVariable + "=warp"

// lockedBuffer is a buffer that the goroutine of a child process and a test can use together.
type lockedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// spawner starts the worker for the real client with the spawn of a sandbox. The worker runs in the Job
// Object of the sandbox, with its low-integrity restricted token. exttest closes each helper when the
// test ends.
type spawner struct {
	t *testing.T

	mu    sync.Mutex
	procs map[int]*gvx.HelperProcess
	// env holds variables that the spawn adds to the environment of each worker.
	env []string
	// logs holds the log lines of each worker of the client.
	logs lineLog
}

func newSpawner(t *testing.T) *spawner {
	return &spawner{t: t, procs: make(map[int]*gvx.HelperProcess)}
}

func (s *spawner) spawn(ctx context.Context, spec gvx.HelperSpec) (*gvx.HelperProcess, error) {
	spec.Env = append(append(slices.Clone(spec.Env), workerRoleEnv+"=worker", childWARP), s.env...)
	hp := exttest.SpawnHelper(s.t, ctx, spec)
	s.mu.Lock()
	s.procs[hp.PID()] = hp
	s.mu.Unlock()
	return hp, nil
}

// waitExit fails the test unless the worker with pid has exited within the time.
func (s *spawner) waitExit(pid int) {
	s.t.Helper()
	s.mu.Lock()
	hp := s.procs[pid]
	s.mu.Unlock()
	if hp == nil {
		s.t.Fatalf("no worker with the process ID %d", pid)
	}
	select {
	case <-hp.Done():
	case <-time.After(waitLong):
		s.t.Fatalf("the worker %d is still running", pid)
	}
}

// inheritable marks the handle of f as inheritable and returns the handle.
func inheritable(f *os.File) (windows.Handle, error) {
	raw, err := f.SyscallConn()
	if err != nil {
		return 0, err
	}
	var (
		h      windows.Handle
		setErr error
	)
	ctlErr := raw.Control(func(fd uintptr) {
		h = windows.Handle(fd)
		setErr = windows.SetHandleInformation(h, windows.HANDLE_FLAG_INHERIT, windows.HANDLE_FLAG_INHERIT)
	})
	return h, errors.Join(ctlErr, setErr)
}

// childCommand returns the command that starts the test binary as the worker, without the confinement
// of a sandbox. The child inherits exactly the handles of files. setList gives the variable of the handle
// list from the values of the handles in the child; it returns an empty string for no variable. The
// tests that change the handle list need this command, because the real spawn writes the list itself.
func childCommand(path string, args, env []string, files []*os.File, setList func(values []uintptr) string) (*exec.Cmd, error) {
	inherit := make([]syscall.Handle, 0, len(files))
	values := make([]uintptr, 0, len(files))
	for _, f := range files {
		h, err := inheritable(f)
		if err != nil {
			return nil, err
		}
		inherit = append(inherit, syscall.Handle(h))
		values = append(values, uintptr(h))
	}
	if setList == nil {
		setList = helperhandles.Format
	}
	env = append(slices.Clone(env), workerRoleEnv+"=worker", childWARP)
	if list := setList(values); list != "" {
		env = append(env, helperhandles.Env+"="+list)
	}
	return &exec.Cmd{
		Path: path,
		Args: append([]string{path}, args...),
		Env:  env,
		SysProcAttr: &syscall.SysProcAttr{
			HideWindow:                 true,
			CreationFlags:              windows.CREATE_NO_WINDOW,
			AdditionalInheritedHandles: inherit,
		},
	}, nil
}

// child is the test binary that runs as the worker, with pipes to the test.
type child struct {
	t      *testing.T
	cmd    *exec.Cmd
	req    *os.File // the test writes requests here
	rep    *os.File // the test reads replies here
	stderr *lockedBuffer
	exited chan struct{}
	code   int
}

// startChild starts the worker with the given arguments. files returns the files that the child
// inherits from the two pipes ends of the child. setList names the variable of the handle list.
func startChild(t *testing.T, args []string, files func(reqR, repW *os.File) []*os.File, setList func([]uintptr) string) *child {
	t.Helper()
	return startChildWith(t, args, files, setList, nil)
}

// startChildWith is startChild with edit, which changes the command of the child before the start. A
// nil edit changes nothing.
func startChildWith(t *testing.T, args []string, files func(reqR, repW *os.File) []*os.File, setList func([]uintptr) string, edit func(*exec.Cmd)) *child {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	reqR, reqW, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	repR, repW, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	list := []*os.File{reqR, repW}
	if files != nil {
		list = files(reqR, repW)
	}
	cmd, err := childCommand(exe, args, []string{"SystemRoot=" + os.Getenv("SystemRoot")}, list, setList)
	if err != nil {
		t.Fatal(err)
	}
	if edit != nil {
		edit(cmd)
	}
	ch := &child{t: t, cmd: cmd, req: reqW, rep: repR, stderr: &lockedBuffer{}, exited: make(chan struct{})}
	cmd.Stderr = ch.stderr
	if err := cmd.Start(); err != nil {
		t.Fatalf("start the worker: %v", err)
	}
	// The child ends stay in this process until the start returns, and then only the child holds them.
	_ = reqR.Close()
	_ = repW.Close()
	go func() {
		err := cmd.Wait()
		var exit *exec.ExitError
		switch {
		case err == nil:
			ch.code = 0
		case errors.As(err, &exit):
			ch.code = exit.ExitCode()
		default:
			ch.code = -1
		}
		close(ch.exited)
	}()
	t.Cleanup(func() {
		_ = ch.req.Close()
		_ = ch.rep.Close()
		select {
		case <-ch.exited:
		case <-time.After(5 * time.Second):
			_ = cmd.Process.Kill() // the end of the worker closes the job of its compiler process, which ends it
			select {
			case <-ch.exited:
			case <-time.After(waitLong):
				t.Errorf("the worker did not end")
			}
		}
	})
	return ch
}

// wait returns the exit code of the child, and it fails the test when the child does not exit in time.
func (c *child) wait() int {
	c.t.Helper()
	select {
	case <-c.exited:
		return c.code
	case <-time.After(waitLong):
		c.t.Fatalf("the worker did not exit; stderr: %s", c.stderr.String())
	}
	return -1
}

// readFrame reads one frame from the child.
func (c *child) readFrame() frame {
	c.t.Helper()
	f, err := readFrame(c.rep)
	if err != nil {
		c.t.Fatalf("read a frame: %v; stderr: %s", err, c.stderr.String())
	}
	return f
}
