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
	"context"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"

	"golang.org/x/sys/windows"
	"z.gfire.dev/gvx/ext/extensions/gpu/gpuproto"
	"z.gfire.dev/gvx/pkg/gvx"
)

// pipeBufferBytes is the buffer size of each pipe. A larger buffer lowers the
// number of switches between the client and the renderer for a large frame.
const pipeBufferBytes = 64 << 10

// ErrNoSpawnHelper reports that Options.SpawnHelper is nil. Only the spawn of
// the sandbox confines the renderer in a Job Object with a restricted token.
// So on Windows, Start refuses to start the renderer without it.
var ErrNoSpawnHelper = errors.New("gpurender: Options.SpawnHelper is required on Windows, because only the spawn of the sandbox confines the renderer")

// child is the renderer process. *gvx.HelperProcess implements it.
type child interface {
	PID() int
	Wait() error
	Kill() error
}

// spawnForTests replaces Options.SpawnHelper when Options.SpawnHelper is nil.
// It is nil in production. Only tests set it, because only the sandbox can
// make a *gvx.HelperProcess.
var spawnForTests func(ctx context.Context, spec gvx.HelperSpec) (child, error)

type process struct {
	child   child
	pid     int
	exited  chan struct{} // closed after wait returns
	waitErr error         // valid after exited is closed
	tail    *stderrTail   // last 8 sanitized stderr lines
}

// defaultDriverEnv holds the fixed environment variables of the renderer child
// process. The child gets only these variables and SystemRoot.
var defaultDriverEnv []string

// rendererCommandLine builds the argv and scrubbed environment of the renderer
// child process from opts so no ambient host variable reaches the child. The
// environment holds SystemRoot, because Windows needs it to load system DLLs.
func rendererCommandLine(opts Options) (args, env []string) {
	mode := opts.Mode
	if mode == 0 {
		mode = gpuproto.ModeVenus
	}
	args = []string{opts.Path, gpuproto.ArgMode + mode.String()}
	if opts.MemoryLimit > 0 {
		args = append(args, fmt.Sprintf("%s%d", gpuproto.ArgMemoryLimit, opts.MemoryLimit))
	}
	// Keep env non-nil so the spawn does not inherit the environment of the host.
	env = append([]string{}, defaultDriverEnv...)
	if root := os.Getenv("SystemRoot"); root != "" {
		env = append(env, "SystemRoot="+root)
	}
	return args, env
}

// newPipe makes one anonymous pipe. The handles have no inherit flag, so a
// child inherits an end only when the spawn lists it.
func newPipe() (r, w *os.File, err error) {
	var rh, wh windows.Handle
	if err := windows.CreatePipe(&rh, &wh, nil, pipeBufferBytes); err != nil {
		return nil, nil, err
	}
	r = os.NewFile(uintptr(rh), "gpu-renderer-pipe-r")
	w = os.NewFile(uintptr(wh), "gpu-renderer-pipe-w")
	if r == nil || w == nil {
		_ = windows.CloseHandle(rh)
		_ = windows.CloseHandle(wh)
		return nil, nil, errors.New("wrap pipe handles")
	}
	return r, w, nil
}

// spawnFunc returns the function that starts the renderer. It returns
// ErrNoSpawnHelper when neither the options nor a test supply one.
func spawnFunc(opts Options) (func(context.Context, gvx.HelperSpec) (child, error), error) {
	if opts.SpawnHelper != nil {
		return func(ctx context.Context, spec gvx.HelperSpec) (child, error) {
			hp, err := opts.SpawnHelper(ctx, spec)
			if err != nil {
				return nil, err
			}
			return hp, nil
		}, nil
	}
	if spawnForTests != nil {
		return spawnForTests, nil
	}
	return nil, ErrNoSpawnHelper
}

// startProcess makes the request pipe, the reply pipe, and the stderr pipe,
// starts the renderer with the child ends, and returns the parent ends: the
// request writer, the reply reader, and the stderr reader. The renderer gets
// the request and reply ends as the handles that gpuproto.PipeRequests and
// gpuproto.PipeReplies number. startProcess closes the child ends after the
// spawn.
func startProcess(ctx context.Context, opts Options) (proc *process, req, rep, errR *os.File, err error) {
	spawn, err := spawnFunc(opts)
	if err != nil {
		return nil, nil, nil, nil, err
	}
	childReq, parentReq, err := newPipe()
	if err != nil {
		return nil, nil, nil, nil, fmt.Errorf("request pipe: %w", err)
	}
	parentRep, childRep, err := newPipe()
	if err != nil {
		_ = childReq.Close()
		_ = parentReq.Close()
		return nil, nil, nil, nil, fmt.Errorf("reply pipe: %w", err)
	}
	parentErr, childErr, err := newPipe()
	if err != nil {
		_ = childReq.Close()
		_ = parentReq.Close()
		_ = childRep.Close()
		_ = parentRep.Close()
		return nil, nil, nil, nil, fmt.Errorf("stderr pipe: %w", err)
	}
	// The child ends stay in this process until the spawn returns. Close them
	// then, because a copy here would hide the end of file from the other side.
	defer func() {
		_ = childReq.Close()
		_ = childRep.Close()
		_ = childErr.Close()
		if err != nil {
			_ = parentReq.Close()
			_ = parentRep.Close()
			_ = parentErr.Close()
		}
	}()

	args, env := rendererCommandLine(opts)
	var jobMem uint64
	if opts.MemoryLimit > 0 {
		const maxJobMem = math.MaxInt64 &^ 0xfff
		if opts.MemoryLimit > maxJobMem-gpuproto.WatchdogHeadroomBytes {
			jobMem = maxJobMem
		} else {
			jobMem = opts.MemoryLimit + gpuproto.WatchdogHeadroomBytes
		}
	}
	c, err := spawn(ctx, gvx.HelperSpec{
		Name: "gpu-renderer",
		Path: opts.Path,
		Args: args[1:],
		Env:  env,
		Dir:  filepath.Dir(opts.Path),
		// The index of a file in this list is its PipeRequests or PipeReplies number.
		ExtraFiles: []*os.File{gpuproto.PipeRequests: childReq, gpuproto.PipeReplies: childRep},
		Stderr:     childErr,
		// Worker process plus at most one out-of-process shader compiler child.
		MaxProcesses:     2,
		MemoryLimitBytes: jobMem,
	})
	if err != nil {
		return nil, nil, nil, nil, fmt.Errorf("exec %s: %w", opts.Path, err)
	}
	proc = &process{
		child:  c,
		pid:    c.PID(),
		exited: make(chan struct{}),
		tail:   &stderrTail{},
	}
	return proc, parentReq, parentRep, parentErr, nil
}

// wait reaps the renderer process and records its exit error.
func (p *process) wait() {
	if p == nil {
		return
	}
	p.waitErr = p.child.Wait()
}

// kill ends the renderer and every process that it started. It is safe to
// call after the renderer exited.
func (p *process) kill() {
	if p == nil {
		return
	}
	_ = p.child.Kill()
}

// exitCode returns the exit code of the renderer. It returns -1 when the
// renderer is running, when the host killed it, and when the exit has no code.
func exitCode(p *process) int {
	if p == nil {
		return -1
	}
	select {
	case <-p.exited:
	default:
		return -1
	}
	var exit *gvx.HelperExitError
	switch {
	case p.waitErr == nil:
		return gpuproto.ExitOK
	case errors.As(p.waitErr, &exit) && !exit.Killed:
		return int(exit.Code)
	}
	return -1
}

// exitCause builds the loss cause for an exit of the renderer. An exit that
// the renderer chose gives an *ExitError. A kill by the host does not,
// because its exit code is not a code of the renderer.
func exitCause(p *process) error {
	var exit *gvx.HelperExitError
	switch {
	case p.waitErr == nil:
		return &ExitError{Code: gpuproto.ExitOK}
	case errors.As(p.waitErr, &exit) && exit.Killed:
		return errors.New("renderer killed by the host")
	case errors.As(p.waitErr, &exit):
		return &ExitError{Code: int(exit.Code)}
	}
	return fmt.Errorf("renderer exited: %w", p.waitErr)
}
