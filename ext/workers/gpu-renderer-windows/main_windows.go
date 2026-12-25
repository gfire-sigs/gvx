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
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"runtime/debug"
	"strconv"
	"strings"
	"time"

	"github.com/ironpark/ggfx/virgl"
	"golang.org/x/sys/windows"
	"z.gfire.dev/gvx/ext/extensions/gpu/gpuproto"
	"z.gfire.dev/gvx/pkg/gvx/helperhandles"
)

// main reads the handles of its pipes from GVX_HELPER_HANDLES, which the sandbox
// sets when it starts the worker.
func main() {
	os.Exit(runWorker(os.Args[1:], os.Getenv(helperhandles.Env), os.Stderr))
}

// runWorker is the program. It reads the arguments and the handle list, serves the protocol, and returns
// the exit code. Each log line goes to stderr. With the single argument compilerArg, the program is the
// compiler process of a worker: it serves compile requests on its standard input and output.
func runWorker(args []string, handleList string, stderr io.Writer) int {
	if len(args) == 1 && args[0] == compilerArg {
		return runCompiler(os.Stdin, os.Stdout, virgl.CompileStage)
	}
	logf := func(format string, a ...any) {
		fmt.Fprintf(stderr, buildName+": "+format+"\n", a...)
	}
	memLimit, err := parseArgs(args)
	if err != nil {
		logf("usage: %v", err)
		return gpuproto.ExitUsage
	}
	if memLimit > 0 {
		budget := memLimit + gpuproto.WatchdogHeadroomBytes
		if budget < memLimit || budget > math.MaxInt64 {
			budget = math.MaxInt64
		}
		debug.SetMemoryLimit(int64(budget))
	}
	in, out, err := openPipes(handleList)
	if err != nil {
		logf("usage: %v", err)
		return gpuproto.ExitUsage
	}
	limit := newLogLimiter(logf, time.Now)
	comp, err := newWorkerCompiler(limit.log)
	if err != nil {
		logf("compiler: %v", err)
		return gpuproto.ExitInit
	}
	defer comp.close()
	openWith := func(warp bool, maxDecoders int) (decoder, string, error) {
		return openDevice(warp, maxDecoders, comp.compile)
	}
	open := openAdapter(openWith, warpSelected(os.Getenv(directXVariable)), logf)
	err = serve(in, out, config{
		open:        open,
		logf:        logf,
		limit:       limit,
		beginSubmit: comp.beginSubmit,
		endSubmit:   comp.endSubmit,
	})
	// serve writes the reason of a lost device in one line of its own, so the worker does not repeat it.
	if err != nil && !errors.Is(err, errDeviceLost) {
		logf("%v", err)
	}
	return exitCode(err)
}

// parseArgs verifies the command line of the client and returns the configured
// memory limit in bytes (0 when omitted). The worker serves virgl mode only.
func parseArgs(args []string) (uint64, error) {
	var memLimit uint64
	for _, a := range args {
		switch {
		case strings.HasPrefix(a, gpuproto.ArgMode):
			if mode := strings.TrimPrefix(a, gpuproto.ArgMode); mode != gpuproto.ModeNameVirgl {
				return 0, fmt.Errorf("mode %q, this worker serves %q only", mode, gpuproto.ModeNameVirgl)
			}
		case strings.HasPrefix(a, gpuproto.ArgMemoryLimit):
			v, err := strconv.ParseUint(strings.TrimPrefix(a, gpuproto.ArgMemoryLimit), 10, 64)
			if err != nil {
				return 0, fmt.Errorf("bad argument %q: %w", a, err)
			}
			memLimit = v
		default:
			return 0, fmt.Errorf("unknown argument %q", a)
		}
	}
	return memLimit, nil
}

// openPipes finds the request and reply pipes in the handle list. It refuses a list of another length
// and a handle that is not a pipe.
func openPipes(list string) (io.Reader, io.Writer, error) {
	handles, err := helperhandles.Parse(list)
	if err != nil {
		return nil, nil, err
	}
	if len(handles) != gpuproto.PipeCount {
		return nil, nil, fmt.Errorf("%s has %d handles, want %d", helperhandles.Env, len(handles), gpuproto.PipeCount)
	}
	for i, h := range handles {
		kind, err := windows.GetFileType(windows.Handle(h))
		if err != nil || kind != windows.FILE_TYPE_PIPE {
			return nil, nil, fmt.Errorf("handle %d of %s is not a pipe", i, helperhandles.Env)
		}
	}
	requests := os.NewFile(handles[gpuproto.PipeRequests], "requests")
	replies := os.NewFile(handles[gpuproto.PipeReplies], "replies")
	if requests == nil || replies == nil {
		return nil, nil, errors.New("a handle of the list is not valid")
	}
	return pipeReader{requests}, replies, nil
}

// pipeReader reads a pipe and reports the close of the write end as io.EOF.
type pipeReader struct{ r io.Reader }

func (p pipeReader) Read(b []byte) (int, error) {
	n, err := p.r.Read(b)
	if errors.Is(err, windows.ERROR_BROKEN_PIPE) {
		err = io.EOF
	}
	return n, err
}

// directXVariable names the variable of ggfx that selects the WARP adapter with the token warp. The
// client of the sandbox starts the worker with a scrubbed environment, which does not hold it. So only
// a test or a manual run of the worker sets it.
const directXVariable = "GGFX_DIRECTX"

// warpSelected reports whether the value v of directXVariable holds the token warp. Commas separate the
// tokens.
func warpSelected(v string) bool {
	for token := range strings.SplitSeq(v, ",") {
		if strings.TrimSpace(token) == "warp" {
			return true
		}
	}
	return false
}

// newWorkerCompiler returns the compiler client of the worker. The compiler process is this program in
// compiler mode, in the working folder of the worker. It gets the environment of the worker without the
// handle list of the worker. Each limit is the default of the worker.
func newWorkerCompiler(log func(kind, format string, args ...any)) (*compiler, error) {
	exe, err := os.Executable()
	if err != nil {
		return nil, fmt.Errorf("find the program: %w", err)
	}
	dir, err := os.Getwd()
	if err != nil {
		return nil, fmt.Errorf("find the working folder: %w", err)
	}
	return newCompiler(compilerConfig{
		path:        exe,
		args:        []string{compilerArg},
		env:         os.Environ(),
		dir:         dir,
		timeLimit:   compilerTimeLimit,
		memoryLimit: compilerMemoryLimit,
		log:         log,
	}), nil
}

// openDevice opens a Direct3D 11 device and returns the root decoder of its family with the name of the
// adapter. The flag warp selects the WARP adapter. Without it, the device uses the hardware adapter. The
// device compiles each stage with compile. Nil compiles in the worker, so only a test gives nil.
func openDevice(warp bool, maxDecoders int, compile func(src, entry, target string) ([]byte, error)) (decoder, string, error) {
	root, name, err := virgl.NewDeviceDecoder(virgl.DeviceOptions{WARP: warp, MaxDecoders: maxDecoders, Compile: compile})
	if err != nil {
		return nil, "", err
	}
	return virglDecoder{root}, name, nil
}

// openAdapter returns the open function of serve, which opens a device with open. With warpOnly, the
// function opens the WARP adapter only. Otherwise it opens the hardware adapter first. When that fails,
// it writes one line with the reason to logf and opens the WARP adapter.
func openAdapter(open func(warp bool, maxDecoders int) (decoder, string, error), warpOnly bool, logf func(format string, args ...any)) func(maxDecoders int) (decoder, string, error) {
	return func(maxDecoders int) (decoder, string, error) {
		if warpOnly {
			return open(true, maxDecoders)
		}
		root, name, err := open(false, maxDecoders)
		if err == nil {
			return root, name, nil
		}
		logf("the hardware adapter did not open, so the worker opens WARP: %v", err)
		root, name, warpErr := open(true, maxDecoders)
		if warpErr != nil {
			return nil, "", fmt.Errorf("hardware adapter: %w; WARP adapter: %w", err, warpErr)
		}
		return root, name, nil
	}
}
