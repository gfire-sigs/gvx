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
	"os"
	"strconv"
	"strings"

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
// the exit code. Each log line goes to stderr.
func runWorker(args []string, handleList string, stderr io.Writer) int {
	logf := func(format string, a ...any) {
		fmt.Fprintf(stderr, buildName+": "+format+"\n", a...)
	}
	if err := parseArgs(args); err != nil {
		logf("usage: %v", err)
		return gpuproto.ExitUsage
	}
	in, out, err := openPipes(handleList)
	if err != nil {
		logf("usage: %v", err)
		return gpuproto.ExitUsage
	}
	err = serve(in, out, config{open: openWARP, logf: logf})
	if err != nil {
		logf("%v", err)
	}
	return exitCode(err)
}

// parseArgs verifies the command line of the client. The worker serves the virgl mode only. It accepts
// the memory limit of the client, but the decoder has its own limits, so it does not use the value.
func parseArgs(args []string) error {
	for _, a := range args {
		switch {
		case strings.HasPrefix(a, gpuproto.ArgMode):
			if mode := strings.TrimPrefix(a, gpuproto.ArgMode); mode != gpuproto.ModeNameVirgl {
				return fmt.Errorf("mode %q, this worker serves %q only", mode, gpuproto.ModeNameVirgl)
			}
		case strings.HasPrefix(a, gpuproto.ArgMemoryLimit):
			if _, err := strconv.ParseUint(strings.TrimPrefix(a, gpuproto.ArgMemoryLimit), 10, 64); err != nil {
				return fmt.Errorf("bad argument %q: %w", a, err)
			}
		default:
			return fmt.Errorf("unknown argument %q", a)
		}
	}
	return nil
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

// openWARP opens a Direct3D 11 device on the WARP adapter and returns the root decoder of its family.
// The WARP adapter is the default of this worker.
func openWARP(maxDecoders int) (decoder, string, error) {
	root, name, err := virgl.NewDeviceDecoder(virgl.DeviceOptions{WARP: true, MaxDecoders: maxDecoders})
	if err != nil {
		return nil, "", err
	}
	return virglDecoder{root}, name, nil
}
