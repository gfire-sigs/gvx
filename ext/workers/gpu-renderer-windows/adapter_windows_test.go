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
	"os/exec"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"

	"z.gfire.dev/gvx/ext/extensions/gpu/gpuproto"
)

// fakeHardwareName is the adapter name that fakeAdapters gives to the hardware adapter.
const fakeHardwareName = "test hardware adapter"

// fakeAdapters is an open function of openAdapter for a test. It records the adapter of each call. The
// hardware adapter fails with hardwareErr when it is set. Otherwise the hardware adapter is a WARP device
// with the name fakeHardwareName, so the test does not need a GPU. WARP fails with warpErr when it is set.
type fakeAdapters struct {
	hardwareErr error
	warpErr     error
	// compile is the compile option of each device. Nil compiles in the test process.
	compile func(src, entry, target string) ([]byte, error)

	mu    sync.Mutex
	calls []bool // the warp flag of each call
}

func (f *fakeAdapters) open(warp bool, maxDecoders int) (decoder, string, error) {
	f.mu.Lock()
	f.calls = append(f.calls, warp)
	f.mu.Unlock()
	switch {
	case !warp && f.hardwareErr != nil:
		return nil, "", f.hardwareErr
	case warp && f.warpErr != nil:
		return nil, "", f.warpErr
	}
	root, name, err := openDevice(true, maxDecoders, f.compile)
	if err != nil {
		return nil, "", err
	}
	if !warp {
		name = fakeHardwareName
	}
	return root, name, nil
}

// opened returns the warp flag of each call, in order.
func (f *fakeAdapters) opened() []bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.calls)
}

// TestWorkerOpensTheHardwareAdapter verifies that the worker opens the hardware adapter first. When that
// works, the worker does not open WARP, and the log names the hardware adapter.
func TestWorkerOpensTheHardwareAdapter(t *testing.T) {
	f := &fakeAdapters{}
	logs := &lineLog{}
	c := startServer(t, config{open: openAdapter(f.open, false, logs.logf), logf: logs.logf})
	c.handshake()
	if got := f.opened(); !slices.Equal(got, []bool{false}) {
		t.Fatalf("the warp flags of the opens are %v, want only the hardware adapter", got)
	}
	if n := logs.count("adapter " + fakeHardwareName); n != 1 {
		t.Fatalf("%d log lines name the hardware adapter, want 1; log %q", n, logs.all())
	}
	if n := logs.count("WARP"); n != 0 {
		t.Fatalf("%d log lines name WARP, want 0; log %q", n, logs.all())
	}
}

// TestWorkerOpensWARPAfterAHardwareFailure gives the worker a hardware adapter that fails. The worker
// writes the reason in one log line, opens WARP, and replays a draw on it.
func TestWorkerOpensWARPAfterAHardwareFailure(t *testing.T) {
	const reason = "no hardware adapter in this test"
	cl, _ := newTestCompiler(t, "worker", nil)
	f := &fakeAdapters{hardwareErr: errors.New(reason), compile: cl.compile}
	logs := &lineLog{}
	c := startServer(t, config{open: openAdapter(f.open, false, logs.logf), logf: logs.logf})
	c.handshake()
	replayRecording(t, connTarget{c}, limitedTriangle)
	if got := f.opened(); !slices.Equal(got, []bool{false, true}) {
		t.Fatalf("the warp flags of the opens are %v, want the hardware adapter, then WARP", got)
	}
	if n := logs.count(reason); n != 1 {
		t.Fatalf("%d log lines give the reason %q, want 1; log %q", n, reason, logs.all())
	}
	if n := logs.count("adapter " + warpAdapter(t)); n != 1 {
		t.Fatalf("%d log lines name the WARP adapter, want 1; log %q", n, logs.all())
	}
}

// TestWorkerFailsWhenNoAdapterOpens gives the worker two adapters that fail. serve ends with an init
// failure, and the error gives both reasons.
func TestWorkerFailsWhenNoAdapterOpens(t *testing.T) {
	f := &fakeAdapters{hardwareErr: errors.New("hardware reason"), warpErr: errors.New("WARP reason")}
	logs := &lineLog{}
	c := startServer(t, config{open: openAdapter(f.open, false, logs.logf), logf: logs.logf})
	c.wantServe(errInit)
	for _, reason := range []string{"hardware reason", "WARP reason"} {
		if err := c.result(); !strings.Contains(err.Error(), reason) {
			t.Errorf("the error %q does not give %q", err, reason)
		}
	}
	if got := f.opened(); !slices.Equal(got, []bool{false, true}) {
		t.Fatalf("the warp flags of the opens are %v, want the hardware adapter, then WARP", got)
	}
}

// TestWorkerOpensOnlyWARPWithTheVariable verifies that the token warp of directXVariable makes the
// worker open WARP without a try of the hardware adapter.
func TestWorkerOpensOnlyWARPWithTheVariable(t *testing.T) {
	f := &fakeAdapters{}
	logs := &lineLog{}
	c := startServer(t, config{open: openAdapter(f.open, true, logs.logf), logf: logs.logf})
	c.handshake()
	if got := f.opened(); !slices.Equal(got, []bool{true}) {
		t.Fatalf("the warp flags of the opens are %v, want only WARP", got)
	}
}

// TestWarpSelected reads the token warp from values of directXVariable. Commas separate the tokens, as
// in ggfx.
func TestWarpSelected(t *testing.T) {
	for v, want := range map[string]bool{
		"warp":               true,
		" warp ":             true,
		"debug,warp":         true,
		"warp,version=11":    true,
		"":                   false,
		"debug":              false,
		"warpx":              false,
		"version=11,nowarp,": false,
	} {
		if got := warpSelected(v); got != want {
			t.Errorf("warpSelected(%q) = %v, want %v", v, got, want)
		}
	}
}

// hardwareAdapter returns the name of the hardware adapter of the host. It skips the test when the
// hardware adapter does not open.
func hardwareAdapter(t *testing.T) string {
	t.Helper()
	var name string
	var err error
	done := make(chan struct{})
	go func() {
		defer close(done)
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()
		var root decoder
		root, name, err = openDevice(false, 1, nil)
		if err == nil {
			root.Close()
		}
	}()
	<-done
	if err != nil {
		t.Skipf("the hardware adapter does not open: %v", err)
	}
	return name
}

// TestProgramOpensTheHardwareAdapter starts the program without the WARP variable, as the client of the
// sandbox does. On a host with a hardware adapter, the program must name that adapter. The working
// folder is temporary, because a GPU driver can write a log folder there.
func TestProgramOpensTheHardwareAdapter(t *testing.T) {
	want := hardwareAdapter(t)
	c := startChildWith(t, []string{"--mode=virgl"}, nil, nil, func(cmd *exec.Cmd) {
		cmd.Env = slices.DeleteFunc(cmd.Env, func(v string) bool { return v == childWARP })
		cmd.Dir = t.TempDir()
	})
	c.sendHello()
	_ = c.req.Close()
	if code := c.wait(); code != gpuproto.ExitOK {
		t.Fatalf("exit code = %d, want %d; stderr: %s", code, gpuproto.ExitOK, c.stderr.String())
	}
	if !strings.Contains(c.stderr.String(), "adapter "+want) {
		t.Fatalf("stderr %q does not name the adapter %q", c.stderr.String(), want)
	}
}
