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
	"fmt"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
	"unsafe"

	"github.com/ironpark/ggfx/virgl/proto"
	"golang.org/x/sys/windows"
	gpurender "z.gfire.dev/gvx/ext/extensions/gpu/client"
	"z.gfire.dev/gvx/ext/extensions/gpu/gpuproto"
	"z.gfire.dev/gvx/pkg/gvx/helperhandles"
	"z.gfire.dev/gvx/pkg/gvx/shm"
)

// TestMain runs the test binary as the worker, or as a role of the compiler process, when the spawn of a
// test asks for it. The worker role with the compiler argument is the compiler process of a user. In
// that case testCompilerRoleEnv can name another role. An unknown role ends the binary, so a child never
// runs the tests. The worker reads its pipes from GVX_HELPER_HANDLES.
func TestMain(m *testing.M) {
	role := os.Getenv(workerRoleEnv)
	if role == "worker" {
		other := os.Getenv(testCompilerRoleEnv)
		if other == "" || !slices.Equal(os.Args[1:], []string{compilerArg}) {
			os.Exit(runWorker(os.Args[1:], os.Getenv(helperhandles.Env), os.Stderr))
		}
		role = other
	}
	if run, ok := compilerRoles[role]; ok {
		os.Exit(run())
	}
	if role != "" {
		fmt.Fprintf(os.Stderr, "unknown test role %q\n", role)
		os.Exit(2)
	}
	os.Exit(m.Run())
}

// sendHello writes HELLO of the copy feature to the child and requires the grant.
func (c *child) sendHello() {
	c.t.Helper()
	payload, err := gpuproto.AppendHelloRequest(nil, gpuproto.ModeVirgl, gpuproto.FeatureCopyTransfer)
	if err != nil {
		c.t.Fatal(err)
	}
	frame := gpuproto.AppendHeader(nil, gpuproto.Header{Magic: gpuproto.Magic, Op: gpuproto.OpHello, Seq: 1, PayloadLen: uint32(len(payload))})
	if _, err := c.req.Write(append(frame, payload...)); err != nil {
		c.t.Fatalf("write HELLO: %v", err)
	}
	reply := c.readFrame()
	if reply.hdr.Op != gpuproto.OpHello || reply.hdr.Status != gpuproto.StatusOK {
		c.t.Fatalf("HELLO reply %+v, want OK", reply.hdr)
	}
}

func TestProgramEndsWithTheEndOfFile(t *testing.T) {
	// The end of the request pipe between two frames is a normal end.
	c := startChild(t, []string{"--mode=virgl", "--memory-limit=1073741824"}, nil, nil)
	c.sendHello()
	_ = c.req.Close()
	if code := c.wait(); code != gpuproto.ExitOK {
		t.Fatalf("exit code = %d, want %d; stderr: %s", code, gpuproto.ExitOK, c.stderr.String())
	}
	if want := warpAdapter(t); !strings.Contains(c.stderr.String(), want) {
		t.Fatalf("stderr %q does not name the adapter %q", c.stderr.String(), want)
	}

	c = startChild(t, nil, nil, nil)
	_ = c.req.Close()
	if code := c.wait(); code != gpuproto.ExitOK {
		t.Fatalf("exit code before HELLO = %d, want %d", code, gpuproto.ExitOK)
	}
}

func TestProgramEndsWithABadFrame(t *testing.T) {
	c := startChild(t, []string{"--mode=virgl"}, nil, nil)
	c.sendHello()
	bad := gpuproto.AppendHeader(nil, gpuproto.Header{Magic: gpuproto.Magic ^ 1, Op: gpuproto.OpCtxDestroy, Seq: 2, CtxID: 1})
	if _, err := c.req.Write(bad); err != nil {
		t.Fatalf("write the bad frame: %v", err)
	}
	if code := c.wait(); code != gpuproto.ExitProtocol {
		t.Fatalf("exit code = %d, want %d; stderr: %s", code, gpuproto.ExitProtocol, c.stderr.String())
	}
	if !strings.Contains(c.stderr.String(), "protocol") {
		t.Fatalf("stderr %q does not name the protocol fault", c.stderr.String())
	}
}

func TestProgramRefusesBadArguments(t *testing.T) {
	cases := [][]string{
		{"--mode=venus"},
		{"--mode="},
		{"--mode=virgl", "--mode=venus"},
		{"--frobnicate"},
		{"extra"},
		{"--memory-limit="},
		{"--memory-limit=-1"},
		{"--memory-limit=12x"},
		{"--test-stall-fences"},
		{"--compiler", "--mode=virgl"},
	}
	for _, args := range cases {
		t.Run(strings.Join(args, " "), func(t *testing.T) {
			c := startChild(t, args, nil, nil)
			if code := c.wait(); code != gpuproto.ExitUsage {
				t.Fatalf("exit code = %d, want %d; stderr: %s", code, gpuproto.ExitUsage, c.stderr.String())
			}
			if c.stderr.String() == "" {
				t.Fatal("the worker named no reason on stderr")
			}
		})
	}
}

func TestProgramRefusesBadHandles(t *testing.T) {
	nul, err := os.Open("NUL")
	if err != nil {
		t.Fatal(err)
	}
	nul2, err := os.Open("NUL")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = nul.Close(); _ = nul2.Close() })
	cases := []struct {
		name    string
		files   func(reqR, repW *os.File) []*os.File
		setList func([]uintptr) string
	}{
		{"no variable", nil, func([]uintptr) string { return "" }},
		{"not a list", nil, func([]uintptr) string { return "abc" }},
		{"one handle", func(reqR, repW *os.File) []*os.File { return []*os.File{reqR} }, nil},
		{"three handles", func(reqR, repW *os.File) []*os.File { return []*os.File{reqR, repW, nul2} }, nil},
		{"a handle that is not a pipe", func(reqR, repW *os.File) []*os.File { return []*os.File{reqR, nul} }, nil},
		{"a value that no handle has", nil, func(v []uintptr) string { return helperhandles.Format([]uintptr{v[0], 0x7ff0}) }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := startChild(t, []string{"--mode=virgl"}, tc.files, tc.setList)
			if code := c.wait(); code != gpuproto.ExitUsage {
				t.Fatalf("exit code = %d, want %d; stderr: %s", code, gpuproto.ExitUsage, c.stderr.String())
			}
		})
	}
}

// eventSink records the events of the renderer for the real client.
type eventSink struct {
	fences chan uint64
	lost   chan error
	mu     sync.Mutex
	ctxs   []uint32
}

func newEventSink() *eventSink {
	return &eventSink{fences: make(chan uint64, 16), lost: make(chan error, 4)}
}

func (s *eventSink) FenceDone(_, _ uint32, id uint64) { s.fences <- id }

func (s *eventSink) ContextLost(id uint32) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.ctxs = append(s.ctxs, id)
}

func (s *eventSink) RendererLost(err error) { s.lost <- err }

func (s *eventSink) waitFence(t *testing.T, want uint64) {
	t.Helper()
	select {
	case got := <-s.fences:
		if got != want {
			t.Fatalf("fence %d signaled, want %d", got, want)
		}
	case <-time.After(waitLong):
		t.Fatalf("fence %d was not signaled", want)
	}
}

// startRealClient starts the worker through the client of the sandbox.
func startRealClient(t *testing.T, mode gpuproto.Mode) (*gpurender.Client, *spawner, error) {
	t.Helper()
	return startRealClientEnv(t, mode, nil)
}

// startRealClientEnv is startRealClient with the variables env added to the environment of the worker.
func startRealClientEnv(t *testing.T, mode gpuproto.Mode, env []string) (*gpurender.Client, *spawner, error) {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	sp := newSpawner(t)
	sp.env = env
	c, err := gpurender.Start(context.Background(), gpurender.Options{
		Path:           exe,
		Mode:           mode,
		MemoryLimit:    1 << 30,
		SpawnHelper:    sp.spawn,
		Log:            func(line string) { sp.logs.logf("%s", line); t.Log("worker: " + line) },
		StartTimeout:   waitLong,
		RequestTimeout: waitLong,
		SubmitTimeout:  waitLong,
	})
	if err == nil {
		t.Cleanup(func() { _ = c.Close() })
	}
	return c, sp, err
}

func TestRealClientStartsTheProgram(t *testing.T) {
	c, sp, err := startRealClient(t, gpuproto.ModeVirgl)
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	pid := c.PID()
	if c.Build() == "" {
		t.Fatal("the HELLO reply has no build string")
	}
	v1, v2 := expectedCaps(t)
	for _, tc := range []struct {
		id, version uint32
		want        []byte
	}{
		{gpuproto.CapsetVirgl, 0, v1}, {gpuproto.CapsetVirgl, 1, v1},
		{gpuproto.CapsetVirgl2, 0, v2}, {gpuproto.CapsetVirgl2, 2, v2},
	} {
		got, ok := c.Capset(tc.id, tc.version)
		if !ok || !bytes.Equal(got, tc.want) {
			t.Fatalf("Capset(%d, %d) = %d bytes, %t, want the caps of the decoder", tc.id, tc.version, len(got), ok)
		}
	}
	if _, ok := c.Capset(gpuproto.CapsetVirgl, 2); ok {
		t.Fatal("the client has a version of capset 1 that the worker does not serve")
	}

	// Close ends the worker. The worker reads the end of the request pipe and exits.
	if err := c.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	sp.waitExit(pid)
}

func TestRealClientRefusesAWorkerOfAnotherMode(t *testing.T) {
	_, _, err := startRealClient(t, gpuproto.ModeVenus)
	var start *gpurender.StartError
	if !errors.As(err, &start) {
		t.Fatalf("Start error = %v, want a *StartError", err)
	}
	if start.ExitCode != gpuproto.ExitUsage {
		t.Fatalf("exit code = %d, want %d; %v", start.ExitCode, gpuproto.ExitUsage, err)
	}
}

// mapView creates a resource and maps its backing as the device does. It returns the view of the
// backing. The test releases the view when it ends.
func mapView(t *testing.T, c *gpurender.Client, req gpuproto.ResourceCreate) []byte {
	t.Helper()
	blob, err := c.CreateResource(context.Background(), req)
	if err != nil {
		t.Fatalf("CreateResource: %v", err)
	}
	raw, err := blob.Shm.RawHandle()
	if err != nil {
		t.Fatal(err)
	}
	imp := shm.NewImporter(shm.Options{HostMappingAlign: gpuproto.HostBlobAlign, QuotaBytes: 1 << 30})
	// The guest maps whole pages, so the device imports the size rounded up to a page.
	reg, err := imp.ImportWholeFD(int(raw), (req.Size+4095)&^4095, gpuproto.MaxBlobBytes, true)
	if err != nil {
		t.Fatalf("ImportWholeFD: %v", err)
	}
	t.Cleanup(reg.Release)
	if err := blob.Shm.Close(); err != nil {
		t.Fatal(err)
	}
	return reg.Bytes()[:req.Size]
}

// mapResource creates a B8G8R8A8_UNORM render target and maps its backing.
func mapResource(t *testing.T, c *gpurender.Client, ctxID, res, width, height uint32) []byte {
	t.Helper()
	return mapView(t, c, gpuproto.ResourceCreate{
		CtxID: ctxID, ResID: res, Target: proto.TargetTexture2D, Format: proto.FormatB8G8R8A8Unorm,
		Bind: proto.BindRenderTarget | proto.BindSamplerView, Width: width, Height: height, Depth: 1, ArraySize: 1,
		Size: uint64(width) * uint64(height) * 4,
	})
}

func TestRealClientMovesRowsAndFences(t *testing.T) {
	c, sp, err := startRealClient(t, gpuproto.ModeVirgl)
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	pid := c.PID()
	sink := newEventSink()
	c.SetEventSink(sink)
	ctx := context.Background()
	if err := c.CreateContext(ctx, 1, gpuproto.CapsetVirgl2, "test"); err != nil {
		t.Fatalf("CreateContext: %v", err)
	}

	// A texture of 64 x 64 B8G8R8A8_UNORM.
	view := mapResource(t, c, 1, 1, 64, 64)

	whole := gpuproto.Box{W: 64, H: 64, D: 1}
	pattern := make([]byte, len(view))
	for i := range pattern {
		pattern[i] = byte(i*13 + i>>8)
	}
	copy(view, pattern)
	if err := c.Transfer(ctx, gpuproto.Transfer{CtxID: 1, ResID: 1, Direction: gpuproto.TransferToHost, Box: whole}); err != nil {
		t.Fatalf("Transfer to the host: %v", err)
	}
	clear(view)
	if err := c.Transfer(ctx, gpuproto.Transfer{CtxID: 1, ResID: 1, Direction: gpuproto.TransferFromHost, Box: whole}); err != nil {
		t.Fatalf("Transfer from the host: %v", err)
	}
	if !bytes.Equal(view, pattern) {
		t.Fatal("the texture that came back through the rows differs from the texture that went out")
	}

	// A clear with a fence. After the fence the texture holds the color.
	cmd := wordBytes(clearTo(1, 1, proto.FormatB8G8R8A8Unorm, [4]float32{0.2, 0.4, 0.6, 1}))
	if err := c.Submit(1, cmd, &gpuproto.Fence{RingIdx: 0, ID: 41}); err != nil {
		t.Fatalf("Submit: %v", err)
	}
	sink.waitFence(t, 41)
	if err := c.Transfer(ctx, gpuproto.Transfer{CtxID: 1, ResID: 1, Direction: gpuproto.TransferFromHost, Box: whole}); err != nil {
		t.Fatalf("Transfer after the fence: %v", err)
	}
	for p := 0; p < len(view); p += 4 {
		if !bytes.Equal(view[p:p+4], clearBGRA[:]) {
			t.Fatalf("pixel %d is % x, want % x", p/4, view[p:p+4], clearBGRA[:])
		}
	}

	if err := c.UnrefResource(1, 1); err != nil {
		t.Fatalf("UnrefResource: %v", err)
	}
	if err := c.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	sp.waitExit(pid)
}

// TestRealClientMovesALargeTransfer sends a texture of 4 MiB through the pipes. The frame is larger
// than the buffer of each pipe and larger than the read chunk of the worker.
func TestRealClientMovesALargeTransfer(t *testing.T) {
	c, sp, err := startRealClient(t, gpuproto.ModeVirgl)
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	pid := c.PID()
	ctx := context.Background()
	if err := c.CreateContext(ctx, 1, gpuproto.CapsetVirgl2, "test"); err != nil {
		t.Fatalf("CreateContext: %v", err)
	}
	view := mapResource(t, c, 1, 1, 1024, 1024)
	pattern := make([]byte, len(view))
	for i := range pattern {
		pattern[i] = byte(i*31 + i>>10 + i>>20)
	}
	copy(view, pattern)
	whole := gpuproto.Box{W: 1024, H: 1024, D: 1}
	if err := c.Transfer(ctx, gpuproto.Transfer{CtxID: 1, ResID: 1, Direction: gpuproto.TransferToHost, Box: whole}); err != nil {
		t.Fatalf("Transfer to the host: %v", err)
	}
	clear(view)
	if err := c.Transfer(ctx, gpuproto.Transfer{CtxID: 1, ResID: 1, Direction: gpuproto.TransferFromHost, Box: whole}); err != nil {
		t.Fatalf("Transfer from the host: %v", err)
	}
	if !bytes.Equal(view, pattern) {
		t.Fatal("the texture of 4 MiB that came back differs from the texture that went out")
	}
	if err := c.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	sp.waitExit(pid)
}

// integrityOf returns the SID of the integrity level of the token of the process with the handle.
func integrityOf(t *testing.T, proc windows.Handle) string {
	t.Helper()
	var token windows.Token
	if err := windows.OpenProcessToken(proc, windows.TOKEN_QUERY, &token); err != nil {
		t.Fatalf("OpenProcessToken: %v", err)
	}
	defer token.Close()
	var size uint32
	_ = windows.GetTokenInformation(token, windows.TokenIntegrityLevel, nil, 0, &size)
	buf := make([]byte, size)
	if err := windows.GetTokenInformation(token, windows.TokenIntegrityLevel, &buf[0], size, &size); err != nil {
		t.Fatalf("GetTokenInformation: %v", err)
	}
	return (*windows.Tokenmandatorylabel)(unsafe.Pointer(&buf[0])).Label.Sid.String()
}

// TestWorkerRunsUnderTheConfinementOfTheSandbox runs the worker with the spawn of a sandbox. The worker
// runs in a Job Object with a low-integrity token. It opens its WARP device, serves the handshake, and
// moves the rows of a transfer, as it does in a sandbox.
func TestWorkerRunsUnderTheConfinementOfTheSandbox(t *testing.T) {
	c, sp, err := startRealClient(t, gpuproto.ModeVirgl)
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	pid := c.PID()
	proc, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, uint32(pid))
	if err != nil {
		t.Fatalf("OpenProcess: %v", err)
	}
	defer windows.CloseHandle(proc)

	const lowIntegrity = "S-1-16-4096"
	if got := integrityOf(t, proc); got != lowIntegrity {
		t.Fatalf("the worker runs at integrity level %s, want %s", got, lowIntegrity)
	}
	if self := integrityOf(t, windows.CurrentProcess()); self == lowIntegrity {
		t.Fatalf("the test runs at integrity level %s, so the check proves nothing", self)
	}
	var inJob int32
	isInJob := windows.NewLazySystemDLL("kernel32.dll").NewProc("IsProcessInJob")
	if r1, _, err := isInJob.Call(uintptr(proc), 0, uintptr(unsafe.Pointer(&inJob))); r1 == 0 || inJob == 0 {
		t.Fatalf("IsProcessInJob = %d, in job %d, %v, want the worker in a Job Object", r1, inJob, err)
	}

	// The device works under the confinement.
	ctx := context.Background()
	if err := c.CreateContext(ctx, 1, gpuproto.CapsetVirgl2, "test"); err != nil {
		t.Fatalf("CreateContext: %v", err)
	}
	view := mapResource(t, c, 1, 1, 16, 16)
	for i := range view {
		view[i] = byte(i * 3)
	}
	want := bytes.Clone(view)
	whole := gpuproto.Box{W: 16, H: 16, D: 1}
	if err := c.Transfer(ctx, gpuproto.Transfer{CtxID: 1, ResID: 1, Direction: gpuproto.TransferToHost, Box: whole}); err != nil {
		t.Fatalf("Transfer to the host: %v", err)
	}
	clear(view)
	if err := c.Transfer(ctx, gpuproto.Transfer{CtxID: 1, ResID: 1, Direction: gpuproto.TransferFromHost, Box: whole}); err != nil {
		t.Fatalf("Transfer from the host: %v", err)
	}
	if !bytes.Equal(view, want) {
		t.Fatal("the rows that came back differ from the rows that went out")
	}
	if err := c.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	sp.waitExit(pid)
}

// clientTarget is a replayTarget over the client of the sandbox. Each resource has a view of its backing,
// as the device has one, and the client copies the rows between the view and the worker.
type clientTarget struct {
	t     *testing.T
	c     *gpurender.Client
	sink  *eventSink
	views map[uint32][]byte
}

func (g *clientTarget) newContext(id uint32) {
	g.t.Helper()
	if err := g.c.CreateContext(context.Background(), id, gpuproto.CapsetVirgl2, "replay"); err != nil {
		g.t.Fatalf("CreateContext: %v", err)
	}
}

func (g *clientTarget) capsetSize(id, version uint32) int {
	data, ok := g.c.Capset(id, version)
	if !ok {
		g.t.Fatalf("the client has no capset %d version %d", id, version)
	}
	return len(data)
}

func (g *clientTarget) createResource(ctxID uint32, req gpuproto.ResCreateRequest) {
	g.t.Helper()
	g.views[req.ResID] = mapView(g.t, g.c, gpuproto.ResourceCreate{
		CtxID: ctxID, ResID: req.ResID, Target: req.Target, Format: req.Format, Bind: req.Bind,
		Width: req.Width, Height: req.Height, Depth: req.Depth, ArraySize: req.ArraySize,
		LastLevel: req.LastLevel, NrSamples: req.NrSamples, Flags: req.Flags, Size: req.Size,
	})
}

func (g *clientTarget) unref(ctxID, res uint32) {
	g.t.Helper()
	if err := g.c.UnrefResource(ctxID, res); err != nil {
		g.t.Fatalf("UnrefResource: %v", err)
	}
}

func (g *clientTarget) put(ctxID, res uint32, b gpuproto.Box, offset, rowBytes, stride uint64, data []byte) {
	g.t.Helper()
	view := g.views[res]
	for row := range uint64(b.H) {
		copy(view[offset+row*stride:offset+row*stride+rowBytes], data[row*rowBytes:(row+1)*rowBytes])
	}
	err := g.c.Transfer(context.Background(), gpuproto.Transfer{CtxID: ctxID, ResID: res, Direction: gpuproto.TransferToHost, Box: b, Offset: offset})
	if err != nil {
		g.t.Fatalf("Transfer to the host: %v", err)
	}
}

func (g *clientTarget) get(ctxID, res uint32, b gpuproto.Box, offset, rowBytes, stride uint64) []byte {
	g.t.Helper()
	err := g.c.Transfer(context.Background(), gpuproto.Transfer{CtxID: ctxID, ResID: res, Direction: gpuproto.TransferFromHost, Box: b, Offset: offset})
	if err != nil {
		g.t.Fatalf("Transfer from the host: %v", err)
	}
	view := g.views[res]
	var out []byte
	for row := range uint64(b.H) {
		out = append(out, view[offset+row*stride:offset+row*stride+rowBytes]...)
	}
	return out
}

func (g *clientTarget) submit(ctxID uint32, cmd []byte, fenceID uint64) {
	g.t.Helper()
	if err := g.c.Submit(ctxID, cmd, &gpuproto.Fence{RingIdx: 0, ID: fenceID}); err != nil {
		g.t.Fatalf("Submit: %v", err)
	}
	g.sink.waitFence(g.t, fenceID)
}

// TestWorkerDrawsUnderTheConfinementOfTheSandbox replays a Mesa recording that draws a triangle. The
// worker runs with the spawn of a sandbox. So the worker starts its compiler process inside the Job Object
// at the untrusted integrity level, and the draw compiles the pipeline there. The pixels must match the
// recording.
func TestWorkerDrawsUnderTheConfinementOfTheSandbox(t *testing.T) {
	c, sp, err := startRealClient(t, gpuproto.ModeVirgl)
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	pid := c.PID()
	sink := newEventSink()
	c.SetEventSink(sink)
	replayRecording(t, &clientTarget{t: t, c: c, sink: sink, views: make(map[uint32][]byte)}, limitedTriangle)
	compilerPID(t, &sp.logs)
	if err := c.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	sp.waitExit(pid)
}

// compilerPID returns the process ID of the one compiler process that the log lines name.
func compilerPID(t *testing.T, logs *lineLog) uint32 {
	t.Helper()
	var pids []uint32
	for _, line := range logs.all() {
		_, rest, ok := strings.Cut(line, "compiler process ")
		var pid uint32
		if _, err := fmt.Sscanf(rest, "%d started", &pid); ok && err == nil {
			pids = append(pids, pid)
		}
	}
	if len(pids) != 1 {
		t.Fatalf("the log names %d compiler processes %v, want 1; log %q", len(pids), pids, logs.all())
	}
	return pids[0]
}

// TestCompilerEndsWithTheHelperJob draws with the worker under the spawn of a sandbox, so the worker
// starts its compiler process. The compiler process stays in the helper job of the worker. So the end of
// that job ends the compiler process too.
func TestCompilerEndsWithTheHelperJob(t *testing.T) {
	c, sp, err := startRealClient(t, gpuproto.ModeVirgl)
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	sink := newEventSink()
	c.SetEventSink(sink)
	replayRecording(t, &clientTarget{t: t, c: c, sink: sink, views: make(map[uint32][]byte)}, limitedTriangle)
	proc, err := windows.OpenProcess(windows.SYNCHRONIZE|windows.PROCESS_QUERY_LIMITED_INFORMATION, false, compilerPID(t, &sp.logs))
	if err != nil {
		t.Fatalf("open the compiler process: %v", err)
	}
	defer windows.CloseHandle(proc)
	if self := integrityOf(t, proc); self != untrustedIntegrity {
		t.Errorf("the compiler process runs at integrity level %s, want %s", self, untrustedIntegrity)
	}

	sp.mu.Lock()
	hp := sp.procs[c.PID()]
	sp.mu.Unlock()
	if err := hp.Kill(); err != nil {
		t.Fatalf("Kill: %v", err)
	}
	if event, err := windows.WaitForSingleObject(proc, uint32(waitLong.Milliseconds())); err != nil || event != windows.WAIT_OBJECT_0 {
		t.Fatalf("the compiler process runs after the end of the helper job: %#x, %v", event, err)
	}
}
