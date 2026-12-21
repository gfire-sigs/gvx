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
	"encoding/binary"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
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
	"z.gfire.dev/gvx/pkg/gvx/shm"
)

const (
	childRoleEnv        = "GVX_GPU_TEST_CHILD"
	childPIDFileEnv     = "GVX_GPU_TEST_PIDFILE"
	grandPIDFileEnv     = "GVX_GPU_TEST_GRANDCHILD_PIDFILE"
	childStderrEnv      = "GVX_GPU_TEST_STDERR"
	childLogEnv         = "GVX_GPU_TEST_LOG"
	childFromLenEnv     = "GVX_GPU_TEST_FROM_LEN"
	childLayoutEnv      = "GVX_GPU_TEST_LAYOUT"
	childStallEnv       = "GVX_GPU_TEST_STALL_MS"
	childAttachStallEnv = "GVX_GPU_TEST_ATTACH_STALL_MS"
	testWait            = 20 * time.Second
	shortTimeout        = 400 * time.Millisecond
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

// childPipes opens the two pipe ends of a child from GVX_HELPER_HANDLES.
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

func childReadRequest(in io.Reader, granted gpuproto.Features) (gpuproto.Header, []byte, error) {
	var buf [gpuproto.HeaderSize]byte
	if _, err := io.ReadFull(in, buf[:]); err != nil {
		return gpuproto.Header{}, nil, err
	}
	hdr, err := gpuproto.ParseHeaderWith(buf[:], gpuproto.ToRenderer, granted)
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

// childPattern returns the bytes that a test child sends for a transfer from
// the host.
func childPattern(n int) []byte {
	data := make([]byte, n)
	for i := range data {
		data[i] = byte(i*7 + 3)
	}
	return data
}

// childLog appends one line to the log file of the test, when the test set one.
func childLog(format string, args ...any) {
	path := os.Getenv(childLogEnv)
	if path == "" {
		return
	}
	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return
	}
	defer f.Close()
	fmt.Fprintf(f, format+"\n", args...)
}

// childTransferLine is the log line of a TRANSFER request. The test builds the
// same line from the values that it expects the renderer to read.
func childTransferLine(req gpuproto.TransferRequest, data []byte) string {
	return fmt.Sprintf("TRANSFER dir=%d res=%d level=%d stride=%d layer=%d box=%d,%d,%d,%d,%d,%d off=%d len=%d crc=%08x",
		req.Direction, req.ResID, req.Level, req.Stride, req.LayerStride,
		req.BoxX, req.BoxY, req.BoxZ, req.BoxW, req.BoxH, req.BoxD, req.Offset, len(data), crc32.ChecksumIEEE(data))
}

// runTestChild serves the protocol on the inherited pipes and returns the exit
// code. It exits with 0 when the client closes the request pipe. A role that
// ends in "+copy" grants the copy feature when the client asks for it. The
// suffix "+attach" grants the copy and the attach feature, and "+attachonly"
// grants the attach feature alone.
func runTestChild(role string) int {
	role, mask := childGrantMask(role)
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
	var granted gpuproto.Features
	for {
		hdr, payload, err := childReadRequest(in, granted)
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
			req, err := gpuproto.DecodeHelloRequest(payload)
			if err != nil {
				return 12
			}
			childLog("HELLO features=%d", req.Features)
			granted = req.Features & mask
			info := gpuproto.HelloInfo{Mode: req.Mode, Build: "test-child", Caps: childCaps}
			reply, err := gpuproto.AppendHelloGrant(nil, info, granted)
			if role == "bad-grant" {
				// A reply with a word that has a bit outside the known features.
				reply, err = gpuproto.AppendHello(nil, info)
				reply = binary.LittleEndian.AppendUint32(reply, 0x80)
			}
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
			if code, done := childAfterHandshake(role, granted, in, out, hdr, payload); done {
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
func childAfterHandshake(role string, granted gpuproto.Features, in io.Reader, out io.Writer, hdr gpuproto.Header, payload []byte) (code int, done bool) {
	if granted != 0 {
		if code, served := childCopyRequest(role, out, hdr, payload); served {
			return code, code != 0
		}
	}
	switch role {
	case "exit-after-handshake":
		return 7, true
	case "device-lost-after-handshake":
		// A worker whose host device the GPU removed or reset ends with this code.
		return gpuproto.ExitDeviceLost, true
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

// childLayout is the layout that a test child gives to a resource, as a renderer
// that knows the formats. The test formats are 0, 1, and 2. Format 0 has one
// byte for each pixel. Format 1 has four bytes for each pixel. Format 2 has a
// block of 4 by 4 pixels in 8 bytes. Each row starts on a multiple of 64 bytes,
// and each layer on a multiple of 256 bytes, so the rows have padding. The
// variable GVX_GPU_TEST_LAYOUT replaces the result with five numbers: stride,
// layer stride, bytes of a block, block width, and block height. ok is false
// for a variable that is not a layout.
func childLayout(req gpuproto.ResCreateRequest) (gpuproto.Layout, bool) {
	if v := os.Getenv(childLayoutEnv); v != "" && v != "none" {
		parts := strings.Split(v, ",")
		if len(parts) != 5 {
			return gpuproto.Layout{}, false
		}
		var n [5]uint32
		for i, p := range parts {
			x, err := strconv.ParseUint(p, 10, 32)
			if err != nil {
				return gpuproto.Layout{}, false
			}
			n[i] = uint32(x)
		}
		return gpuproto.Layout{Stride: n[0], LayerStride: n[1], BlockBytes: n[2], BlockW: n[3], BlockH: n[4]}, true
	}
	blockBytes, blockW, blockH := uint64(1), uint64(1), uint64(1)
	switch req.Format {
	case 1:
		blockBytes = 4
	case 2:
		blockBytes, blockW, blockH = 8, 4, 4
	}
	roundUp := func(n, to uint64) uint64 { return (n + to - 1) / to * to }
	blocksX := (max(uint64(req.Width), 1) + blockW - 1) / blockW
	stride := roundUp(blocksX*blockBytes, 64)
	rows := (max(uint64(req.Height), 1) + blockH - 1) / blockH
	return gpuproto.Layout{
		Stride:      uint32(stride),
		LayerStride: uint32(roundUp(stride*rows, 256)),
		BlockBytes:  uint32(blockBytes),
		BlockW:      uint32(blockW),
		BlockH:      uint32(blockH),
	}, true
}

// childGrantMask returns the role without its grant suffix, and the features
// that the child grants when the client asks for them.
func childGrantMask(role string) (string, gpuproto.Features) {
	if r, ok := strings.CutSuffix(role, "+attachonly"); ok {
		return r, gpuproto.FeatureAttachResource
	}
	if r, ok := strings.CutSuffix(role, "+attach"); ok {
		return r, gpuproto.FeatureCopyTransfer | gpuproto.FeatureAttachResource
	}
	if r, ok := strings.CutSuffix(role, "+copy"); ok {
		return r, gpuproto.FeatureCopyTransfer
	}
	return role, 0
}

// childStalled is true in a test child after it held its first transfer.
var childStalled bool

// childCopyRequest serves RES_CREATE and TRANSFER of a connection that granted
// the copy feature. served is false for another request. A non-zero code ends
// the child. The child logs each request, so that the test can read what the
// client sent. A transfer from the host replies with GVX_GPU_TEST_FROM_LEN
// bytes of childPattern.
func childCopyRequest(role string, out io.Writer, hdr gpuproto.Header, payload []byte) (code int, served bool) {
	if role == "silent" {
		return 0, false
	}
	switch hdr.Op {
	case gpuproto.OpResCreate:
		req, err := gpuproto.DecodePayload[gpuproto.ResCreateRequest](payload)
		if err != nil {
			return 30, true
		}
		childLog("RES_CREATE res=%d size=%d", req.ResID, req.Size)
		if role == "refuse-resource" {
			if childReply(out, hdr, gpuproto.StatusNoMemory, nil) != nil {
				return 31, true
			}
			return 0, true
		}
		head := gpuproto.ResCreateReply{HostSize: gpuproto.BackingSize(req.Size), FDType: gpuproto.FDTypeShm}
		if role == "bad-host-size" {
			head.HostSize += gpuproto.HostBlobAlign
		}
		layout, ok := childLayout(req)
		if !ok {
			return 37, true
		}
		var reply []byte
		if os.Getenv(childLayoutEnv) == "none" {
			// A reply of the C renderer: no layout.
			reply = gpuproto.AppendPayload(nil, head)
		} else {
			reply = gpuproto.AppendResCreateLayout(nil, head, layout)
		}
		if childReply(out, hdr, gpuproto.StatusOK, reply) != nil {
			return 32, true
		}
		return 0, true
	case gpuproto.OpResAttach, gpuproto.OpResDetach:
		req, err := gpuproto.DecodePayload[gpuproto.ResAttachRequest](payload)
		if err != nil {
			return 40, true
		}
		childLog("%s ctx=%d res=%d", hdr.Op, hdr.CtxID, req.ResID)
		if ms, err := strconv.Atoi(os.Getenv(childAttachStallEnv)); err == nil && hdr.Op == gpuproto.OpResAttach {
			time.Sleep(time.Duration(ms) * time.Millisecond)
		}
		switch role {
		case "refuse-attach":
			if childReply(out, hdr, gpuproto.StatusInvalid, nil) != nil {
				return 41, true
			}
		case "attach-payload":
			// A reply that carries data, which the header of an attach reply forbids.
			if childReply(out, hdr, gpuproto.StatusOK, []byte{1, 2, 3, 4}) != nil {
				return 42, true
			}
		default:
			if childReply(out, hdr, gpuproto.StatusOK, nil) != nil {
				return 43, true
			}
		}
		return 0, true
	case gpuproto.OpResUnref:
		req, err := gpuproto.DecodePayload[gpuproto.ResUnrefRequest](payload)
		if err != nil {
			return 38, true
		}
		childLog("RES_UNREF res=%d", req.ResID)
		if childReply(out, hdr, gpuproto.StatusOK, nil) != nil {
			return 39, true
		}
		return 0, true
	case gpuproto.OpTransfer:
		req, data, err := gpuproto.DecodeTransferData(payload)
		if err != nil {
			return 33, true
		}
		childLog("%s", childTransferLine(req, data))
		if role == "exit-on-transfer" {
			return 8, true
		}
		if ms, err := strconv.Atoi(os.Getenv(childStallEnv)); err == nil && !childStalled {
			// Hold the first transfer, so that the client has many in flight.
			childStalled = true
			time.Sleep(time.Duration(ms) * time.Millisecond)
		}
		var reply []byte
		if req.Direction == gpuproto.TransferFromHost {
			n, err := strconv.Atoi(os.Getenv(childFromLenEnv))
			if err != nil || n < 0 {
				return 34, true
			}
			reply = childPattern(n)
		}
		if childReply(out, hdr, gpuproto.StatusOK, reply) != nil {
			return 36, true
		}
		return 0, true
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

// TestLossByALostDeviceNamesTheCode starts a child that ends with the exit code of a lost device after
// the handshake. The next call and the loss of the renderer give that code and the words "device lost".
func TestLossByALostDeviceNamesTheCode(t *testing.T) {
	c, sink := startTestClient(t, "device-lost-after-handshake", Options{})
	err := c.CreateContext(context.Background(), 1, gpuproto.CapsetVirgl2, "")
	if !errors.Is(err, gpuproto.ErrRendererLost) {
		t.Fatalf("CreateContext = %v, want an error that wraps ErrRendererLost", err)
	}
	var exit *ExitError
	if !errors.As(err, &exit) || exit.Code != gpuproto.ExitDeviceLost {
		t.Fatalf("CreateContext = %v, want *ExitError with code %d", err, gpuproto.ExitDeviceLost)
	}
	if !strings.Contains(exit.Error(), "device lost") || !strings.Contains(err.Error(), "device lost") {
		t.Fatalf("CreateContext = %q with *ExitError %q, want the text %q in both", err, exit, "device lost")
	}
	lost := sink.waitLost(t)
	var lostExit *ExitError
	if !errors.Is(lost, gpuproto.ErrRendererLost) || !errors.As(lost, &lostExit) || lostExit.Code != gpuproto.ExitDeviceLost {
		t.Fatalf("RendererLost(%v), want an error that wraps ErrRendererLost and *ExitError with code %d", lost, gpuproto.ExitDeviceLost)
	}
	assertExited(t, c)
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

// memMappedType is MEM_MAPPED, the memory type of a view of a section.
const memMappedType = 0x40000

// viewBytes returns the bytes of a view that the test mapped.
func viewBytes(addr uintptr, n uint64) []byte {
	ptr := *(*unsafe.Pointer)(unsafe.Pointer(&addr))
	return unsafe.Slice((*byte)(ptr), n)
}

// countViews counts the views of exactly size bytes that this process holds.
// A test picks a size that no other view of the process has.
func countViews(t *testing.T, size uint64) int {
	t.Helper()
	const userEnd = 0x7fffffff0000
	count := 0
	for addr := uintptr(0); addr < userEnd; {
		var info windows.MemoryBasicInformation
		if err := windows.VirtualQuery(addr, &info, unsafe.Sizeof(info)); err != nil {
			break
		}
		if info.State == windows.MEM_COMMIT && info.Type == memMappedType && uint64(info.RegionSize) == size {
			count++
		}
		next := info.BaseAddress + info.RegionSize
		if next <= addr {
			break
		}
		addr = next
	}
	return count
}

// readChildLog returns the lines that the test child logged.
func readChildLog(t *testing.T, path string) []string {
	t.Helper()
	raw, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		t.Fatalf("read the child log: %v", err)
	}
	text := strings.TrimRight(string(raw), "\n")
	if text == "" {
		return nil
	}
	return strings.Split(text, "\n")
}

// transferLines returns the log lines of the TRANSFER requests.
func transferLines(lines []string) []string {
	var out []string
	for _, line := range lines {
		if strings.HasPrefix(line, "TRANSFER ") {
			out = append(out, line)
		}
	}
	return out
}

func wantStatus(t *testing.T, err error, op gpuproto.Op, status gpuproto.Status) {
	t.Helper()
	var se *gpuproto.StatusError
	if !errors.As(err, &se) || se.Op != op || se.Status != status {
		t.Fatalf("error = %v, want *StatusError (%s, %s)", err, op, status)
	}
}

// startCopyClient starts a child that grants the copy feature, with a log file.
func startCopyClient(t *testing.T, role string, opts Options, extra ...string) (*Client, *testSink, string) {
	t.Helper()
	logPath := filepath.Join(t.TempDir(), "child.log")
	c, sink := startTestClient(t, role, opts, append([]string{childLogEnv + "=" + logPath}, extra...)...)
	if err := c.CreateContext(context.Background(), 1, gpuproto.CapsetVirgl2, ""); err != nil {
		t.Fatalf("CreateContext: %v", err)
	}
	return c, sink, logPath
}

// testResource creates a resource of size bytes with no extent, and maps its
// section as the device does. The test unmaps the view and closes the handle
// at cleanup.
func testResource(t *testing.T, c *Client, resID uint32, size uint64) []byte {
	t.Helper()
	return testResourceOf(t, c, gpuproto.ResourceCreate{CtxID: 1, ResID: resID, Size: size})
}

// testResourceOf is testResource for the request req.
func testResourceOf(t *testing.T, c *Client, req gpuproto.ResourceCreate) []byte {
	t.Helper()
	blob, err := c.CreateResource(context.Background(), req)
	if err != nil {
		t.Fatalf("CreateResource(%d): %v", req.ResID, err)
	}
	raw, err := blob.Shm.RawHandle()
	if err != nil {
		t.Fatalf("RawHandle: %v", err)
	}
	addr, err := windows.MapViewOfFile(windows.Handle(raw), windows.FILE_MAP_READ|windows.FILE_MAP_WRITE, 0, 0, uintptr(blob.HostSize))
	if err != nil {
		t.Fatalf("MapViewOfFile: %v", err)
	}
	t.Cleanup(func() {
		_ = windows.UnmapViewOfFile(addr)
		_ = blob.Shm.Close()
	})
	return viewBytes(addr, blob.HostSize)
}

func fillView(view []byte) {
	for i := range view {
		view[i] = byte(i*13 + 5)
	}
}

func TestStartAsksForTheCopyFeature(t *testing.T) {
	for _, tc := range []struct {
		role string
		want gpuproto.Features
	}{
		{role: "serve+attach", want: gpuproto.FeatureCopyTransfer | gpuproto.FeatureAttachResource},
		{role: "serve+copy", want: gpuproto.FeatureCopyTransfer},
		{role: "serve", want: 0},
	} {
		t.Run(tc.role, func(t *testing.T) {
			logPath := filepath.Join(t.TempDir(), "child.log")
			c, _ := startTestClient(t, tc.role, Options{}, childLogEnv+"="+logPath)
			if got := gpuproto.Features(c.granted.Load()); got != tc.want {
				t.Fatalf("granted features = %#x, want %#x", got, tc.want)
			}
			// The client asks for both features in every case. Only the grant differs.
			if got := readChildLog(t, logPath); !slices.Equal(got, []string{"HELLO features=3"}) {
				t.Fatalf("child log = %q, want one HELLO that asks for the copy and the attach feature", got)
			}
			if err := c.CreateContext(context.Background(), 1, gpuproto.CapsetVirgl2, ""); err != nil {
				t.Fatalf("CreateContext: %v", err)
			}
			blob, err := c.CreateResource(context.Background(), gpuproto.ResourceCreate{CtxID: 1, ResID: 2, Size: 4096})
			if tc.want == 0 {
				if !errors.Is(err, ErrNoBacking) || blob.Shm != nil {
					t.Fatalf("CreateResource without a grant = %+v, %v, want ErrNoBacking", blob, err)
				}
				return
			}
			if err != nil || blob.Shm == nil {
				t.Fatalf("CreateResource with a grant = %+v, %v", blob, err)
			}
			_ = blob.Shm.Close()
		})
	}
}

func TestStartRefusesAGrantOfUnknownFeatures(t *testing.T) {
	useTestSpawner(t, true)
	setChildRole(t, "bad-grant+copy")
	c, err := Start(context.Background(), Options{Path: testExecutable(t), Mode: gpuproto.ModeVirgl, StartTimeout: testWait})
	if c != nil {
		_ = c.Close()
		t.Fatal("Start accepted a grant of a feature that does not exist")
	}
	var se *StartError
	if !errors.As(err, &se) || !errors.Is(err, gpuproto.ErrMalformed) || !strings.Contains(err.Error(), "unknown features") {
		t.Fatalf("Start error = %v, want *StartError for the unknown features", err)
	}
}

func TestCreateResourceMakesASectionThatTheImporterMaps(t *testing.T) {
	const (
		reqSize  = 0x4000*41 - 100
		hostSize = 0x4000 * 41
		guest    = hostSize // reqSize rounded up to the guest page
	)
	c, _, logPath := startCopyClient(t, "serve+copy", Options{})
	blob, err := c.CreateResource(context.Background(), gpuproto.ResourceCreate{CtxID: 1, ResID: 2, Width: 100000, Height: 1, Depth: 1, Size: reqSize})
	if err != nil {
		t.Fatalf("CreateResource: %v", err)
	}
	if blob.Shm == nil || blob.HostSize != hostSize {
		t.Fatalf("CreateResource = %+v, want a section of %d bytes", blob, hostSize)
	}
	raw, err := blob.Shm.RawHandle()
	if err != nil {
		t.Fatalf("RawHandle: %v", err)
	}
	// The renderer must not inherit the section.
	if flags, err := handleFlags(windows.Handle(raw)); err != nil || flags&windows.HANDLE_FLAG_INHERIT != 0 {
		t.Fatalf("section handle flags = %#x, %v, want no inherit flag", flags, err)
	}

	imp := shm.NewImporter(shm.Options{HostMappingAlign: gpuproto.HostBlobAlign, QuotaBytes: 1 << 30})
	reg, err := imp.ImportWholeFD(int(raw), guest, gpuproto.MaxBlobBytes, true)
	if err != nil {
		t.Fatalf("ImportWholeFD: %v", err)
	}
	if reg.HostSize() != hostSize || reg.Size() != guest {
		t.Fatalf("imported HostSize, Size = %d, %d, want %d, %d", reg.HostSize(), reg.Size(), uint64(hostSize), uint64(guest))
	}
	// The device closes the handle after the import.
	if err := blob.Shm.Close(); err != nil {
		t.Fatalf("close the section handle: %v", err)
	}
	if got := countViews(t, hostSize); got != 2 {
		t.Fatalf("views of the section = %d, want 2: the client view and the imported view", got)
	}

	// Bytes that the guest writes through the imported view reach the child.
	pattern := childPattern(500)
	copy(reg.Bytes()[3000:], pattern)
	err = c.Transfer(context.Background(), gpuproto.Transfer{
		CtxID: 1, ResID: 2, Direction: gpuproto.TransferToHost, Offset: 3000, Box: gpuproto.Box{W: 500, H: 1, D: 1},
	})
	if err != nil {
		t.Fatalf("Transfer: %v", err)
	}
	want := childTransferLine(gpuproto.TransferRequest{
		ResID: 2, Direction: gpuproto.TransferToHost, BoxW: 500, BoxH: 1, BoxD: 1, Offset: 3000,
	}, pattern)
	if got := transferLines(readChildLog(t, logPath)); !slices.Equal(got, []string{want}) {
		t.Fatalf("child transfers = %q, want %q", got, want)
	}
	if got := readChildLog(t, logPath); !slices.Contains(got, fmt.Sprintf("RES_CREATE res=2 size=%d", reqSize)) {
		t.Fatalf("child log = %q, want the RES_CREATE with the size of the guest", got)
	}

	reg.Release()
	if got := countViews(t, hostSize); got != 1 {
		t.Fatalf("views after the release of the imported view = %d, want 1", got)
	}
	closeWithin(t, c, 10*time.Second)
	if got := countViews(t, hostSize); got != 0 {
		t.Fatalf("views after Close = %d, want 0", got)
	}
}

func TestCreateResourceSizesTheSectionToTheHostPage(t *testing.T) {
	c, _, _ := startCopyClient(t, "serve+copy", Options{})
	for i, tc := range []struct{ size, want uint64 }{
		{1, gpuproto.HostBlobAlign},
		{4096, gpuproto.HostBlobAlign},
		{gpuproto.HostBlobAlign, gpuproto.HostBlobAlign},
		{gpuproto.HostBlobAlign + 1, 2 * gpuproto.HostBlobAlign},
	} {
		view := testResource(t, c, uint32(10+i), tc.size)
		if uint64(len(view)) != tc.want {
			t.Errorf("section of a resource of %d bytes has %d bytes, want %d", tc.size, len(view), tc.want)
		}
	}
}

func TestCreateResourceRefusals(t *testing.T) {
	ctx := context.Background()
	t.Run("invalid request sends nothing", func(t *testing.T) {
		c, _, logPath := startCopyClient(t, "serve+copy", Options{})
		for _, req := range []gpuproto.ResourceCreate{
			{CtxID: 1, ResID: 2, Size: 0},
			{CtxID: 0, ResID: 2, Size: 4096},
			{CtxID: 1, ResID: 0, Size: 4096},
			{CtxID: 1, ResID: 2, Size: gpuproto.MaxBlobBytes + 1},
		} {
			blob, err := c.CreateResource(ctx, req)
			wantStatus(t, err, gpuproto.OpResCreate, gpuproto.StatusInvalid)
			if blob.Shm != nil {
				t.Fatalf("CreateResource(%+v) returned a section", req)
			}
		}
		if got := readChildLog(t, logPath); len(got) != 1 {
			t.Fatalf("child log = %q, want only the HELLO", got)
		}
	})
	t.Run("a resource ID in use", func(t *testing.T) {
		c, _, logPath := startCopyClient(t, "serve+copy", Options{})
		testResource(t, c, 2, 0x4000*43)
		blob, err := c.CreateResource(ctx, gpuproto.ResourceCreate{CtxID: 1, ResID: 2, Size: 0x4000 * 43})
		wantStatus(t, err, gpuproto.OpResCreate, gpuproto.StatusExists)
		if blob.Shm != nil {
			t.Fatal("CreateResource of an ID in use returned a section")
		}
		if got := countViews(t, 0x4000*43); got != 2 {
			t.Fatalf("views = %d, want 2: the client view and the test view of the first resource", got)
		}
		if got := readChildLog(t, logPath); len(got) != 2 {
			t.Fatalf("child log = %q, want the HELLO and one RES_CREATE", got)
		}
	})
	t.Run("the renderer refuses", func(t *testing.T) {
		c, _, _ := startCopyClient(t, "refuse-resource+copy", Options{})
		blob, err := c.CreateResource(ctx, gpuproto.ResourceCreate{CtxID: 1, ResID: 2, Size: 0x4000 * 45})
		wantStatus(t, err, gpuproto.OpResCreate, gpuproto.StatusNoMemory)
		if blob.Shm != nil {
			t.Fatal("CreateResource refused by the renderer returned a section")
		}
		if got := countViews(t, 0x4000*45); got != 0 {
			t.Fatalf("views after the refusal = %d, want 0", got)
		}
		if err := c.CreateContext(ctx, 2, gpuproto.CapsetVirgl2, ""); err != nil {
			t.Fatalf("the refusal lost the renderer: %v", err)
		}
	})
	t.Run("the renderer reports another size", func(t *testing.T) {
		c, sink, _ := startCopyClient(t, "bad-host-size+copy", Options{})
		_, err := c.CreateResource(ctx, gpuproto.ResourceCreate{CtxID: 1, ResID: 2, Size: 0x4000 * 47})
		if !errors.Is(err, gpuproto.ErrRendererLost) || !strings.Contains(err.Error(), "host_size") {
			t.Fatalf("CreateResource = %v, want a loss for the host size", err)
		}
		sink.waitLost(t)
		if got := countViews(t, 0x4000*47); got != 0 {
			t.Fatalf("views after the loss = %d, want 0", got)
		}
	})
}

// The test resources. All have a backing of 16384 bytes, except bigRes. With the
// layouts of childLayout, the rows of bufferRes start every 4032 bytes. Those of
// rgbaRes and volumeRes start every 256 bytes, and those of bcRes every 64
// bytes. volumeRes has two layers, 2048 bytes apart.
var (
	bufferRes = gpuproto.ResourceCreate{CtxID: 1, ResID: 2, Width: 4000, Height: 1, Depth: 1, ArraySize: 1, Size: 8192}
	rgbaRes   = gpuproto.ResourceCreate{CtxID: 1, ResID: 3, Format: 1, Width: 50, Height: 32, Depth: 1, ArraySize: 1, Size: 8192}
	volumeRes = gpuproto.ResourceCreate{CtxID: 1, ResID: 4, Format: 1, Width: 50, Height: 8, Depth: 2, ArraySize: 1, Size: 4096}
	bcRes     = gpuproto.ResourceCreate{CtxID: 1, ResID: 5, Format: 2, Width: 16, Height: 16, Depth: 1, ArraySize: 1, Size: 4096}
	bigRes    = gpuproto.ResourceCreate{CtxID: 1, ResID: 6, Format: 1, Width: 4096, Height: 4097, Depth: 1, ArraySize: 1, Size: 70 << 20}
)

// rowCase is one transfer with the rows that it must move. The test writes the
// row offsets out, so the expectation does not come from gpuproto.
type rowCase struct {
	name     string
	res      gpuproto.ResourceCreate
	tr       gpuproto.Transfer
	rowBytes uint64
	offsets  []uint64 // in the backing, one for each row
}

func rowCases() []rowCase {
	box := func(x, y, z, w, h, d uint32) gpuproto.Box { return gpuproto.Box{X: x, Y: y, Z: z, W: w, H: h, D: d} }
	largest := make([]uint64, 4096)
	for i := range largest {
		largest[i] = uint64(i) * 16384
	}
	return []rowCase{
		{"buffer", bufferRes, gpuproto.Transfer{Offset: 100, Box: box(100, 0, 0, 300, 1, 1)}, 300, []uint64{100}},
		{"2D box", rgbaRes, gpuproto.Transfer{Offset: 788, Box: box(5, 3, 0, 10, 4, 1)}, 40, []uint64{788, 1044, 1300, 1556}},
		{"2D box of full rows", rgbaRes, gpuproto.Transfer{Offset: 0, Box: box(0, 0, 0, 50, 3, 1)}, 200, []uint64{0, 256, 512}},
		{"3D box with two layers", volumeRes, gpuproto.Transfer{Offset: 264, Box: box(2, 1, 0, 6, 3, 2)}, 24, []uint64{264, 520, 776, 2312, 2568, 2824}},
		{"3D box in the second layer", volumeRes, gpuproto.Transfer{Offset: 2312, Box: box(2, 1, 1, 6, 3, 1)}, 24, []uint64{2312, 2568, 2824}},
		{"compressed blocks", bcRes, gpuproto.Transfer{Offset: 72, Box: box(4, 4, 0, 8, 8, 1)}, 16, []uint64{72, 136}},
		{"empty box", rgbaRes, gpuproto.Transfer{Offset: 8, Box: box(0, 0, 0, 0, 4, 1)}, 0, nil},
		{"largest rows", bigRes, gpuproto.Transfer{Offset: 0, Box: box(0, 0, 0, 4096, 4096, 1)}, 16384, largest},
	}
}

// startRowClient starts a child and creates every test resource, or only the
// resource with the ID only when only is not 0. It returns the view of each
// resource by resource ID, filled with a pattern.
func startRowClient(t *testing.T, role string, only uint32, extra ...string) (*Client, *testSink, string, map[uint32][]byte) {
	t.Helper()
	c, sink, logPath := startCopyClient(t, role, Options{}, extra...)
	views := make(map[uint32][]byte)
	for _, res := range []gpuproto.ResourceCreate{bufferRes, rgbaRes, volumeRes, bcRes, bigRes} {
		if only != 0 && res.ResID != only {
			continue
		}
		views[res.ResID] = testResourceOf(t, c, res)
		fillView(views[res.ResID])
	}
	return c, sink, logPath, views
}

// gatherRows is the data of a transfer: the rows one after the other.
func gatherRows(view []byte, rowBytes uint64, offsets []uint64) []byte {
	var data []byte
	for _, off := range offsets {
		data = append(data, view[off:off+rowBytes]...)
	}
	return data
}

func TestTransferToHostSendsTheRowsOfTheBox(t *testing.T) {
	ctx := context.Background()
	c, _, logPath, views := startRowClient(t, "serve+copy", 0)

	for _, tc := range rowCases() {
		t.Run(tc.name, func(t *testing.T) {
			tr := tc.tr
			tr.CtxID, tr.ResID, tr.Direction = 1, tc.res.ResID, gpuproto.TransferToHost
			before := len(transferLines(readChildLog(t, logPath)))
			if err := c.Transfer(ctx, tr); err != nil {
				t.Fatalf("Transfer: %v", err)
			}
			// The data is exactly the rows. A byte beside the box changes the checksum.
			data := gatherRows(views[tc.res.ResID], tc.rowBytes, tc.offsets)
			want := childTransferLine(gpuproto.TransferRequest{
				ResID: tc.res.ResID, Direction: gpuproto.TransferToHost, Level: 0,
				BoxX: tr.Box.X, BoxY: tr.Box.Y, BoxZ: tr.Box.Z, BoxW: tr.Box.W, BoxH: tr.Box.H, BoxD: tr.Box.D,
				Offset: tr.Offset,
			}, data)
			got := transferLines(readChildLog(t, logPath))
			if len(got) != before+1 || got[len(got)-1] != want {
				t.Fatalf("child transfers = %q, want the new line\n%s", got, want)
			}
		})
	}
}

func TestTransferRefusalsSendNothing(t *testing.T) {
	ctx := context.Background()
	c, _, logPath, _ := startRowClient(t, "serve+copy", 0)
	testResource(t, c, 20, 4096)
	if err := c.UnrefResource(1, 20); err != nil {
		t.Fatalf("UnrefResource: %v", err)
	}

	const backing = 16384
	box := gpuproto.Box{W: 10, H: 4, D: 1}
	for _, tc := range []struct {
		name string
		res  uint32
		tr   gpuproto.Transfer
	}{
		{"level above 0", 3, gpuproto.Transfer{Level: 1, Box: box}},
		{"stride from the guest", 3, gpuproto.Transfer{Stride: 256, Box: box}},
		{"layer stride from the guest", 3, gpuproto.Transfer{LayerStride: 8192, Box: box}},
		{"box wider than the resource", 3, gpuproto.Transfer{Box: gpuproto.Box{X: 45, W: 10, H: 4, D: 1}}},
		{"box taller than the resource", 3, gpuproto.Transfer{Box: gpuproto.Box{Y: 30, W: 10, H: 4, D: 1}}},
		{"box with more layers than the resource", 4, gpuproto.Transfer{Box: gpuproto.Box{Z: 1, W: 10, H: 4, D: 2}}},
		{"offset at the end of the backing", 3, gpuproto.Transfer{Offset: backing, Box: gpuproto.Box{W: 1, H: 1, D: 1}}},
		{"offset of 2^40", 3, gpuproto.Transfer{Offset: 1 << 40, Box: gpuproto.Box{W: 1, H: 1, D: 1}}},
		{"one row past the end", 3, gpuproto.Transfer{Offset: backing - 100, Box: gpuproto.Box{W: 26, H: 1, D: 1}}},
		{"last row past the end", 3, gpuproto.Transfer{Offset: backing - (3*256 + 40) + 1, Box: box}},
		{"last layer past the end", 4, gpuproto.Transfer{Offset: backing - 2048 - 100, Box: gpuproto.Box{W: 26, H: 1, D: 2}}},
		{"rows above 64 MiB", 6, gpuproto.Transfer{Box: gpuproto.Box{W: 4096, H: 4097, D: 1}}},
		{"unknown resource", 99, gpuproto.Transfer{Box: gpuproto.Box{W: 1, H: 1, D: 1}}},
		{"resource after unref", 20, gpuproto.Transfer{Box: gpuproto.Box{W: 1, H: 1, D: 1}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, dir := range []uint32{gpuproto.TransferToHost, gpuproto.TransferFromHost} {
				tr := tc.tr
				tr.CtxID, tr.ResID, tr.Direction = 1, tc.res, dir
				wantStatus(t, c.Transfer(ctx, tr), gpuproto.OpTransfer, gpuproto.StatusInvalid)
			}
		})
	}
	if got := transferLines(readChildLog(t, logPath)); len(got) != 0 {
		t.Fatalf("the child got transfers %q, want none", got)
	}
	if err := c.CreateContext(ctx, 2, gpuproto.CapsetVirgl2, ""); err != nil {
		t.Fatalf("the refusals lost the renderer: %v", err)
	}
}

func TestTransferFromHostWritesTheRowsIntoTheBacking(t *testing.T) {
	for _, tc := range rowCases() {
		t.Run(tc.name, func(t *testing.T) {
			total := uint64(len(tc.offsets)) * tc.rowBytes
			c, _, _, views := startRowClient(t, "serve+copy", tc.res.ResID, childFromLenEnv+"="+strconv.FormatUint(total, 10))
			view := views[tc.res.ResID]
			before := bytes.Clone(view)

			// The expected backing: every byte as it was, and the box rows from the reply.
			want := bytes.Clone(view)
			reply := childPattern(int(total))
			for i, off := range tc.offsets {
				copy(want[off:off+tc.rowBytes], reply[uint64(i)*tc.rowBytes:])
			}

			tr := tc.tr
			tr.CtxID, tr.ResID, tr.Direction = 1, tc.res.ResID, gpuproto.TransferFromHost
			if err := c.Transfer(context.Background(), tr); err != nil {
				t.Fatalf("Transfer: %v", err)
			}
			if !bytes.Equal(view, want) {
				t.Fatal("the backing is not the old bytes with the box rows replaced by the reply")
			}
			if total > 0 && bytes.Equal(view, before) {
				t.Fatal("the transfer changed nothing")
			}
		})
	}
}

func TestTransferFromHostReplyOfAnotherLengthLosesTheRenderer(t *testing.T) {
	const rows = 160 // four rows of 40 bytes in rgbaRes
	for _, tc := range []struct {
		name     string
		replyLen int
		wantText string
	}{
		{"one byte short", rows - 1, "reply data length"},
		{"one byte long", rows + 1, "reply data length"},
		{"empty", 0, "reply data length"},
		{"1 MiB", 1 << 20, "reply data length"},
		{"above 64 MiB", 64<<20 + 1, "exceeds max"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, sink, _, views := startRowClient(t, "serve+copy", rgbaRes.ResID, childFromLenEnv+"="+strconv.Itoa(tc.replyLen))
			view := views[rgbaRes.ResID]
			saved := bytes.Clone(view)

			err := c.Transfer(context.Background(), gpuproto.Transfer{
				CtxID: 1, ResID: rgbaRes.ResID, Direction: gpuproto.TransferFromHost, Offset: 788, Box: gpuproto.Box{X: 5, Y: 3, W: 10, H: 4, D: 1},
			})
			if !errors.Is(err, gpuproto.ErrRendererLost) || !strings.Contains(err.Error(), tc.wantText) {
				t.Fatalf("Transfer = %v, want a loss with %q", err, tc.wantText)
			}
			if lost := sink.waitLost(t); !errors.Is(lost, gpuproto.ErrRendererLost) {
				t.Fatalf("RendererLost(%v)", lost)
			}
			if !bytes.Equal(view, saved) {
				t.Fatal("a reply of another length changed the backing")
			}
			assertExited(t, c)
		})
	}
}

// waitLogLine waits until the child has logged line.
func waitLogLine(t *testing.T, path, line string) {
	t.Helper()
	deadline := time.Now().Add(testWait)
	for time.Now().Before(deadline) {
		if slices.Contains(readChildLog(t, path), line) {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("the child did not log %q: %q", line, readChildLog(t, path))
}

func TestCreateResourceRefusesALayoutThatDoesNotFit(t *testing.T) {
	const size = 0x4000 * 61
	res := gpuproto.ResourceCreate{CtxID: 1, ResID: 2, Format: 1, Width: 50, Height: 32, Depth: 1, ArraySize: 1, Size: size}
	volume := gpuproto.ResourceCreate{CtxID: 1, ResID: 2, Format: 1, Width: 50, Height: 8, Depth: 2, ArraySize: 1, Size: size}
	for _, tc := range []struct {
		name   string
		res    gpuproto.ResourceCreate
		layout string // stride, layer stride, bytes of a block, block width, block height
	}{
		{"zero bytes of a block", res, "256,8192,0,1,1"},
		{"zero block width", res, "256,8192,4,0,1"},
		{"zero block height", res, "256,8192,4,1,0"},
		{"zero stride", res, "0,8192,4,1,1"},
		{"stride below a full row", res, "199,8192,4,1,1"},
		{"rows above the backing", res, "40000,8192,4,1,1"},
		{"layer stride below a layer", volume, "256,1000,4,1,1"},
		{"numbers of 2^32-1", res, "4294967295,4294967295,4294967295,4294967295,4294967295"},
		{"stride of 2^32-1", res, "4294967295,0,4,1,1"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, _, logPath := startCopyClient(t, "serve+copy", Options{}, childLayoutEnv+"="+tc.layout)
			ctx := context.Background()
			blob, err := c.CreateResource(ctx, tc.res)
			wantStatus(t, err, gpuproto.OpResCreate, gpuproto.StatusInvalid)
			if blob.Shm != nil {
				t.Fatal("CreateResource returned a section for a layout that does not fit")
			}
			if got := countViews(t, size); got != 0 {
				t.Fatalf("views after the refusal = %d, want 0", got)
			}
			// The client gives the resource back to the renderer, and keeps the connection.
			waitLogLine(t, logPath, fmt.Sprintf("RES_UNREF res=%d", tc.res.ResID))
			if err := c.CreateContext(ctx, 2, gpuproto.CapsetVirgl2, ""); err != nil {
				t.Fatalf("the refusal lost the renderer: %v", err)
			}
			// No transfer reaches a resource that has no layout.
			for _, dir := range []uint32{gpuproto.TransferToHost, gpuproto.TransferFromHost} {
				err := c.Transfer(ctx, gpuproto.Transfer{CtxID: 1, ResID: tc.res.ResID, Direction: dir, Box: gpuproto.Box{W: 1, H: 1, D: 1}})
				wantStatus(t, err, gpuproto.OpTransfer, gpuproto.StatusInvalid)
			}
			if got := transferLines(readChildLog(t, logPath)); len(got) != 0 {
				t.Fatalf("the child got transfers %q, want none", got)
			}
		})
	}

	t.Run("reply without a layout", func(t *testing.T) {
		c, sink, _ := startCopyClient(t, "serve+copy", Options{}, childLayoutEnv+"=none")
		blob, err := c.CreateResource(context.Background(), res)
		if !errors.Is(err, gpuproto.ErrRendererLost) || blob.Shm != nil {
			t.Fatalf("CreateResource = %+v, %v, want a loss", blob, err)
		}
		sink.waitLost(t)
		if got := countViews(t, size); got != 0 {
			t.Fatalf("views after the loss = %d, want 0", got)
		}
	})

	// The tightest layout that fits is accepted. Its last row ends inside the
	// backing. 31 rows of 522 bytes and one row of 200 bytes make 16382 of 16384.
	t.Run("tightest layout", func(t *testing.T) {
		c, _, logPath := startCopyClient(t, "serve+copy", Options{}, childLayoutEnv+"=522,0,4,1,1")
		small := res
		small.Size = 8192
		view := testResourceOf(t, c, small)
		fillView(view)
		err := c.Transfer(context.Background(), gpuproto.Transfer{
			CtxID: 1, ResID: small.ResID, Direction: gpuproto.TransferToHost, Box: gpuproto.Box{W: 50, H: 32, D: 1},
		})
		if err != nil {
			t.Fatalf("Transfer: %v", err)
		}
		offsets := make([]uint64, 32)
		for i := range offsets {
			offsets[i] = uint64(i) * 522
		}
		want := childTransferLine(gpuproto.TransferRequest{
			ResID: small.ResID, Direction: gpuproto.TransferToHost, BoxW: 50, BoxH: 32, BoxD: 1,
		}, gatherRows(view, 200, offsets))
		if got := transferLines(readChildLog(t, logPath)); !slices.Equal(got, []string{want}) {
			t.Fatalf("child transfers = %q, want %q", got, want)
		}
	})
}

func TestBackingsAreReleasedOnEveryPath(t *testing.T) {
	ctx := context.Background()
	t.Run("unref", func(t *testing.T) {
		const size = 0x4000 * 51
		c, _, _ := startCopyClient(t, "serve+copy", Options{})
		testResource(t, c, 2, size)
		if got := countViews(t, size); got != 2 {
			t.Fatalf("views = %d, want 2: the client view and the test view", got)
		}
		if err := c.UnrefResource(1, 2); err != nil {
			t.Fatalf("UnrefResource: %v", err)
		}
		if got := countViews(t, size); got != 1 {
			t.Fatalf("views after UnrefResource = %d, want 1: the test view", got)
		}
		wantStatus(t, c.Transfer(ctx, gpuproto.Transfer{CtxID: 1, ResID: 2, Direction: gpuproto.TransferToHost, Box: gpuproto.Box{W: 1, H: 1, D: 1}}), gpuproto.OpTransfer, gpuproto.StatusInvalid)
	})
	t.Run("close", func(t *testing.T) {
		const size = 0x4000 * 53
		c, _, _ := startCopyClient(t, "serve+copy", Options{})
		for id := uint32(2); id < 5; id++ {
			testResource(t, c, id, size)
		}
		if got := countViews(t, size); got != 6 {
			t.Fatalf("views = %d, want 6: three client views and three test views", got)
		}
		closeWithin(t, c, 10*time.Second)
		if got := countViews(t, size); got != 3 {
			t.Fatalf("views after Close = %d, want 3: the test views", got)
		}
		blob, err := c.CreateResource(ctx, gpuproto.ResourceCreate{CtxID: 1, ResID: 9, Size: size})
		if !errors.Is(err, gpuproto.ErrRendererLost) || blob.Shm != nil {
			t.Fatalf("CreateResource after Close = %+v, %v, want ErrRendererLost", blob, err)
		}
		if got := countViews(t, size); got != 3 {
			t.Fatalf("views after the refused CreateResource = %d, want 3", got)
		}
	})
	t.Run("loss of the renderer", func(t *testing.T) {
		const size = 0x4000 * 55
		c, _, _ := startCopyClient(t, "exit-on-transfer+copy", Options{})
		testResource(t, c, 2, size)
		err := c.Transfer(ctx, gpuproto.Transfer{CtxID: 1, ResID: 2, Direction: gpuproto.TransferToHost, Box: gpuproto.Box{W: 1, H: 1, D: 1}})
		if !errors.Is(err, gpuproto.ErrRendererLost) {
			t.Fatalf("Transfer = %v, want ErrRendererLost", err)
		}
		if got := countViews(t, size); got != 1 {
			t.Fatalf("views after the loss = %d, want 1: the test view", got)
		}
	})
	t.Run("a call that the caller abandons", func(t *testing.T) {
		const size = 0x4000 * 57
		c, _ := startTestClient(t, "silent+copy", Options{RequestTimeout: testWait})
		cctx, cancel := context.WithTimeout(ctx, 300*time.Millisecond)
		defer cancel()
		blob, err := c.CreateResource(cctx, gpuproto.ResourceCreate{CtxID: 1, ResID: 2, Size: size})
		if !errors.Is(err, context.DeadlineExceeded) || blob.Shm != nil {
			t.Fatalf("CreateResource = %+v, %v, want the deadline error", blob, err)
		}
		if got := countViews(t, size); got != 0 {
			t.Fatalf("views after the abandoned call = %d, want 0", got)
		}
	})
}

// waitCount polls n until it reaches want, and fails the test when it does not
// within testWait.
func waitCount(t *testing.T, n *atomic.Int64, want int64, what string) {
	t.Helper()
	deadline := time.Now().Add(testWait)
	for n.Load() < want {
		if time.Now().After(deadline) {
			t.Fatalf("%s: %d after %s, want %d", what, n.Load(), testWait, want)
		}
		time.Sleep(time.Millisecond)
	}
}

func TestTransferRacesWithUnref(t *testing.T) {
	// Each span is large, so a copy is long enough to meet the unmap.
	const size = 0x4000 * 1279
	const span = 16 << 20
	const rounds = 6
	ctx := context.Background()
	c, _, _ := startCopyClient(t, "serve+copy", Options{})

	for round := range uint32(rounds) {
		resID := 2 + round
		testResourceOf(t, c, gpuproto.ResourceCreate{CtxID: 1, ResID: resID, Width: size, Height: 1, Depth: 1, Size: size})

		var wg sync.WaitGroup
		var succeeded, refused atomic.Int64
		errs := make(chan error, 8)
		for range 8 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for {
					err := c.Transfer(ctx, gpuproto.Transfer{CtxID: 1, ResID: resID, Direction: gpuproto.TransferToHost, Box: gpuproto.Box{W: span, H: 1, D: 1}})
					if err == nil {
						succeeded.Add(1)
						continue
					}
					var se *gpuproto.StatusError
					if !errors.As(err, &se) || se.Status != gpuproto.StatusInvalid {
						errs <- err
						return
					}
					refused.Add(1)
					return
				}
			}()
		}
		// Unref only after copies ran, so that the unmap meets running transfers.
		waitCount(t, &succeeded, 2, "transfers that succeeded before the unref")
		if err := c.UnrefResource(1, resID); err != nil {
			t.Fatalf("UnrefResource: %v", err)
		}
		wg.Wait()
		close(errs)
		for err := range errs {
			t.Fatalf("Transfer: %v", err)
		}
		if refused.Load() < 1 {
			t.Fatalf("round %d: %d transfers refused after the unref, want at least 1", round, refused.Load())
		}
		// Only the test views remain: one for each round so far.
		if got := countViews(t, size); got != int(round)+1 {
			t.Fatalf("views after round %d = %d, want %d: the test views", round, got, round+1)
		}
	}
}

var procGetHandleInformation = windows.NewLazySystemDLL("kernel32.dll").NewProc("GetHandleInformation")

// handleFlags returns the HANDLE_FLAG_* bits of h.
func handleFlags(h windows.Handle) (uint32, error) {
	var flags uint32
	ok, _, err := procGetHandleInformation.Call(uintptr(h), uintptr(unsafe.Pointer(&flags)))
	if ok == 0 {
		return 0, err
	}
	return flags, nil
}

func TestBackingReleaseWaitsForReadersAndWriters(t *testing.T) {
	const size = 0x4000 * 2001
	const span = 16 << 20
	rows := gpuproto.Rows{RowBytes: span, PerLayer: 1, Layers: 1}
	for round := range 20 {
		handle, b, err := newBacking(size)
		if err != nil {
			t.Fatalf("newBacking: %v", err)
		}
		_ = handle.Close()

		var wg sync.WaitGroup
		var reads, writes, refused atomic.Int64
		for range 2 {
			wg.Add(2)
			go func() {
				defer wg.Done()
				for {
					if _, ok := b.readRows(rows); !ok {
						refused.Add(1)
						return
					}
					reads.Add(1)
				}
			}()
			go func() {
				defer wg.Done()
				data := make([]byte, span)
				for {
					if !b.writeRows(rows, data) {
						refused.Add(1)
						return
					}
					writes.Add(1)
				}
			}()
		}
		// Release only after a read and a write finished, so that the unmap
		// meets loops that run.
		waitCount(t, &reads, 1, "reads before the release")
		waitCount(t, &writes, 1, "writes before the release")
		b.release()
		wg.Wait()
		if refused.Load() != 4 {
			t.Fatalf("round %d: %d loops saw the release, want 4", round, refused.Load())
		}
		if got := countViews(t, size); got != 0 {
			t.Fatalf("round %d: views after release = %d, want 0", round, got)
		}
	}
}

func TestBackingRefusesRowsOutsideTheView(t *testing.T) {
	const size = 2 * gpuproto.HostBlobAlign
	handle, b, err := newBacking(size)
	if err != nil {
		t.Fatalf("newBacking: %v", err)
	}
	defer handle.Close()
	defer b.release()
	fillView(b.view)

	for _, tc := range []struct {
		name string
		rows gpuproto.Rows
		ok   bool
	}{
		{"whole view", gpuproto.Rows{RowBytes: size, PerLayer: 1, Layers: 1}, true},
		{"last byte", gpuproto.Rows{First: size - 1, RowBytes: 1, PerLayer: 1, Layers: 1}, true},
		{"no rows", gpuproto.Rows{}, true},
		{"rows in two layers", gpuproto.Rows{First: 10, Stride: 100, LayerStride: 1000, RowBytes: 50, PerLayer: 3, Layers: 2}, true},
		{"rows that end at the end", gpuproto.Rows{First: size - 250, Stride: 100, RowBytes: 50, PerLayer: 3, Layers: 1}, true},
		{"one byte past the end", gpuproto.Rows{First: size - 1, RowBytes: 2, PerLayer: 1, Layers: 1}, false},
		{"last row past the end", gpuproto.Rows{First: size - 249, Stride: 100, RowBytes: 50, PerLayer: 3, Layers: 1}, false},
		{"last layer past the end", gpuproto.Rows{First: 0, Stride: 100, LayerStride: size, RowBytes: 50, PerLayer: 1, Layers: 2}, false},
		{"first row of 2^64-1", gpuproto.Rows{First: ^uint64(0), RowBytes: 1, PerLayer: 1, Layers: 1}, false},
		{"stride that overflows", gpuproto.Rows{Stride: ^uint64(0), RowBytes: 1, PerLayer: 2, Layers: 1}, false},
		{"layer stride that overflows", gpuproto.Rows{LayerStride: ^uint64(0), RowBytes: 1, PerLayer: 1, Layers: 2}, false},
		{"row count that overflows", gpuproto.Rows{RowBytes: 1, PerLayer: 1 << 63, Layers: 4}, false},
		{"bytes above 64 MiB", gpuproto.Rows{RowBytes: gpuproto.MaxTransferBytes + 1, PerLayer: 1, Layers: 1}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			data, ok := b.readRows(tc.rows)
			if ok != tc.ok {
				t.Fatalf("readRows ok = %v, want %v", ok, tc.ok)
			}
			if ok && uint64(len(data)) != tc.rows.Total() {
				t.Fatalf("readRows gave %d bytes, want %d", len(data), tc.rows.Total())
			}
			// The write has data of the right length only when the total is small.
			if tc.rows.Total() <= gpuproto.MaxTransferBytes && tc.rows.Count() < 1<<32 {
				if got := b.writeRows(tc.rows, make([]byte, tc.rows.Total())); got != tc.ok {
					t.Fatalf("writeRows ok = %v, want %v", got, tc.ok)
				}
			}
		})
	}

	// Data of another length writes nothing.
	rows := gpuproto.Rows{First: 8, RowBytes: 4, PerLayer: 1, Layers: 1}
	before := bytes.Clone(b.view)
	if b.writeRows(rows, make([]byte, 3)) || b.writeRows(rows, make([]byte, 5)) || !bytes.Equal(before, b.view) {
		t.Error("writeRows with data of another length changed the view")
	}
	b.release()
	b.release()
	if _, ok := b.readRows(gpuproto.Rows{RowBytes: 1, PerLayer: 1, Layers: 1}); ok {
		t.Error("readRows after release succeeded")
	}
	if b.writeRows(gpuproto.Rows{RowBytes: 1, PerLayer: 1, Layers: 1}, []byte{1}) {
		t.Error("writeRows after release succeeded")
	}
}

// waitUntil polls cond until it holds. It fails the test after testWait.
func waitUntil(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(testWait)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("%s: not reached after %s", what, testWait)
		}
		time.Sleep(time.Millisecond)
	}
}

func TestByteSemBoundsTheBytesInFlight(t *testing.T) {
	const limit = 128 << 20
	s := newByteSem(limit)
	sizes := []uint64{1 << 20, 17 << 20, 64 << 20, 5 << 20, 64 << 20, 33 << 20}
	var held, peak atomic.Int64
	var wg sync.WaitGroup
	for i := range 60 {
		n := sizes[i%len(sizes)]
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := s.acquire(context.Background(), nil, n); err != nil {
				t.Errorf("acquire(%d): %v", n, err)
				return
			}
			// The test counts the bytes itself, apart from the counter of the semaphore.
			cur := held.Add(int64(n))
			for old := peak.Load(); cur > old && !peak.CompareAndSwap(old, cur); old = peak.Load() {
			}
			if cur > limit {
				t.Errorf("%d bytes held, above the limit of %d", cur, limit)
			}
			time.Sleep(time.Millisecond)
			held.Add(-int64(n))
			s.release(n)
		}()
	}
	wg.Wait()
	if s.used() != 0 || s.waiting() != 0 {
		t.Fatalf("used = %d, waiting = %d after every caller finished, want 0 and 0", s.used(), s.waiting())
	}
	if peak.Load() < 64<<20 || s.peak() > limit {
		t.Fatalf("peak counted by the test = %d, peak of the semaphore = %d, want 64 MiB to %d", peak.Load(), s.peak(), limit)
	}
}

func TestByteSemRefusesMoreThanTheLimit(t *testing.T) {
	s := newByteSem(100)
	if err := s.acquire(context.Background(), nil, 101); !errors.Is(err, errByteSemSize) {
		t.Fatalf("acquire(101) = %v, want errByteSemSize", err)
	}
	if err := s.acquire(context.Background(), nil, 100); err != nil {
		t.Fatalf("acquire(100): %v", err)
	}
	// A request for no bytes never waits.
	done := make(chan error, 1)
	go func() { done <- s.acquire(context.Background(), nil, 0) }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("acquire(0) = %v, want nil", err)
		}
	case <-time.After(testWait):
		t.Fatal("acquire(0) waited on a full semaphore")
	}
	s.release(100)
	if s.used() != 0 {
		t.Fatalf("used = %d, want 0", s.used())
	}
}

func TestByteSemWaitEndsWithTheContextAndTheLoss(t *testing.T) {
	s := newByteSem(100)
	if err := s.acquire(context.Background(), nil, 100); err != nil {
		t.Fatalf("acquire: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	lost := make(chan struct{})
	byContext := make(chan error, 1)
	byLoss := make(chan error, 1)
	go func() { byContext <- s.acquire(ctx, nil, 50) }()
	go func() { byLoss <- s.acquire(context.Background(), lost, 50) }()
	waitUntil(t, "two waiters", func() bool { return s.waiting() == 2 })
	cancel()
	if err := <-byContext; !errors.Is(err, context.Canceled) {
		t.Fatalf("acquire with a canceled context = %v, want context.Canceled", err)
	}
	close(lost)
	if err := <-byLoss; !errors.Is(err, errByteSemClosed) {
		t.Fatalf("acquire after the loss = %v, want errByteSemClosed", err)
	}
	if s.waiting() != 0 {
		t.Fatalf("waiting = %d after both waiters left, want 0", s.waiting())
	}
	// The waiters that left took no bytes.
	s.release(100)
	if err := s.acquire(context.Background(), nil, 100); err != nil {
		t.Fatalf("acquire after the waiters left: %v", err)
	}
	s.release(100)

	// A cancel that meets a release must not lose bytes, whoever wins.
	for round := range 300 {
		if err := s.acquire(context.Background(), nil, 100); err != nil {
			t.Fatalf("round %d: acquire: %v", round, err)
		}
		cctx, ccancel := context.WithCancel(context.Background())
		got := make(chan error, 1)
		go func() { got <- s.acquire(cctx, nil, 60) }()
		waitUntil(t, "one waiter", func() bool { return s.waiting() == 1 })
		go ccancel()
		s.release(100)
		if err := <-got; err == nil {
			s.release(60)
		}
		if s.used() != 0 || s.waiting() != 0 {
			t.Fatalf("round %d: used = %d, waiting = %d, want 0 and 0", round, s.used(), s.waiting())
		}
	}
}

func TestByteSemServesWaitersInOrder(t *testing.T) {
	s := newByteSem(100)
	if err := s.acquire(context.Background(), nil, 90); err != nil {
		t.Fatalf("acquire: %v", err)
	}
	var mu sync.Mutex
	var order []string
	var wg sync.WaitGroup
	wait := func(name string, n uint64) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := s.acquire(context.Background(), nil, n); err != nil {
				t.Errorf("acquire %s: %v", name, err)
				return
			}
			mu.Lock()
			order = append(order, name)
			mu.Unlock()
			s.release(n)
		}()
	}
	wait("large", 50)
	waitUntil(t, "one waiter", func() bool { return s.waiting() == 1 })
	// Ten bytes are free, so a small request could pass the large one.
	wait("small", 5)
	waitUntil(t, "two waiters", func() bool { return s.waiting() == 2 })
	time.Sleep(20 * time.Millisecond)
	mu.Lock()
	early := len(order)
	mu.Unlock()
	if early != 0 {
		t.Fatalf("%v got bytes while the large request waited", order)
	}
	s.release(90)
	wg.Wait()
	// Both get their bytes once the held bytes return. Their goroutines run in
	// any order, so the test does not compare the order of the two.
	slices.Sort(order)
	if !slices.Equal(order, []string{"large", "small"}) {
		t.Fatalf("callers served = %v, want large and small", order)
	}
	if s.used() != 0 {
		t.Fatalf("used = %d, want 0", s.used())
	}
}

// heapGrowth returns the growth of the live heap since the base reading.
func heapGrowth(base uint64) int64 {
	var m runtime.MemStats
	runtime.ReadMemStats(&m)
	return int64(m.HeapAlloc) - int64(base)
}

func heapBase() uint64 {
	runtime.GC()
	var m runtime.MemStats
	runtime.ReadMemStats(&m)
	return m.HeapAlloc
}

func TestTransferToHostBytesInFlightAreBounded(t *testing.T) {
	const callers = 8
	whole := gpuproto.Box{W: 4096, H: 4096, D: 1} // the rows are 64 MiB
	// The child holds the first transfer, so the callers pile up.
	c, _, _ := startCopyClient(t, "serve+copy", Options{}, childStallEnv+"=600")
	testResourceOf(t, c, bigRes)

	base := heapBase()
	var wg sync.WaitGroup
	errs := make(chan error, callers)
	for range callers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			errs <- c.Transfer(context.Background(), gpuproto.Transfer{
				CtxID: 1, ResID: bigRes.ResID, Direction: gpuproto.TransferToHost, Box: whole,
			})
		}()
	}
	// While the child holds the first transfer, each caller either holds a copy
	// of 64 MiB or waits for the semaphore. Without the bound, 8 copies exist.
	time.Sleep(400 * time.Millisecond)
	if growth := heapGrowth(base); growth > 3*gpuproto.MaxTransferBytes {
		t.Fatalf("the heap grew by %d MiB while %d transfers of 64 MiB waited, want at most %d MiB", growth>>20, callers, 3*gpuproto.MaxTransferBytes>>20)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatalf("Transfer: %v", err)
		}
	}
	if peak := c.copySem.peak(); peak < gpuproto.MaxTransferBytes || peak > maxCopyInFlight {
		t.Fatalf("peak bytes in flight = %d, want %d to %d", peak, uint64(gpuproto.MaxTransferBytes), uint64(maxCopyInFlight))
	}
	if c.copySem.used() != 0 {
		t.Fatalf("bytes in flight after every transfer = %d, want 0", c.copySem.used())
	}
}

func TestTransferFromHostBytesInFlightAreBounded(t *testing.T) {
	const callers = 6
	whole := gpuproto.Box{W: 4096, H: 4096, D: 1}
	c, _, _ := startCopyClient(t, "serve+copy", Options{}, childStallEnv+"=300", childFromLenEnv+"="+strconv.Itoa(64<<20))
	view := testResourceOf(t, c, bigRes)

	base := heapBase()
	var wg sync.WaitGroup
	errs := make(chan error, callers)
	for range callers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			errs <- c.Transfer(context.Background(), gpuproto.Transfer{
				CtxID: 1, ResID: bigRes.ResID, Direction: gpuproto.TransferFromHost, Box: whole,
			})
		}()
	}
	// The reader takes one reply frame at a time, so this guard does not see an
	// early release of the semaphore. It catches reply buffers that pile up.
	time.Sleep(200 * time.Millisecond)
	if growth := heapGrowth(base); growth > 3*gpuproto.MaxTransferBytes {
		t.Fatalf("the heap grew by %d MiB while %d transfers of 64 MiB waited, want at most %d MiB", growth>>20, callers, 3*gpuproto.MaxTransferBytes>>20)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatalf("Transfer: %v", err)
		}
	}
	if !bytes.Equal(view[:1<<20], childPattern(64 << 20)[:1<<20]) {
		t.Fatal("the backing does not hold the reply")
	}
	if peak := c.copySem.peak(); peak < gpuproto.MaxTransferBytes || peak > maxCopyInFlight {
		t.Fatalf("peak bytes in flight = %d, want %d to %d", peak, uint64(gpuproto.MaxTransferBytes), uint64(maxCopyInFlight))
	}
	if c.copySem.used() != 0 {
		t.Fatalf("bytes in flight after every transfer = %d, want 0", c.copySem.used())
	}
}

func TestTransferWaitForBytesEndsWithTheContextAndTheLoss(t *testing.T) {
	whole := gpuproto.Box{W: 4096, H: 4096, D: 1}
	c, _, _ := startCopyClient(t, "serve+copy", Options{}, childStallEnv+"=1500")
	testResourceOf(t, c, bigRes)
	transfer := func(ctx context.Context) error {
		return c.Transfer(ctx, gpuproto.Transfer{CtxID: 1, ResID: bigRes.ResID, Direction: gpuproto.TransferToHost, Box: whole})
	}

	// Two transfers take all the bytes. The child holds them.
	var wg sync.WaitGroup
	for range 2 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_ = transfer(context.Background())
		}()
	}
	waitUntil(t, "two transfers that hold all bytes", func() bool { return c.copySem.used() == maxCopyInFlight })
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	if err := transfer(ctx); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("Transfer that waits for bytes = %v, want the deadline error", err)
	}
	lossDone := make(chan error, 1)
	go func() { lossDone <- transfer(context.Background()) }()
	waitUntil(t, "one waiter for bytes", func() bool { return c.copySem.waiting() == 1 })
	closeWithin(t, c, 10*time.Second)
	if err := <-lossDone; !errors.Is(err, gpuproto.ErrRendererLost) {
		t.Fatalf("Transfer that waits for bytes during the loss = %v, want ErrRendererLost", err)
	}
	wg.Wait()
	if c.copySem.used() != 0 {
		t.Fatalf("bytes in flight after the loss = %d, want 0", c.copySem.used())
	}
}

func TestGoneReportsTheLossBeforeAnInvalidResource(t *testing.T) {
	c, _, _ := startCopyClient(t, "serve+copy", Options{})
	err := c.gone()
	wantStatus(t, err, gpuproto.OpTransfer, gpuproto.StatusInvalid)
	if errors.Is(err, gpuproto.ErrRendererLost) {
		t.Fatalf("gone() = %v before the loss, want only the status", err)
	}
	closeWithin(t, c, 10*time.Second)
	if err := c.gone(); !errors.Is(err, gpuproto.ErrRendererLost) {
		t.Fatalf("gone() after the loss = %v, want ErrRendererLost", err)
	}
}

func TestTransfersDuringCloseReportTheLoss(t *testing.T) {
	const size = 0x4000 * 1279
	const span = 16 << 20
	for round := range 4 {
		c, _, _ := startCopyClient(t, "serve+copy", Options{})
		testResourceOf(t, c, gpuproto.ResourceCreate{CtxID: 1, ResID: 2, Width: size, Height: 1, Depth: 1, Size: size})
		var wg sync.WaitGroup
		var succeeded atomic.Int64
		errs := make(chan error, 8)
		for range 8 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for {
					err := c.Transfer(context.Background(), gpuproto.Transfer{CtxID: 1, ResID: 2, Direction: gpuproto.TransferToHost, Box: gpuproto.Box{W: span, H: 1, D: 1}})
					if err != nil {
						errs <- err
						return
					}
					succeeded.Add(1)
				}
			}()
		}
		waitCount(t, &succeeded, 2, "transfers that succeeded before the close")
		closeWithin(t, c, 10*time.Second)
		wg.Wait()
		close(errs)
		for err := range errs {
			// The resource was never unreferenced, so every refusal is the loss.
			if !errors.Is(err, gpuproto.ErrRendererLost) {
				t.Fatalf("round %d: Transfer = %v, want ErrRendererLost", round, err)
			}
		}
	}
}
