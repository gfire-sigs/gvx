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

package control

import (
	"archive/tar"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// TestViewerCtrlLiveInterop runs the viewer client against real control.Server
// listeners over Unix sockets without adding a dependency between the modules.
func TestViewerCtrlLiveInterop(t *testing.T) {
	if runtime.GOOS == "android" {
		t.Skip("requires a host Go toolchain")
	}
	viewerDir := filepath.Join("..", "..", "..", "cmd", "gvx-viewer")
	if _, err := os.Stat(filepath.Join(viewerDir, "go.mod")); errors.Is(err, os.ErrNotExist) {
		t.Skip("cmd/gvx-viewer module is not present beside pkg/gvx/control")
	}
	goBin, err := exec.LookPath("go")
	if err != nil {
		t.Fatalf("locate go binary: %v", err)
	}

	// Keep the directory prefix short for Unix socket address limits.
	base := "/tmp"
	if runtime.GOOS == "windows" {
		base = os.TempDir()
	}
	dir, err := os.MkdirTemp(base, "gvx-vi-*")
	if err != nil {
		t.Fatalf("MkdirTemp: %v", err)
	}
	t.Cleanup(func() {
		if err := os.RemoveAll(dir); err != nil {
			t.Errorf("remove socket directory: %v", err)
		}
	})

	var mu sync.Mutex
	var got [][]TouchContact
	touchHandler := &testHandler{
		streamHandler: func(_ context.Context, stream *Stream, req RequestEnvelope, fds []int) error {
			closeFDs(fds)
			if req.Method != MethodInputTouch {
				return NewErrorf(CodeInvalidArgument, "unexpected method %q", req.Method)
			}
			var params InputTouchRequest
			if err := json.Unmarshal(req.Params, &params); err != nil {
				return NewErrorf(CodeInvalidArgument, "decode touch params: %v", err)
			}
			mu.Lock()
			call := len(got)
			got = append(got, slices.Clone(params.Contacts))
			mu.Unlock()
			switch call {
			case 0, 1:
				return stream.Reply(nil)
			case 2:
				return &ProtoError{Code: CodeBusy, Message: "the guest has not opened the touch screen", Retryable: true}
			case 3:
				return &ProtoError{Code: CodeLimitExceeded, Message: "rate limit exceeded", Retryable: true}
			case 4:
				return NewError(CodeInvalidArgument, "invalid touch frame")
			default:
				return NewError(CodeInternal, "unexpected extra touch request")
			}
		},
	}

	touchSock := filepath.Join(dir, "t.sock")
	startTestServer(t, touchSock, ListenOptions{TokenFile: touchSock + ".token"}, ServerConfig{
		SandboxID:    "sbx-viewer-interop",
		Capabilities: []string{CapInputTouch},
		Handler:      touchHandler,
	})

	nocapSock := filepath.Join(dir, "n.sock")
	startTestServer(t, nocapSock, ListenOptions{TokenFile: nocapSock + ".token"}, ServerConfig{
		SandboxID:    "sbx-viewer-nocap",
		Capabilities: []string{CapPing},
		Handler:      &testHandler{},
	})

	noauthSock := filepath.Join(dir, "a.sock")
	startTestServer(t, noauthSock, ListenOptions{TokenFile: filepath.Join(dir, "secret.token")}, ServerConfig{
		SandboxID:    "sbx-viewer-noauth",
		Capabilities: []string{CapInputTouch},
		Handler:      &testHandler{},
	})

	commandSock := filepath.Join(dir, "c.sock")
	startTestServer(t, commandSock, ListenOptions{TokenFile: commandSock + ".token"}, ServerConfig{
		SandboxID:    "sbx-viewer-commands",
		Capabilities: []string{CapExec, CapFSImport, CapPause},
		Handler:      viewerCommandHandler(),
	})

	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, goBin, "test", "-count=1", "-timeout=45s", "-v",
		"-run", "^TestLiveControlInterop$", "./ctrl", "-args", "-interop-dir", dir)
	cmd.Dir = viewerDir
	cmd.Env = append(os.Environ(), "GOWORK=off")
	cmd.WaitDelay = 5 * time.Second
	out, err := cmd.CombinedOutput()
	if ctx.Err() != nil {
		t.Fatalf("cmd/gvx-viewer/ctrl live interop test timed out: %v\n%s", ctx.Err(), out)
	}
	if err != nil {
		t.Fatalf("cmd/gvx-viewer/ctrl live interop test failed: %v\n%s", err, out)
	}

	want := [][]TouchContact{
		{},
		{{ID: 0, X: 0, Y: 0}, {ID: 1, X: TouchMaxCoordinate, Y: TouchMaxCoordinate}},
		{{ID: 2, X: 16384, Y: 100}},
		{{ID: 3, X: 1, Y: 2}},
		{{ID: 4, X: 500, Y: 600}},
	}
	mu.Lock()
	defer mu.Unlock()
	if len(got) != len(want) {
		t.Fatalf("server received %d touch requests, want %d:\n%s", len(got), len(want), out)
	}
	for i := range want {
		if !slices.Equal(got[i], want[i]) {
			t.Errorf("request %d contacts = %+v, want %+v", i, got[i], want[i])
		}
	}
}

func viewerCommandHandler() *testHandler {
	var paused atomic.Bool
	return &testHandler{
		streamHandler: func(ctx context.Context, stream *Stream, req RequestEnvelope, fds []int) error {
			closeFDs(fds)
			switch req.Method {
			case MethodPause:
				if !paused.CompareAndSwap(false, true) {
					return NewError(CodeAlreadyPaused, "sandbox is paused")
				}
				return stream.Reply(nil)
			case MethodUnpause:
				if !paused.CompareAndSwap(true, false) {
					return NewError(CodeNotPaused, "sandbox is running")
				}
				return stream.Reply(nil)
			case MethodExecStart:
				if paused.Load() {
					return NewError(CodeAlreadyPaused, "cannot exec while sandbox is paused")
				}
				return serveViewerExec(ctx, stream, req.Params)
			case MethodFSImport:
				return serveViewerImport(ctx, stream, req.Params)
			default:
				return NewErrorf(CodeInvalidArgument, "unexpected method %q", req.Method)
			}
		},
	}
}

func serveViewerExec(ctx context.Context, stream *Stream, raw json.RawMessage) error {
	var req ExecStartRequest
	if err := json.Unmarshal(raw, &req); err != nil {
		return NewErrorf(CodeInvalidArgument, "decode exec params: %v", err)
	}
	if !slices.Equal(req.Argv, []string{"interop-exec", "two words"}) || !req.Stdin || req.TTY || req.Detach {
		return NewErrorf(CodeInvalidArgument, "unexpected exec params: %+v", req)
	}
	if err := stream.SendResponse(ExecStartResponse{PID: 42}); err != nil {
		return err
	}
	const wantStdin = "first line\nsecond line\n"
	stdin, err := io.ReadAll(io.LimitReader(stream.ChannelReader(ctx, ChannelStdin), int64(len(wantStdin)+1)))
	if err != nil {
		return NewErrorf(CodeInvalidArgument, "read exec stdin: %v", err)
	}
	if string(stdin) != wantStdin {
		return NewErrorf(CodeInvalidArgument, "exec stdin = %q, want %q", stdin, wantStdin)
	}
	if err := stream.WriteData(ctx, ChannelStdout, []byte("exec output\n"), false); err != nil {
		return err
	}
	if err := stream.WriteData(ctx, ChannelStderr, []byte("exec diagnostic\n"), false); err != nil {
		return err
	}
	if err := stream.CloseChannel(ChannelStdout); err != nil {
		return err
	}
	if err := stream.CloseChannel(ChannelStderr); err != nil {
		return err
	}
	return stream.SendFinalEvent(ctx, "exec.exit", ExecExitEvent{ExitCode: 17})
}

func serveViewerImport(ctx context.Context, stream *Stream, raw json.RawMessage) error {
	var req FSImportRequest
	if err := json.Unmarshal(raw, &req); err != nil {
		return NewErrorf(CodeInvalidArgument, "decode import params: %v", err)
	}
	if req.DestPath != "/tmp/interop" {
		return NewErrorf(CodeInvalidArgument, "unexpected import destination %q", req.DestPath)
	}

	const wantContent = "\x00viewer import\n\xff"
	r := stream.ChannelReader(ctx, ChannelGeneric)
	tr := tar.NewReader(r)
	h, err := tr.Next()
	if err != nil {
		return NewErrorf(CodeInvalidArgument, "read import header: %v", err)
	}
	if h.Name != "interop.bin" || h.Typeflag != tar.TypeReg || h.Mode != 0o644 || h.Size != int64(len(wantContent)) {
		return NewErrorf(CodeInvalidArgument, "unexpected import header: %+v", h)
	}
	content, err := io.ReadAll(tr)
	if err != nil {
		return NewErrorf(CodeInvalidArgument, "read imported file: %v", err)
	}
	if string(content) != wantContent {
		return NewErrorf(CodeInvalidArgument, "imported content = %q, want %q", content, wantContent)
	}
	if _, err := tr.Next(); !errors.Is(err, io.EOF) {
		return NewErrorf(CodeInvalidArgument, "archive did not end after one file: %v", err)
	}
	var trailing [1]byte
	if _, err := io.ReadFull(r, trailing[:]); !errors.Is(err, io.EOF) {
		return NewErrorf(CodeInvalidArgument, "import data channel did not end after the archive: %v", err)
	}
	return stream.Reply(FSImportResponse{FilesWritten: 1, BytesWritten: int64(len(content))})
}
