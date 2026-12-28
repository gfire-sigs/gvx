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
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"sync"
	"testing"
)

// TestViewerCtrlLiveInterop runs the isolated cmd/gvx-viewer/ctrl client against
// real control.Server listeners over Unix sockets to catch any wire-format,
// token-file, capability, or error-code drift without coupling the two modules.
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

	// Keep the Unix socket path under macOS's 104-byte sockaddr_un limit.
	var dir string
	if runtime.GOOS == "windows" {
		dir = t.TempDir()
	} else {
		dir, err = os.MkdirTemp("/tmp", "gvx-vi-*")
		if err != nil {
			t.Fatalf("MkdirTemp: %v", err)
		}
		t.Cleanup(func() { _ = os.RemoveAll(dir) })
	}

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

	cmd := exec.Command(goBin, "test", "-count=1", "-v", "-run", "^TestLiveControlInterop$", "./ctrl")
	cmd.Dir = viewerDir
	cmd.Env = append(
		os.Environ(),
		"GOWORK=off",
		"GVX_TEST_CONTROL_SOCKET=unix://"+touchSock,
		"GVX_TEST_CONTROL_NOCAPS_SOCKET="+nocapSock,
		"GVX_TEST_CONTROL_NOAUTH_SOCKET="+noauthSock,
	)
	out, err := cmd.CombinedOutput()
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
