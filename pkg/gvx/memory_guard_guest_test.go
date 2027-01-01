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

package gvx

import (
	"context"
	"errors"
	"io"
	"testing"
	"time"

	"z.gfire.dev/gvx/internal/testimage"
)

// TestMemoryGuardJudgesEachSandboxByItsOwnLimit runs two sandboxes in one
// process. Each guest touches 160 MiB. Only the sandbox with the lower limit
// ends, while the guard of the other one skips its scans.
func TestMemoryGuardJudgesEachSandboxByItsOwnLimit(t *testing.T) {
	requireCheckpointGuestBackend(t)
	layer, err := testimage.Tar(testimage.File{Name: "bin/memprobe", Data: buildGuestMemoryTouchProbeELF(t), Mode: 0o755})
	if err != nil {
		t.Fatalf("testimage.Tar: %v", err)
	}
	type result struct {
		code int
		err  error
	}
	start := func(limit int64) (*notifyBuffer, io.Closer, <-chan result) {
		stdinR, stdinW := io.Pipe()
		t.Cleanup(func() { _ = stdinW.Close() })
		stdout := newNotifyBuffer()
		cfg := newCheckpointTestConfig(t, t.TempDir())
		cfg.OCILayerTars = [][]byte{layer}
		cfg.Argv = []string{"/bin/memprobe", "160"}
		cfg.Resources.MemoryBytes = limit
		cfg.Stdin = stdinR
		cfg.Stdout = stdout
		sb, err := New(context.Background(), cfg)
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		t.Cleanup(func() { _ = sb.Close() })
		done := make(chan result, 1)
		go func() {
			code, err := sb.Run(context.Background())
			done <- result{code, err}
		}()
		return stdout, stdinW, done
	}
	wait := func(name string, done <-chan result) result {
		t.Helper()
		select {
		case r := <-done:
			return r
		case <-time.After(30 * time.Second):
			t.Fatalf("the sandbox %s its limit did not end", name)
			return result{}
		}
	}

	stdout, stdin, below := start(1 << 30)
	stdout.waitForSubstring(t, "ready\n", 30*time.Second)
	_, _, above := start(96 << 20)
	if r := wait("above", above); r.code != 137 || !errors.Is(r.err, ErrMemoryLimit) {
		t.Errorf("Run above the limit = (%d, %v), want (137, ErrMemoryLimit)", r.code, r.err)
	}
	_ = stdin.Close()
	if r := wait("below", below); r.code != 0 || r.err != nil {
		t.Errorf("Run below the limit = (%d, %v), want (0, nil)", r.code, r.err)
	}
}
