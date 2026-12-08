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
	"errors"
	"os"
	"path/filepath"
	"testing"

	"z.gfire.dev/gvx/pkg/sentry/fsimpl/hostfs"
	"z.gfire.dev/gvx/pkg/sentry/platform"
)

type failingClosePlatform struct {
	platform.Platform
	closeErr error
}

func (p failingClosePlatform) Close() error { return p.closeErr }

// TestSandboxCloseFlushesWorkspaceWhenPlatformCloseFails verifies that dirty
// hostfs chown metadata is synced to .gvx_meta even when Platform.Close fails
// and Sandbox.Close returns early before closeMounts.
func TestSandboxCloseFlushesWorkspaceWhenPlatformCloseFails(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "owned.txt"), []byte("hello"), 0o644); err != nil {
		t.Fatalf("write owned.txt: %v", err)
	}
	ws, err := hostfs.OpenWorkspace(dir, false)
	if err != nil {
		t.Fatalf("OpenWorkspace: %v", err)
	}
	t.Cleanup(func() { _ = ws.Close() })

	if err := ws.Chown("owned.txt", 1000, 1000); err != nil {
		t.Fatalf("Chown: %v", err)
	}

	platErr := errors.New("simulated platform teardown failure")
	sb := &Sandbox{
		plat:       failingClosePlatform{closeErr: platErr},
		workspaces: []*hostfs.Workspace{ws},
	}

	closeErr := sb.Close()
	if !errors.Is(closeErr, platErr) {
		t.Fatalf("Sandbox.Close() = %v, want %v", closeErr, platErr)
	}

	// Open a fresh workspace on the same directory to confirm .gvx_meta holds
	// the flushed owner record.
	ws2, err := hostfs.OpenWorkspace(dir, false)
	if err != nil {
		t.Fatalf("OpenWorkspace #2: %v", err)
	}
	defer func() { _ = ws2.Close() }()

	meta, _, err := ws2.Stat("owned.txt")
	if err != nil {
		t.Fatalf("Stat(owned.txt): %v", err)
	}
	if meta.UID != 1000 || meta.GID != 1000 {
		t.Fatalf("owner after reopen = %d:%d, want 1000:1000", meta.UID, meta.GID)
	}
}
