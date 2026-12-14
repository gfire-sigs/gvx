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
	"slices"
	"testing"

	"z.gfire.dev/gvx/pkg/sentry/fsimpl/hostfs"
)

// TestSandboxCloseFlushesWorkspaceWhenPlatformCloseFails verifies that dirty
// hostfs chown metadata is synced to .gvx_meta even when Platform.Close fails
// and Sandbox.Close returns early before closeMounts, on both the plain
// Sandbox.Close path and the closeWithExtensions Outcome 3 path.
func TestSandboxCloseFlushesWorkspaceWhenPlatformCloseFails(t *testing.T) {
	t.Run("plain_close", func(t *testing.T) {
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
		// Confirm .gvx_meta has not been flushed by the background timer before Close.
		if _, statErr := os.Stat(filepath.Join(dir, hostfs.MetaFileName)); !errors.Is(statErr, os.ErrNotExist) {
			t.Fatalf("stat(%s) before Close = %v, want os.ErrNotExist", hostfs.MetaFileName, statErr)
		}

		platErr := errors.New("simulated platform teardown failure")
		plat := &fakeClosePlatform{err: platErr}
		sb := &Sandbox{
			plat:       plat,
			workspaces: []*hostfs.Workspace{ws},
		}

		if closeErr := sb.Close(); !errors.Is(closeErr, platErr) {
			t.Fatalf("Sandbox.Close() = %v, want %v", closeErr, platErr)
		}
		// Second Close must return cached error without re-invoking Platform.Close.
		if closeErr2 := sb.Close(); !errors.Is(closeErr2, platErr) {
			t.Fatalf("second Sandbox.Close() = %v, want %v", closeErr2, platErr)
		}
		if got := plat.closeCalls.Load(); got != 1 {
			t.Fatalf("Platform.Close called %d times, want 1", got)
		}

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
	})

	t.Run("extension_outcome3_close", func(t *testing.T) {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "owned.txt"), []byte("hello"), 0o644); err != nil {
			t.Fatalf("write owned.txt: %v", err)
		}
		ws, err := hostfs.OpenWorkspace(dir, false)
		if err != nil {
			t.Fatalf("OpenWorkspace: %v", err)
		}
		t.Cleanup(func() { _ = ws.Close() })

		if err := ws.Chown("owned.txt", 2000, 2000); err != nil {
			t.Fatalf("Chown: %v", err)
		}
		if _, statErr := os.Stat(filepath.Join(dir, hostfs.MetaFileName)); !errors.Is(statErr, os.ErrNotExist) {
			t.Fatalf("stat(%s) before Close = %v, want os.ErrNotExist", hostfs.MetaFileName, statErr)
		}

		var events []string
		platErr := errors.New("simulated ext platform teardown failure")
		extErr := errors.New("ext close error")
		eA := &conformanceExtension{name: "alpha", closeEvents: &events, closeErr: extErr}
		eB := &conformanceExtension{name: "beta", closeEvents: &events}
		plat := &fakeClosePlatform{err: platErr}
		sb := &Sandbox{
			plat:       plat,
			workspaces: []*hostfs.Workspace{ws},
			boundExts: []boundExtEntry{
				{name: "alpha", bound: &conformanceBound{ext: eA, abortCh: make(chan struct{}), blockedCh: make(chan struct{})}},
				{name: "beta", bound: &conformanceBound{ext: eB, abortCh: make(chan struct{}), blockedCh: make(chan struct{})}},
			},
		}

		closeErr := sb.Close()
		if !errors.Is(closeErr, platErr) || !errors.Is(closeErr, extErr) {
			t.Fatalf("Outcome 3 Sandbox.Close() = %v, want joined platErr and extErr", closeErr)
		}
		if want := []string{"beta:false", "alpha:false"}; !slices.Equal(events, want) {
			t.Fatalf("Outcome 3 extension close order = %v, want %v", events, want)
		}
		if closeErr2 := sb.Close(); !errors.Is(closeErr2, platErr) || !errors.Is(closeErr2, extErr) {
			t.Fatalf("second Outcome 3 Close() = %v, want cached joined error", closeErr2)
		}
		if got := plat.closeCalls.Load(); got != 1 {
			t.Fatalf("Platform.Close called %d times, want 1", got)
		}

		ws2, err := hostfs.OpenWorkspace(dir, false)
		if err != nil {
			t.Fatalf("OpenWorkspace #2: %v", err)
		}
		defer func() { _ = ws2.Close() }()

		meta, _, err := ws2.Stat("owned.txt")
		if err != nil {
			t.Fatalf("Stat(owned.txt): %v", err)
		}
		if meta.UID != 2000 || meta.GID != 2000 {
			t.Fatalf("owner after reopen = %d:%d, want 2000:2000", meta.UID, meta.GID)
		}
	})
}
