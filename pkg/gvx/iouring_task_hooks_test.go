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
	"runtime"
	"testing"
	"time"

	"z.gfire.dev/gvx/pkg/sentry/iouring"
)

// requireTaskHookRefs fails t when the process-wide io_uring task hook count
// differs from want.
func requireTaskHookRefs(t *testing.T, step string, want int) {
	t.Helper()
	if got := iouring.TaskHookRefs(); got != want {
		t.Fatalf("%s: io_uring task hook refs = %d, want %d", step, got, want)
	}
}

// TestIOUringDisabledSandboxTakesNoTaskHooks verifies that a sandbox without
// io_uring never creates an io_uring Registry. A Registry holds the
// process-wide task exit and exec hooks until Shutdown, so one created by the
// initial limits or by Unpause runs on every task exit in the host process.
// The test does not call t.Parallel, so no other sandbox runs meanwhile.
func TestIOUringDisabledSandboxTakesNoTaskHooks(t *testing.T) {
	cacheDir, regURL, imgRef := buildControlTestImage(t)
	base := iouring.TaskHookRefs()
	rs := startControlTestSandbox(t, Config{
		Name:            "iouring-off-hooks",
		OCIImage:        imgRef,
		OCICacheDir:     cacheDir,
		RegistryBaseURL: regURL,
	})
	rs.stdout.waitForSubstring(t, "ready-marker\n", 15*time.Second)
	requireTaskHookRefs(t, "after start", base)

	ctx := context.Background()
	if err := rs.sb.Pause(ctx, false); err != nil {
		t.Fatalf("Pause: %v", err)
	}
	if err := rs.sb.Unpause(ctx); err != nil {
		t.Fatalf("Unpause: %v", err)
	}
	requireTaskHookRefs(t, "after Pause and Unpause", base)
}

// TestIOUringFailedRunReleasesTaskHooks verifies that Run releases the io_uring
// Registry of a sandbox whose guest command fails to start. Without the
// release, the task hooks stay registered for the life of the host process.
func TestIOUringFailedRunReleasesTaskHooks(t *testing.T) {
	requireCheckpointGuestBackend(t)
	cacheDir, regURL, imgRef := buildControlTestImage(t)
	base := iouring.TaskHookRefs()
	cfg := Config{
		Name:                   "iouring-failed-run",
		OCIImage:               imgRef,
		OCICacheDir:            cacheDir,
		RegistryBaseURL:        regURL,
		Argv:                   []string{"/no/such/binary"},
		Platform:               PlatformAuto,
		AllowUnconfinedSystrap: runtime.GOOS == "windows",
		NetworkMode:            NetModeNone,
		DisableHostLockdown:    true,
	}
	cfg.IOUring.Enabled = true
	ctx := context.Background()
	sb, err := New(ctx, cfg)
	if err != nil {
		t.Fatalf("gvx.New: %v", err)
	}
	t.Cleanup(func() { _ = sb.Close() })
	if _, err := sb.Run(ctx); err == nil {
		t.Fatal("Run of a missing guest binary returned nil error")
	}
	requireTaskHookRefs(t, "after the failed Run", base)
}
