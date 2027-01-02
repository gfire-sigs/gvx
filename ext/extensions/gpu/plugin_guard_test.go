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

package gpu

import (
	"context"
	"errors"
	"testing"

	"z.gfire.dev/gvx/pkg/gvx"
)

// TestRejectSystrapSubBlockBlobsMatrix locks the narrow fail-closed condition.
// Only resolved systrap with an active host block size is refused. The systrap
// backend reports the same nonzero size both on a real 16 KiB host and when
// GVX_SYSTRAP_SUBBLOCKS=1 forces the sub-block layer on a 4 KiB host, so the
// plugin intentionally cannot distinguish those two triggers. Ordinary 4 KiB
// systrap reports zero, and kvm plus every non-systrap backend never matches
// the systrap name.
func TestRejectSystrapSubBlockBlobsMatrix(t *testing.T) {
	const subBlockSize = uint64(16384)
	for _, tc := range []struct {
		name          string
		platformName  string
		hostBlockSize uint64
		wantReject    bool
	}{
		{"systrap with active sub-block translation", "systrap", subBlockSize, true},
		{"ordinary 4 KiB systrap", "systrap", 0, false},
		{"kvm with zero block size", "kvm", 0, false},
		{"kvm is outside the systrap-only guard", "kvm", subBlockSize, false},
		{"hvf is outside the systrap-only guard", "hvf", subBlockSize, false},
		{"whpx is outside the systrap-only guard", "whpx", subBlockSize, false},
		{"empty platform name never matches", "", subBlockSize, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := rejectSystrapSubBlockBlobs(tc.platformName, tc.hostBlockSize)
			if tc.wantReject {
				if !errors.Is(err, gvx.ErrPlatformUnavailable) {
					t.Fatalf("rejectSystrapSubBlockBlobs(%q, %d) err = %v, want ErrPlatformUnavailable", tc.platformName, tc.hostBlockSize, err)
				}
				return
			}
			if err != nil {
				t.Fatalf("rejectSystrapSubBlockBlobs(%q, %d) err = %v, want nil", tc.platformName, tc.hostBlockSize, err)
			}
		})
	}
}

// TestOpenPreLockdownSystrapHostBlockGuard verifies the guard runs before the
// renderer worker is located or spawned, and that the allowed backends pass it.
// A missing explicit renderer path makes any post-guard Locate fail fast without
// spawning a process, so reaching ErrRendererUnavailable proves the guard
// allowed the call through.
func TestOpenPreLockdownSystrapHostBlockGuard(t *testing.T) {
	const missingRenderer = "/nonexistent/gvx-gpu-renderer-guard-test"
	ctx := context.Background()

	t.Run("systrap sub-blocks fail closed before locate or spawn", func(t *testing.T) {
		ext := NewExtension(Options{Mode: ModeVirgl, RendererPath: missingRenderer})
		ext.hostGOOS = func() string { return "linux" }
		_, err := ext.OpenPreLockdown(ctx, gvx.PreLockdownEnv{
			PlatformName:  "systrap",
			HostBlockSize: 16384,
		})
		if !errors.Is(err, gvx.ErrPlatformUnavailable) {
			t.Fatalf("OpenPreLockdown err = %v, want ErrPlatformUnavailable", err)
		}
		if errors.Is(err, ErrRendererUnavailable) {
			t.Fatalf("guard did not short-circuit before Locate; err wraps ErrRendererUnavailable: %v", err)
		}
	})

	t.Run("ordinary 4 KiB systrap reaches renderer locate", func(t *testing.T) {
		ext := NewExtension(Options{Mode: ModeVirgl, RendererPath: missingRenderer})
		ext.hostGOOS = func() string { return "linux" }
		_, err := ext.OpenPreLockdown(ctx, gvx.PreLockdownEnv{
			PlatformName:  "systrap",
			HostBlockSize: 0,
		})
		if errors.Is(err, gvx.ErrPlatformUnavailable) {
			t.Fatalf("ordinary 4 KiB systrap must not be platform-rejected: %v", err)
		}
		if !errors.Is(err, ErrRendererUnavailable) {
			t.Fatalf("OpenPreLockdown err = %v, want ErrRendererUnavailable from Locate", err)
		}
	})

	t.Run("kvm with a block size passes the systrap-only guard", func(t *testing.T) {
		ext := NewExtension(Options{Mode: ModeVirgl, RendererPath: missingRenderer})
		ext.hostGOOS = func() string { return "linux" }
		_, err := ext.OpenPreLockdown(ctx, gvx.PreLockdownEnv{
			PlatformName:  "kvm",
			HostBlockSize: 16384,
		})
		if errors.Is(err, gvx.ErrPlatformUnavailable) {
			t.Fatalf("kvm must not hit the systrap sub-block guard: %v", err)
		}
		if !errors.Is(err, ErrRendererUnavailable) {
			t.Fatalf("OpenPreLockdown err = %v, want ErrRendererUnavailable from Locate", err)
		}
	})
}
