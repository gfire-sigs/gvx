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

//go:build darwin && arm64

package gvx

import (
	"os"
	"testing"

	"z.gfire.dev/gvx/pkg/cpuid"
	"z.gfire.dev/gvx/pkg/sentry/platform/hvf"
)

// guestFeatureSet finds the method of a platform through an unexported
// interface. A renamed method would unhook hvf without a compile error, so
// this assertion keeps the two in step.
var _ guestFeatureSetter = (*hvf.Platform)(nil)

// TestGuestFeatureSetOfHVFComesFromThePlatform verifies that the kernel gets
// the feature set that hvf restricts to its guest ID registers. The host
// feature set can hold an AT_HWCAP bit that those registers deny.
func TestGuestFeatureSetOfHVFComesFromThePlatform(t *testing.T) {
	plat, err := hvf.New()
	if err != nil {
		if os.Getenv("GVX_ALLOW_NO_HYPERVISOR") == "1" {
			t.Skipf("no hypervisor on this host (GVX_ALLOW_NO_HYPERVISOR=1): %v", err)
		}
		t.Fatalf("hvf.New failed: %v", err)
	}
	t.Cleanup(func() {
		if err := plat.Close(); err != nil {
			t.Errorf("Close failed: %v", err)
		}
	})

	cpuid.Initialize()
	got := guestFeatureSet(plat)
	want := plat.GuestFeatureSet(cpuid.HostFeatureSet())
	if got.AllowedHWCap1() != want.AllowedHWCap1() || got.AllowedHWCap2() != want.AllowedHWCap2() {
		t.Errorf("guestFeatureSet = (AT_HWCAP %#x, AT_HWCAP2 %#x), want the hvf set (%#x, %#x)",
			got.AllowedHWCap1(), got.AllowedHWCap2(), want.AllowedHWCap1(), want.AllowedHWCap2())
	}
}
