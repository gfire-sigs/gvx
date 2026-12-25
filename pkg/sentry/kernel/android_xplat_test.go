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

package kernel

import (
	"testing"

	"z.gfire.dev/gvx/pkg/sentry/kernel/version"
)

func TestAndroidGuestDefault(t *testing.T) {
	k := &Kernel{}
	if k.AndroidGuest() {
		t.Error("a new kernel reports an Android guest, want false")
	}
	if got, want := k.LinuxRelease(), version.LinuxRelease(); got != want {
		t.Errorf("LinuxRelease = %q, want %q", got, want)
	}
}

func TestAndroidGuestSet(t *testing.T) {
	k := &Kernel{}
	k.SetAndroidGuest()
	if !k.AndroidGuest() {
		t.Error("AndroidGuest = false after SetAndroidGuest, want true")
	}
	if got := k.LinuxRelease(); got != AndroidLinuxRelease {
		t.Errorf("LinuxRelease = %q, want %q", got, AndroidLinuxRelease)
	}
}

func TestAndroidGuestTwoKernels(t *testing.T) {
	android, plain := &Kernel{}, &Kernel{}
	android.SetAndroidGuest()
	if plain.AndroidGuest() {
		t.Error("setting one kernel changed the other: AndroidGuest = true, want false")
	}
	if got, want := plain.LinuxRelease(), version.LinuxRelease(); got != want {
		t.Errorf("plain LinuxRelease = %q, want %q", got, want)
	}
	if !android.AndroidGuest() {
		t.Error("android AndroidGuest = false, want true")
	}
}

func TestAndroidGuestNil(t *testing.T) {
	var k *Kernel
	if k.AndroidGuest() {
		t.Error("nil kernel reports an Android guest, want false")
	}
	if got, want := k.LinuxRelease(), version.LinuxRelease(); got != want {
		t.Errorf("nil LinuxRelease = %q, want %q", got, want)
	}
	k.SetAndroidGuest()
	if k.AndroidGuest() {
		t.Error("nil kernel reports an Android guest after SetAndroidGuest, want false")
	}
}
