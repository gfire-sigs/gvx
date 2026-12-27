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
	"z.gfire.dev/gvx/internal/weakmap"
	"z.gfire.dev/gvx/pkg/sentry/kernel/version"
)

// androidGuests holds the kernels that run an Android guest.
var androidGuests weakmap.Map[Kernel, struct{}]

// AndroidLinuxRelease is the Linux release that an Android guest sees.
const AndroidLinuxRelease = "5.4.289-gvisor"

// SetAndroidGuest marks k as the kernel of an Android guest. Call it before
// the first task starts.
func (k *Kernel) SetAndroidGuest() {
	if k == nil {
		return
	}
	androidGuests.Store(k, struct{}{})
}

// AndroidGuest reports whether k runs an Android guest. It returns false for
// a nil kernel.
func (k *Kernel) AndroidGuest() bool {
	_, ok := androidGuests.Load(k)
	return ok
}

// LinuxRelease returns the Linux release that the guest of k sees.
func (k *Kernel) LinuxRelease() string {
	if k.AndroidGuest() {
		return AndroidLinuxRelease
	}
	return version.LinuxRelease()
}
