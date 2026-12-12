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

package nvproxy

import (
	"z.gfire.dev/gvx/pkg/atomicbitops"
	"z.gfire.dev/gvx/pkg/log"
	"z.gfire.dev/gvx/pkg/sentry/devices/nvproxy/nvconf"
)

type capSetUsage [nvconf.ValidCapabilities + 1]atomicbitops.Uint32

// record logs capSet the first time it is used.
//
// +checkescape
func (u *capSetUsage) record(capSet nvconf.DriverCaps) {
	if u[capSet&nvconf.ValidCapabilities].Load() == 0 {
		u.recordSlow(capSet)
	}
}

// recordSlow is not inlined so that record can be.
//
//go:noinline
func (u *capSetUsage) recordSlow(capSet nvconf.DriverCaps) {
	capSet &= nvconf.ValidCapabilities
	if capSet != 0 && u[capSet].CompareAndSwap(0, 1) {
		log.Infof("nvproxy: driver capability set used: [%v]", capSet)
	}
}
