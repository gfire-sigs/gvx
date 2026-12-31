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

//go:build linux

package systraptest

import (
	"sync"

	"z.gfire.dev/gvx/pkg/sentry/platform"
	"z.gfire.dev/gvx/pkg/sentry/platform/systrap"
)

// sharedPlatform keeps one Linux systrap platform for the test process. Each
// New call allocates a host memory file and keeps process-wide stub state, so
// repeated probes and test repetitions must reuse this instance.
var sharedPlatform = sync.OnceValues(func() (*systrap.Systrap, error) {
	return systrap.New(platform.Options{})
})

// probe starts the upstream systrap platform. Linux has no typed
// missing-prerequisite error, so any start failure counts as one: the host
// forbids what the platform needs, for example ptrace of a child.
func probe() (missing bool, err error) {
	if _, err := sharedPlatform(); err != nil {
		return true, err
	}
	return false, nil
}

// HostBlockSize reports the Linux systrap host block size, or an error when
// the engine cannot start in this build.
func HostBlockSize() (uint64, error) {
	p, err := sharedPlatform()
	if err != nil {
		return 0, err
	}
	return p.HostBlockSize(), nil
}
