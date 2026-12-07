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

//go:build !linux || android

package gvx

import (
	"fmt"
	"runtime"

	"z.gfire.dev/gvx/pkg/sentry/platform"
)

// openKVM reports that the KVM backend runs on Linux only.
func openKVM() (platform.Platform, string, error) {
	return nil, "", fmt.Errorf("%w: the %q backend runs on linux, not %s", ErrPlatformUnavailable, PlatformKVM, runtime.GOOS)
}

// openKVMAuto skips KVM off Linux.
func openKVMAuto() (platform.Platform, string, error) {
	return nil, "", fmt.Errorf("%w: no kvm on %s", errKVMSkipped, runtime.GOOS)
}

func probeKVMInfo() (available bool, autoDefault bool, detail string) {
	return false, false, fmt.Sprintf("unsupported on %s", runtime.GOOS)
}
