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

//go:build linux && (!amd64 || cgo)

package kvm

import (
	"z.gfire.dev/gvx/pkg/fd"
	"z.gfire.dev/gvx/pkg/seccomp"
)

// NewDeferredMmap delegates to New on arm64 and cgo builds, where KVM maps the
// full bounded address space directly instead of trapping SYS_MMAP.
func NewDeferredMmap(deviceFile *fd.FD, config Config) (*KVM, error) {
	return New(deviceFile, config)
}

// NeedsDeferredMmapTrap always returns false on arm64 and cgo builds.
func (*KVM) NeedsDeferredMmapTrap() bool {
	return false
}

// SealError always returns nil on arm64 and cgo builds.
func (*KVM) SealError() error {
	return nil
}

// EnsureFullAddressSpaceMapped is a no-op on arm64 and cgo builds because New
// already maps the full bounded address space.
func (*KVM) EnsureFullAddressSpaceMapped() error {
	return nil
}

// SealWithMmapTrap installs the caller's seccomp filter without an mmap trap
// rule on arm64 and cgo builds.
func (*KVM) SealWithMmapTrap(_ int, installFilter func(seccomp.RuleSet) error) error {
	return installFilter(seccomp.RuleSet{})
}

// MmapTrapCalls returns the number of trapped host mmap calls that
// seccompMmapHandler intercepted in this process.
func MmapTrapCalls() uint64 {
	return mmapCallCounter.Value()
}
