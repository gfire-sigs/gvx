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

package gvx

import (
	"fmt"
	"os"

	"z.gfire.dev/gvx/internal/xsys/unix"

	"z.gfire.dev/gvx/pkg/hostlockdown"
	"z.gfire.dev/gvx/pkg/seccomp"
	"z.gfire.dev/gvx/runsc/boot/filter/config"
)

// landlockABI reports the Landlock ABI of the running kernel, or zero when
// Landlock is unavailable. Tests replace it.
var landlockABI = func() int {
	abi, err := hostlockdown.ProbeLandlockABI()
	if err != nil {
		return 0
	}
	return abi
}

// openHostDevDir opens the host /dev directory as an O_PATH descriptor.
func openHostDevDir() (int, error) {
	return unix.Open(hostDevRoot, unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
}

// checkHostDevices refuses a listed path that is missing or is not a
// character device, before any descriptor is pinned.
func checkHostDevices(paths []string) error {
	for _, p := range paths {
		info, err := os.Stat(p)
		if err != nil {
			return fmt.Errorf("gvx: extension host device: %w", err)
		}
		if info.Mode()&os.ModeCharDevice == 0 {
			return fmt.Errorf("%w: extension host device %q is not a character device", ErrInvalidConfig, p)
		}
	}
	return nil
}

// extensionDeviceSeccompRules returns the seccomp rules of the device grants
// of s: openat(2) relative to the pinned /dev descriptor only, and the
// core-owned rule sets named by DeviceFilters. A rule set that runsc config
// owns is enabled through opt, so it must run before config.Rules(opt).
func (s *Sandbox) extensionDeviceSeccompRules(opt *config.Options) seccomp.SyscallRules {
	rules := seccomp.NewSyscallRules()
	g := s.extDevices
	if g.nvproxy && nvproxyFiltersBuilt {
		opt.NVProxy = true
		opt.NVProxyCaps = g.nvproxyCaps
	}
	if fd := s.extensionHostDevDirFD(); fd >= 0 {
		rules.Add(unix.SYS_OPENAT, seccomp.PerArg{
			seccomp.EqualTo(uintptr(fd)),
			seccomp.AnyValue{},
			seccomp.AnyValue{},
			seccomp.AnyValue{},
		})
	}
	return rules
}
