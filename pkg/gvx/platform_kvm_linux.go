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

//go:build linux && !android

package gvx

import (
	"bufio"
	"fmt"
	"os"
	"runtime"
	"strings"
	"sync"

	"golang.org/x/sys/unix"

	"z.gfire.dev/gvx/pkg/fd"
	"z.gfire.dev/gvx/pkg/sentry/platform"
	"z.gfire.dev/gvx/pkg/sentry/platform/kvm"
)

const kvmDevice = "/dev/kvm"

// sharedKVM holds the process-wide KVM platform. The upstream platform keeps
// global state, so every sandbox in the process shares one instance.
var sharedKVM = sync.OnceValues(func() (platform.Platform, error) {
	f, err := os.OpenFile(kvmDevice, os.O_RDWR, 0)
	if err != nil {
		return nil, fmt.Errorf("%w: open %s: %w", ErrPlatformUnavailable, kvmDevice, err)
	}
	dev, err := fd.NewFromFile(f)
	f.Close()
	if err != nil {
		return nil, fmt.Errorf("gvx: kvm backend: dup %s: %w", kvmDevice, err)
	}
	return kvm.New(dev, kvm.Config{ApplicationCores: max(runtime.NumCPU(), 1)})
})

// openKVM starts the upstream gVisor KVM platform. New calls it before the
// host lockdown, so /dev/kvm is open before Landlock and seccomp apply.
func openKVM() (platform.Platform, string, error) {
	p, err := sharedKVM()
	if err != nil {
		return nil, "", fmt.Errorf("gvx: kvm backend: %w", err)
	}
	return p, string(PlatformKVM), nil
}

// openKVMAuto opens KVM for PlatformAuto. It returns an error wrapping
// errKVMSkipped when the host is a guest VM or /dev/kvm is not usable, so the
// caller falls back to systrap without a warning.
func openKVMAuto() (platform.Platform, string, error) {
	if err := kvmAutoEligible(cpuinfoPath, kvmDevice); err != nil {
		return nil, "", err
	}
	return openKVM()
}

const cpuinfoPath = "/proc/cpuinfo"

// kvmAutoEligible reports nil when the host runs on bare metal and the caller
// may open devPath read-write. Nested KVM inside a guest VM is slower than
// systrap for most workloads, so auto selection skips it.
func kvmAutoEligible(cpuinfo, devPath string) error {
	if isGuestVM(cpuinfo) {
		return fmt.Errorf("%w: host is a virtual machine", errKVMSkipped)
	}
	if err := unix.Access(devPath, unix.R_OK|unix.W_OK); err != nil {
		return fmt.Errorf("%w: %s: %w", errKVMSkipped, devPath, err)
	}
	return nil
}

// isGuestVM reports whether the cpuinfo file lists the x86 "hypervisor" CPU
// flag. Hosts without that flag, including arm64, count as bare metal.
func isGuestVM(cpuinfo string) bool {
	f, err := os.Open(cpuinfo)
	if err != nil {
		return false
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 1<<20)
	for sc.Scan() {
		key, val, ok := strings.Cut(sc.Text(), ":")
		if !ok || strings.TrimSpace(key) != "flags" {
			continue
		}
		return strings.Contains(" "+val+" ", " hypervisor ")
	}
	return false
}
