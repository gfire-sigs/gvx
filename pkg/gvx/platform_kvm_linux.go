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
	"errors"
	"fmt"
	"runtime"
	"sync"

	"z.gfire.dev/gvx/internal/xsys/unix"
	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/fd"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/hostlockdown"
	"z.gfire.dev/gvx/pkg/sentry/platform"
	"z.gfire.dev/gvx/pkg/sentry/platform/kvm"
)

const kvmDevice = "/dev/kvm"

// errKVMRaceBuild reports a build with the race detector. KVM runs Go code of
// ring0, kvm, and their callees in guest ring 0. The race detector instruments
// that code, and the instrumented vCPU never returns to the host (#440).
var errKVMRaceBuild = errors.New("a -race build instruments guest ring-0 code")

type kvmInitState uint8

const (
	kvmStateUninitialized kvmInitState = iota
	kvmStateReady
	kvmStateFailed
)

// sharedKVMState caches the process-wide KVM platform. The upstream KVM
// platform owns process-wide global state (machinePool, globalOnce), so all
// KVM sandboxes in one process share one instance. Explicit state tracking
// guarantees post-lockdown calls never open host files and failed opens never
// poison ProbeSystemInfo.
var sharedKVMState struct {
	mu    sync.Mutex
	state kvmInitState
	plat  *kvm.KVM
	err   error
}

// kvmHostPrereqs reports why this process cannot run a KVM guest. It runs
// before /dev/kvm opens, in both getOrInitSharedKVM and probeKVMInfo.
func kvmHostPrereqs() error {
	if raceDetectorEnabled {
		return errKVMRaceBuild
	}
	if err := hostarch.CheckHostPageSize(); err != nil {
		return err
	}
	if runtime.GOARCH == "arm64" && linux.TaskSize < (1<<48) {
		return fmt.Errorf("host virtual address space %#x is smaller than 48-bit ARM64 KVM requirement", linux.TaskSize)
	}
	return nil
}

func getOrInitSharedKVM(deferMmap bool) (platform.Platform, error) {
	sharedKVMState.mu.Lock()
	defer sharedKVMState.mu.Unlock()

	switch sharedKVMState.state {
	case kvmStateReady:
		if sharedKVMState.plat != nil {
			if err := sharedKVMState.plat.SealError(); err != nil {
				return nil, fmt.Errorf("%w: %w", ErrPlatformUnavailable, err)
			}
			if !deferMmap {
				if sharedKVMState.plat.NeedsDeferredMmapTrap() && hostlockdown.IsLockedDown() {
					return nil, fmt.Errorf("%w: kvm deferred mmap trap unavailable: %w", ErrPlatformUnavailable, ErrLockdownActive)
				}
				if err := sharedKVMState.plat.EnsureFullAddressSpaceMapped(); err != nil {
					return nil, fmt.Errorf("%w: %w", ErrPlatformUnavailable, err)
				}
			}
		}
		return sharedKVMState.plat, nil
	case kvmStateFailed:
		return nil, sharedKVMState.err
	}

	if err := kvmHostPrereqs(); err != nil {
		sharedKVMState.err = fmt.Errorf("%w: %w", ErrPlatformUnavailable, err)
		sharedKVMState.state = kvmStateFailed
		return nil, sharedKVMState.err
	}
	if hostlockdown.IsLockedDown() {
		return nil, fmt.Errorf("%w: cannot open %s after host lockdown", ErrPlatformUnavailable, kvmDevice)
	}
	dev, err := fd.Open(kvmDevice, unix.O_RDWR|unix.O_CLOEXEC, 0)
	if err != nil {
		sharedKVMState.err = fmt.Errorf("%w: open %s: %w", ErrPlatformUnavailable, kvmDevice, err)
		sharedKVMState.state = kvmStateFailed
		return nil, sharedKVMState.err
	}
	defer func() { _ = dev.Close() }()

	cfg := kvm.Config{ApplicationCores: max(runtime.NumCPU(), 1)}
	var p *kvm.KVM
	if deferMmap {
		p, err = kvm.NewDeferredMmap(dev, cfg)
	} else {
		p, err = kvm.New(dev, cfg)
	}
	if err != nil {
		sharedKVMState.err = fmt.Errorf("%w: %w", ErrPlatformUnavailable, err)
		sharedKVMState.state = kvmStateFailed
		return nil, sharedKVMState.err
	}
	sharedKVMState.plat = p
	sharedKVMState.state = kvmStateReady
	return p, nil
}

// openKVM starts the upstream gVisor KVM platform. New calls it before host
// lockdown, so /dev/kvm is open before Landlock and seccomp apply. When
// lockdown is true on linux/amd64 (!cgo), KVM defers SYS_MMAP trapping until
// host lockdown seals subprocess creation.
func openKVM(lockdown bool) (platform.Platform, string, error) {
	p, err := getOrInitSharedKVM(lockdown)
	if err != nil {
		return nil, "", fmt.Errorf("gvx: kvm backend: %w", err)
	}
	return p, string(PlatformKVM), nil
}

// probeKVMInfo reports KVM availability for ProbeSystemInfo without creating a
// KVM VM.
func probeKVMInfo() (available bool, detail string) {
	sharedKVMState.mu.Lock()
	state := sharedKVMState.state
	plat := sharedKVMState.plat
	cachedErr := sharedKVMState.err
	sharedKVMState.mu.Unlock()

	switch state {
	case kvmStateReady:
		if plat != nil {
			if err := plat.SealError(); err != nil {
				return false, err.Error()
			}
		}
		return true, "available"
	case kvmStateFailed:
		return false, cachedErr.Error()
	}

	if err := kvmHostPrereqs(); err != nil {
		return false, err.Error()
	}
	if hostlockdown.IsLockedDown() {
		return false, "unavailable after host lockdown"
	}
	dev, err := fd.Open(kvmDevice, unix.O_RDWR|unix.O_CLOEXEC, 0)
	if err != nil {
		return false, fmt.Sprintf("open %s: %v", kvmDevice, err)
	}
	_ = dev.Close()
	return true, "available"
}
