// Copyright 2019 The gVisor Authors.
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

//go:build linux && (arm64)

package kvm

import (
	"fmt"
	"unsafe"

	"z.gfire.dev/gvx/internal/xsys/unix"
	"z.gfire.dev/gvx/pkg/hostos"
	"z.gfire.dev/gvx/pkg/hostsyscall"
	"z.gfire.dev/gvx/pkg/log"
	"z.gfire.dev/gvx/pkg/sentry/selfmaps"
)

var (
	runDataSize  int
	hasGuestPCID bool
	hasPtrauth   bool
)

func updateSystemValues(fd int) error {
	// Extract the mmap size.
	sz, errno := hostsyscall.RawSyscall(unix.SYS_IOCTL, uintptr(fd), KVM_GET_VCPU_MMAP_SIZE, 0)
	if errno != 0 {
		return fmt.Errorf("getting VCPU mmap size: %v", errno)
	}
	// Save the data.
	runDataSize = int(sz)
	hasGuestPCID = true

	// Probe pointer authentication support. KVM requires the address and
	// generic vCPU features to be enabled together, so require both
	// capabilities.
	pacAddress, addressErrno := hostsyscall.RawSyscall(
		unix.SYS_IOCTL, uintptr(fd), KVM_CHECK_EXTENSION, _KVM_CAP_ARM_PTRAUTH_ADDRESS)
	pacGeneric, genericErrno := hostsyscall.RawSyscall(
		unix.SYS_IOCTL, uintptr(fd), KVM_CHECK_EXTENSION, _KVM_CAP_ARM_PTRAUTH_GENERIC)
	hasPtrauth = addressErrno == 0 && genericErrno == 0 && pacAddress > 0 && pacGeneric > 0

	// Success.
	return nil
}

// vvarMemslotUnusable checks if mapping vvar into a memslot is liable to being
// blocked by the host. This can happen due to kernel commits 2a8dfab and
// 0c67288.
func vvarMemslotUnusable(kvmFd int, maps *selfmaps.File) bool {
	version, err := hostos.KernelVersion()
	// Problematic kernel version range:
	if err == nil && (version.LessThan(6, 17) || version.AtLeast(7, 1)) {
		return false
	}

	vvar, err := findRegionStartingWith(maps, "[vvar")
	if err != nil {
		// Very unexpected...
		log.Warningf("%v", err)
		// Let's just try our luck
		// or: we didn't find vvar once, we can't find it a second time.
		return false
	}
	if vvar.length == 0 {
		return false
	}

	vmFd, errno := createProbeVM(uintptr(kvmFd), hostsyscall.RawSyscall)
	if errno != 0 {
		// We will re-fail on the actual VM creation.
		return false
	}
	defer hostsyscall.RawSyscall(unix.SYS_CLOSE, vmFd, 0, 0)

	userRegion := userMemoryRegion{
		slot:          0,
		flags:         _KVM_MEM_READONLY,
		guestPhysAddr: 0,
		memorySize:    uint64(vvar.length),
		userspaceAddr: uint64(uintptr(vvar.virtual)),
	}
	_, errno = hostsyscall.RawSyscall(unix.SYS_IOCTL, vmFd, KVM_SET_USER_MEMORY_REGION, uintptr(unsafe.Pointer(&userRegion)))
	return errno != 0
}

// The real VM creation retries EINTR. A signal must not make the probe
// report a usable vvar mapping that the real VM will reject.
func createProbeVM(fd uintptr, call func(uintptr, uintptr, uintptr, uintptr) (uintptr, unix.Errno)) (uintptr, unix.Errno) {
	for {
		vm, errno := call(unix.SYS_IOCTL, fd, KVM_CREATE_VM, 0)
		if errno != unix.EINTR {
			return vm, errno
		}
	}
}
