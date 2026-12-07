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
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"

	"z.gfire.dev/gvx/internal/xsys/unix"
	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/fd"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/hostlockdown"
	"z.gfire.dev/gvx/pkg/sentry/platform"
	"z.gfire.dev/gvx/pkg/sentry/platform/kvm"
)

const (
	kvmDevice         = "/dev/kvm"
	cpuinfoPath       = "/proc/cpuinfo"
	dmiIDDir          = "/sys/class/dmi/id"
	sysHypervisorPath = "/sys/hypervisor/type"
	dtCompatiblePath  = "/proc/device-tree/compatible"
	maxProbeFileBytes = 4096
)

type kvmInitState uint8

const (
	kvmStateUninitialized kvmInitState = iota
	kvmStateReady
	kvmStateFailed
)

// sharedKVMState caches the process-wide KVM platform and host VM detection
// result. The upstream KVM platform owns process-wide global state
// (machinePool, globalOnce), so all KVM sandboxes in one process share one
// instance. Explicit state tracking guarantees post-lockdown calls never open
// host files and failed opens never poison ProbeSystemInfo.
var sharedKVMState struct {
	mu           sync.Mutex
	state        kvmInitState
	plat         platform.Platform
	err          error
	guestVMKnown bool
	guestVM      bool
}

func kvmHostPrereqs() error {
	if err := hostarch.CheckHostPageSize(); err != nil {
		return err
	}
	if runtime.GOARCH == "arm64" && linux.TaskSize < (1<<48) {
		return fmt.Errorf("host virtual address space %#x is smaller than 48-bit ARM64 KVM requirement", linux.TaskSize)
	}
	return nil
}

// hostIsGuestVM returns the cached bare-metal vs guest-VM classification.
// When host lockdown is already active and no pre-lockdown probe ran, it
// reports ok=false without opening any host files.
func hostIsGuestVM() (guestVM bool, known bool) {
	sharedKVMState.mu.Lock()
	if sharedKVMState.guestVMKnown {
		v := sharedKVMState.guestVM
		sharedKVMState.mu.Unlock()
		return v, true
	}
	sharedKVMState.mu.Unlock()

	if hostlockdown.IsLockedDown() {
		return false, false
	}
	v := isGuestVM(cpuinfoPath, dmiIDDir, sysHypervisorPath, dtCompatiblePath)
	sharedKVMState.mu.Lock()
	sharedKVMState.guestVM = v
	sharedKVMState.guestVMKnown = true
	sharedKVMState.mu.Unlock()
	return v, true
}

func getOrInitSharedKVM() (platform.Platform, error) {
	sharedKVMState.mu.Lock()
	defer sharedKVMState.mu.Unlock()

	switch sharedKVMState.state {
	case kvmStateReady:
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
	if !sharedKVMState.guestVMKnown {
		sharedKVMState.guestVM = isGuestVM(cpuinfoPath, dmiIDDir, sysHypervisorPath, dtCompatiblePath)
		sharedKVMState.guestVMKnown = true
	}
	dev, err := fd.Open(kvmDevice, unix.O_RDWR|unix.O_CLOEXEC, 0)
	if err != nil {
		sharedKVMState.err = fmt.Errorf("%w: open %s: %w", ErrPlatformUnavailable, kvmDevice, err)
		sharedKVMState.state = kvmStateFailed
		return nil, sharedKVMState.err
	}
	defer func() { _ = dev.Close() }()

	p, err := kvm.New(dev, kvm.Config{ApplicationCores: max(runtime.NumCPU(), 1)})
	if err != nil {
		sharedKVMState.err = fmt.Errorf("%w: %w", ErrPlatformUnavailable, err)
		sharedKVMState.state = kvmStateFailed
		return nil, sharedKVMState.err
	}
	sharedKVMState.plat = p
	sharedKVMState.state = kvmStateReady
	return p, nil
}

// openKVM starts the upstream gVisor KVM platform. New calls it before the
// host lockdown, so /dev/kvm is open before Landlock and seccomp apply.
func openKVM() (platform.Platform, string, error) {
	p, err := getOrInitSharedKVM()
	if err != nil {
		return nil, "", fmt.Errorf("gvx: kvm backend: %w", err)
	}
	return p, string(PlatformKVM), nil
}

// openKVMAuto opens KVM for PlatformAuto. It returns an error wrapping
// errKVMSkipped when host lockdown is already active without a cached KVM
// instance, host page/VA prerequisites are unmet, the host runs inside a guest
// VM, or /dev/kvm is not usable, so PlatformAuto falls back to systrap
// without a warning.
func openKVMAuto() (platform.Platform, string, error) {
	sharedKVMState.mu.Lock()
	state := sharedKVMState.state
	cachedPlat := sharedKVMState.plat
	cachedErr := sharedKVMState.err
	guestVMKnown := sharedKVMState.guestVMKnown
	guestVM := sharedKVMState.guestVM
	sharedKVMState.mu.Unlock()

	switch state {
	case kvmStateReady:
		if guestVMKnown && guestVM {
			return nil, "", fmt.Errorf("%w: host is a virtual machine", errKVMSkipped)
		}
		return cachedPlat, string(PlatformKVM), nil
	case kvmStateFailed:
		return nil, "", fmt.Errorf("%w: %w", errKVMSkipped, cachedErr)
	}

	if hostlockdown.IsLockedDown() {
		return nil, "", fmt.Errorf("%w: host lockdown is active", errKVMSkipped)
	}
	if err := kvmAutoEligible(cpuinfoPath, kvmDevice, dmiIDDir, sysHypervisorPath, dtCompatiblePath); err != nil {
		return nil, "", err
	}
	return openKVM()
}

// probeKVMInfo reports KVM availability and PlatformAuto eligibility for
// ProbeSystemInfo without creating a KVM VM.
func probeKVMInfo() (available bool, autoDefault bool, detail string) {
	sharedKVMState.mu.Lock()
	state := sharedKVMState.state
	cachedErr := sharedKVMState.err
	sharedKVMState.mu.Unlock()

	switch state {
	case kvmStateReady:
		guestVM, known := hostIsGuestVM()
		if known && guestVM {
			return true, false, "available (skipped by auto inside guest VM)"
		}
		return true, true, "available"
	case kvmStateFailed:
		return false, false, cachedErr.Error()
	}

	if err := kvmHostPrereqs(); err != nil {
		return false, false, err.Error()
	}
	if hostlockdown.IsLockedDown() {
		return false, false, "unavailable after host lockdown"
	}
	dev, err := fd.Open(kvmDevice, unix.O_RDWR|unix.O_CLOEXEC, 0)
	if err != nil {
		return false, false, fmt.Sprintf("open %s: %v", kvmDevice, err)
	}
	_ = dev.Close()
	if guestVM, _ := hostIsGuestVM(); guestVM {
		return true, false, "available (skipped by auto inside guest VM)"
	}
	return true, true, "available"
}

// kvmAutoEligible reports nil when the host supports KVM page granularity and
// VA width, runs on bare metal, and can open devPath read-write with
// O_CLOEXEC. Nested KVM inside a guest VM is slower than systrap for most
// workloads, so auto selection skips it.
func kvmAutoEligible(cpuinfo, devPath, dmiDir, sysHyp, dtCompat string) error {
	if err := kvmHostPrereqs(); err != nil {
		return fmt.Errorf("%w: %w", errKVMSkipped, err)
	}
	if isGuestVM(cpuinfo, dmiDir, sysHyp, dtCompat) {
		return fmt.Errorf("%w: host is a virtual machine", errKVMSkipped)
	}
	dev, err := fd.Open(devPath, unix.O_RDWR|unix.O_CLOEXEC, 0)
	if err != nil {
		return fmt.Errorf("%w: %s: %w", errKVMSkipped, devPath, err)
	}
	_ = dev.Close()
	return nil
}

// guestVMMarkers identifies hypervisor strings reported via DMI or device-tree
// compatible properties on x86_64 and arm64 guest VMs.
var guestVMMarkers = []string{
	"qemu",
	"kvm",
	"vmware",
	"virtualbox",
	"innotek",
	"xenserver",
	"hvm domu",
	"bhyve",
	"parallels",
	"bochs",
	"virtual machine",
	"cloud hypervisor",
	"cloud-hypervisor",
	"openstack",
	"google compute engine",
	"apple virtualization",
	"apple,virtualization",
	"linux,dummy-virt",
}

// isGuestVM reports whether the host runs inside a virtual machine based on
// the x86 cpuinfo "hypervisor" flag, /sys/hypervisor/type, DMI vendor/product
// strings, or arm64 device-tree compatible entries. AWS Nitro bare-metal
// instances report "Amazon EC2" vendor strings alongside a ".metal" product
// name and count as bare metal.
func isGuestVM(cpuinfo, dmiDir, sysHyp, dtCompat string) bool {
	if cpuinfoHasHypervisorFlag(cpuinfo) {
		return true
	}
	if sysHyp != "" && len(bytes.TrimSpace(readSmallFile(sysHyp))) > 0 {
		return true
	}
	if dmiDir != "" {
		sysVendor := normalizeProbeString(readSmallFile(filepath.Join(dmiDir, "sys_vendor")))
		productName := normalizeProbeString(readSmallFile(filepath.Join(dmiDir, "product_name")))
		biosVendor := normalizeProbeString(readSmallFile(filepath.Join(dmiDir, "bios_vendor")))
		for _, field := range []string{sysVendor, productName, biosVendor} {
			if containsGuestVMMarker(field) {
				return true
			}
		}
		// Match systemd detect_vm_dmi: AWS EC2 VMs identify as "Amazon EC2",
		// while Nitro bare-metal instances carry ".metal" in product_name.
		if (strings.Contains(sysVendor, "amazon ec2") || strings.Contains(biosVendor, "amazon ec2")) &&
			!strings.Contains(productName, ".metal") {
			return true
		}
	}
	if dtCompat != "" && containsGuestVMMarker(normalizeProbeString(readSmallFile(dtCompat))) {
		return true
	}
	return false
}

func cpuinfoHasHypervisorFlag(cpuinfo string) bool {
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
		return slices.Contains(strings.Fields(val), "hypervisor")
	}
	return false
}

func readSmallFile(path string) []byte {
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer f.Close()
	buf := make([]byte, maxProbeFileBytes)
	n, _ := f.Read(buf)
	if n <= 0 {
		return nil
	}
	return buf[:n]
}

func normalizeProbeString(data []byte) string {
	if len(data) == 0 {
		return ""
	}
	// Replace NUL separators (common in /proc/device-tree/compatible) with spaces.
	return strings.ToLower(strings.ReplaceAll(string(data), "\x00", " "))
}

func containsGuestVMMarker(normalized string) bool {
	if normalized == "" {
		return false
	}
	for _, marker := range guestVMMarkers {
		if strings.Contains(normalized, marker) {
			return true
		}
	}
	// Anchor bare "xen" as a standalone word so hardware names like "Xenon"
	// do not false-positive.
	for _, tok := range strings.FieldsFunc(normalized, func(r rune) bool {
		return r == ' ' || r == '\t' || r == '\n' || r == '\r' || r == ',' || r == '-' || r == '_'
	}) {
		if tok == "xen" {
			return true
		}
	}
	return false
}
