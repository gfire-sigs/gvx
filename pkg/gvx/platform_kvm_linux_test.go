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
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"z.gfire.dev/gvx/pkg/hostlockdown"
)

const kvmLockdownChildEnv = "GVX_TEST_KVM_LOCKDOWN_CHILD"

func TestKVMAutoEligible(t *testing.T) {
	dir := t.TempDir()
	write := func(name, body string, mode os.FileMode) string {
		p := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), mode); err != nil {
			t.Fatal(err)
		}
		return p
	}
	metal := write("metal", "processor\t: 0\nflags\t\t: fpu vme sse vmx\n", 0o600)
	guest := write("guest", "processor\t: 0\nflags\t\t: fpu vme hypervisor sse\n", 0o600)
	arm := write("arm", "processor\t: 0\nFeatures\t: fp asimd\n", 0o600)
	dev := write("dev", "", 0o600)
	roDev := write("rodev", "", 0o400)

	metalDMI := filepath.Join(dir, "dmi-metal")
	write("dmi-metal/sys_vendor", "Lenovo\n", 0o600)
	write("dmi-metal/product_name", "ThinkSystem Xenon\n", 0o600)

	ec2MetalDMI := filepath.Join(dir, "dmi-ec2-metal")
	write("dmi-ec2-metal/sys_vendor", "Amazon EC2\n", 0o600)
	write("dmi-ec2-metal/product_name", "c7g.metal\n", 0o600)

	ec2VMDMI := filepath.Join(dir, "dmi-ec2-vm")
	write("dmi-ec2-vm/sys_vendor", "Amazon EC2\n", 0o600)
	write("dmi-ec2-vm/product_name", "t4g.medium\n", 0o600)

	vmDMI := filepath.Join(dir, "dmi-vm")
	write("dmi-vm/sys_vendor", "QEMU\n", 0o600)

	chVMDMI := filepath.Join(dir, "dmi-ch")
	write("dmi-ch/sys_vendor", "Cloud Hypervisor\n", 0o600)

	appleVZDMI := filepath.Join(dir, "dmi-apple-vz")
	write("dmi-apple-vz/product_name", "Apple Virtualization Generic Platform\n", 0o600)

	openstackDMI := filepath.Join(dir, "dmi-openstack")
	write("dmi-openstack/product_name", "OpenStack Nova\n", 0o600)

	xenDMI := filepath.Join(dir, "dmi-xen")
	write("dmi-xen/sys_vendor", "Xen\n", 0o600)

	sysHyp := write("sys-hyp-type", "xen\n", 0o600)
	dtMetal := write("dt-metal", "raspberrypi,5-model-b\x00brcm,bcm2712\x00", 0o600)
	dtVM := write("dt-vm", "linux,dummy-virt\x00", 0o600)
	absent := filepath.Join(dir, "absent")

	// Verify VM detection independently of host page size (so 16 KiB arm64
	// hosts still exercise every bare-metal vs VM marker).
	for _, tc := range []struct {
		name                            string
		cpuinfo, dmiDir, sysHyp, dtComp string
		wantVM                          bool
	}{
		{"x86 bare metal with Xenon substring", metal, metalDMI, absent, absent, false},
		{"arm64 bare metal", arm, metalDMI, absent, dtMetal, false},
		{"aws ec2 bare metal", arm, ec2MetalDMI, absent, absent, false},
		{"aws ec2 vm", arm, ec2VMDMI, absent, absent, true},
		{"x86 hypervisor flag", guest, metalDMI, absent, absent, true},
		{"dmi qemu vendor", arm, vmDMI, absent, absent, true},
		{"dmi cloud hypervisor", arm, chVMDMI, absent, absent, true},
		{"dmi apple virtualization uefi", arm, appleVZDMI, absent, absent, true},
		{"dmi openstack", arm, openstackDMI, absent, absent, true},
		{"dmi xen standalone word", arm, xenDMI, absent, absent, true},
		{"sys hypervisor type", arm, metalDMI, sysHyp, absent, true},
		{"arm64 device-tree dummy-virt", arm, absent, absent, dtVM, true},
	} {
		t.Run("isGuestVM/"+tc.name, func(t *testing.T) {
			if got := isGuestVM(tc.cpuinfo, tc.dmiDir, tc.sysHyp, tc.dtComp); got != tc.wantVM {
				t.Fatalf("isGuestVM = %v, want %v", got, tc.wantVM)
			}
		})
	}

	prereqErr := kvmHostPrereqs()
	tests := []struct {
		name                          string
		cpuinfo, dev, dmi, sysHyp, dt string
		wantSkip                      bool
	}{
		{"bare metal", metal, dev, metalDMI, absent, dtMetal, false},
		{"arm64 bare metal", arm, dev, metalDMI, absent, dtMetal, false},
		{"aws ec2 bare metal", arm, dev, ec2MetalDMI, absent, absent, false},
		{"x86 guest vm", guest, dev, metalDMI, absent, absent, true},
		{"arm64 dmi vm", arm, dev, vmDMI, absent, absent, true},
		{"arm64 dt vm", arm, dev, absent, absent, dtVM, true},
		{"missing device", metal, absent, metalDMI, absent, absent, true},
		{"read-only device", metal, roDev, metalDMI, absent, absent, os.Geteuid() != 0},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			wantSkip := tc.wantSkip || prereqErr != nil
			err := kvmAutoEligible(tc.cpuinfo, tc.dev, tc.dmi, tc.sysHyp, tc.dt)
			if got := errors.Is(err, errKVMSkipped); got != wantSkip {
				t.Fatalf("kvmAutoEligible = %v, want skip=%v (prereqErr=%v)", err, wantSkip, prereqErr)
			}
		})
	}
}

func TestKVMStateCacheTransitions(t *testing.T) {
	sharedKVMState.mu.Lock()
	savedState := sharedKVMState.state
	savedPlat := sharedKVMState.plat
	savedErr := sharedKVMState.err
	savedKnown := sharedKVMState.guestVMKnown
	savedGuestVM := sharedKVMState.guestVM
	sharedKVMState.mu.Unlock()
	t.Cleanup(func() {
		sharedKVMState.mu.Lock()
		sharedKVMState.state = savedState
		sharedKVMState.plat = savedPlat
		sharedKVMState.err = savedErr
		sharedKVMState.guestVMKnown = savedKnown
		sharedKVMState.guestVM = savedGuestVM
		sharedKVMState.mu.Unlock()
	})

	// Failed KVM init must never poison probeKVMInfo to report available.
	sharedKVMState.mu.Lock()
	sharedKVMState.state = kvmStateFailed
	sharedKVMState.plat = nil
	sharedKVMState.err = errors.New("synthetic open /dev/kvm: no such file")
	sharedKVMState.guestVMKnown = true
	sharedKVMState.guestVM = false
	sharedKVMState.mu.Unlock()

	if avail, def, detail := probeKVMInfo(); avail || def || !strings.Contains(detail, "synthetic") {
		t.Fatalf("probeKVMInfo(failed) = (%v, %v, %q), want (false, false, synthetic)", avail, def, detail)
	}
	if _, _, err := openKVMAuto(); !errors.Is(err, errKVMSkipped) {
		t.Fatalf("openKVMAuto(failed) = %v, want errKVMSkipped", err)
	}

	// Ready KVM init on bare metal reuses cached state without touching host files.
	sharedKVMState.mu.Lock()
	sharedKVMState.state = kvmStateReady
	sharedKVMState.plat = nil
	sharedKVMState.err = nil
	sharedKVMState.guestVMKnown = true
	sharedKVMState.guestVM = false
	sharedKVMState.mu.Unlock()

	if avail, def, _ := probeKVMInfo(); !avail || !def {
		t.Fatalf("probeKVMInfo(ready bare metal) = (%v, %v), want (true, true)", avail, def)
	}
	if _, name, err := openKVMAuto(); err != nil || name != string(PlatformKVM) {
		t.Fatalf("openKVMAuto(ready bare metal) = (%q, %v), want (kvm, nil)", name, err)
	}

	// Ready KVM init inside a guest VM still keeps autoDefault=false and skips auto.
	sharedKVMState.mu.Lock()
	sharedKVMState.guestVM = true
	sharedKVMState.mu.Unlock()

	if avail, def, _ := probeKVMInfo(); !avail || def {
		t.Fatalf("probeKVMInfo(ready guest VM) = (%v, %v), want (true, false)", avail, def)
	}
	if _, _, err := openKVMAuto(); !errors.Is(err, errKVMSkipped) {
		t.Fatalf("openKVMAuto(ready guest VM) = %v, want errKVMSkipped", err)
	}
}

// TestKVMProbesDoNotTriggerSIGSYSUnderHostLockdown verifies that calling
// openKVM, openKVMAuto, and probeKVMInfo after hostlockdown.Apply never calls
// SYS_FACCESSAT or triggers SIGSYS under the strict Linux seccomp allowlist,
// both before and after a cached KVM initialization.
func TestKVMProbesDoNotTriggerSIGSYSUnderHostLockdown(t *testing.T) {
	if os.Getenv(kvmLockdownChildEnv) == "1" {
		st, err := applyHostfsTestLockdownOpts(hostlockdown.Options{})
		if err != nil {
			t.Fatalf("applyHostfsTestLockdownOpts: %v", err)
		}
		if !st.Applied || !st.SubprocessBlocked {
			t.Fatalf("lockdown status = %+v, want Applied && SubprocessBlocked", st)
		}

		// Uninitialized under lockdown: zero host opens, fail closed cleanly.
		if _, _, err := openKVMAuto(); !errors.Is(err, errKVMSkipped) {
			t.Fatalf("openKVMAuto under lockdown = %v, want errKVMSkipped", err)
		}
		if _, _, err := openKVM(); !errors.Is(err, ErrPlatformUnavailable) {
			t.Fatalf("openKVM under lockdown = %v, want ErrPlatformUnavailable", err)
		}
		if avail, def, _ := probeKVMInfo(); avail || def {
			t.Fatalf("probeKVMInfo under lockdown = (avail=%v, default=%v), want (false, false)", avail, def)
		}

		// Cached ready state under lockdown: zero host opens, reuses cached state.
		sharedKVMState.mu.Lock()
		sharedKVMState.state = kvmStateReady
		sharedKVMState.guestVMKnown = true
		sharedKVMState.guestVM = false
		sharedKVMState.mu.Unlock()
		if _, name, err := openKVMAuto(); err != nil || name != string(PlatformKVM) {
			t.Fatalf("openKVMAuto(cached ready under lockdown) = (%q, %v), want (kvm, nil)", name, err)
		}
		if avail, def, _ := probeKVMInfo(); !avail || !def {
			t.Fatalf("probeKVMInfo(cached ready under lockdown) = (%v, %v), want (true, true)", avail, def)
		}
		return
	}

	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}
	cmd := exec.Command(exe, "-test.v", "-test.run=^TestKVMProbesDoNotTriggerSIGSYSUnderHostLockdown$")
	cmd.Env = append(os.Environ(), kvmLockdownChildEnv+"=1")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("locked child failed (possible SIGSYS): %v\n%s", err, out)
	}
}

func TestProbeSystemInfoLinuxIncludesKVMDetail(t *testing.T) {
	info, err := ProbeSystemInfoWithOptions(SystemInfoOptions{CacheDir: t.TempDir()})
	if err != nil {
		t.Fatalf("ProbeSystemInfoWithOptions: %v", err)
	}
	if _, ok := info.BackendDetails[string(PlatformKVM)]; !ok {
		t.Fatalf("BackendDetails missing %q: %+v", PlatformKVM, info.BackendDetails)
	}
	if info.DefaultBackend == string(PlatformKVM) && !slices.Contains(info.AvailableBackends, string(PlatformKVM)) {
		t.Fatalf("DefaultBackend is kvm but AvailableBackends=%v omits kvm", info.AvailableBackends)
	}
}
