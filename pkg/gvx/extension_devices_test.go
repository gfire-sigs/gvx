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

package gvx

import (
	"errors"
	"slices"
	"strings"
	"testing"

	"z.gfire.dev/gvx/pkg/sentry/devices/nvproxy/nvconf"
)

func TestExtensionDeviceGrantsValidatesHostDevices(t *testing.T) {
	good := []string{"/dev/nvidiactl", "/dev/nvidia0", "/dev/dri/renderD128"}
	g, err := extensionDeviceGrants("linux", ExtensionLockdown{HostDevices: append(good, "/dev/nvidia0")}, false)
	if err != nil {
		t.Fatalf("valid HostDevices: %v", err)
	}
	want := slices.Sorted(slices.Values(good))
	if !slices.Equal(g.paths, want) {
		t.Fatalf("paths = %q, want sorted unique %q", g.paths, want)
	}
	if rel := g.relPaths(); !slices.Equal(rel, []string{"dri/renderD128", "nvidia0", "nvidiactl"}) {
		t.Fatalf("relPaths = %q", rel)
	}

	for _, bad := range []string{
		"",
		"dev/null",
		"nvidiactl",
		"/dev",
		"/dev/",
		"/dev/../etc/passwd",
		"/dev/./null",
		"/dev//null",
		"/dev/null/",
		"/devnull",
		"/etc/passwd",
		"/proc/self/fd/0",
		"/dev/nul\x00l",
	} {
		_, err := extensionDeviceGrants("linux", ExtensionLockdown{HostDevices: []string{bad}}, true)
		if !errors.Is(err, ErrInvalidConfig) {
			t.Errorf("HostDevices %q: err = %v, want ErrInvalidConfig", bad, err)
		}
	}
}

func TestExtensionDeviceGrantsNeedLinux(t *testing.T) {
	for _, goos := range []string{"darwin", "windows", "android"} {
		for _, req := range []ExtensionLockdown{
			{HostDevices: []string{"/dev/null"}},
			{DeviceFilters: []string{"nvproxy"}},
		} {
			if _, err := extensionDeviceGrants(goos, req, true); !errors.Is(err, ErrInvalidConfig) {
				t.Errorf("%s %+v: err = %v, want ErrInvalidConfig", goos, req, err)
			}
		}
	}
	if g, err := extensionDeviceGrants("darwin", ExtensionLockdown{RecvMsgFDs: []int{3}}, false); err != nil || !g.empty() {
		t.Fatalf("no device fields on darwin: grants %+v, err %v", g, err)
	}
}

func TestExtensionDeviceFilters(t *testing.T) {
	g, err := extensionDeviceGrants("linux", ExtensionLockdown{DeviceFilters: []string{"nvproxy"}}, true)
	if err != nil {
		t.Fatalf("nvproxy: %v", err)
	}
	if !g.nvproxy || g.nvproxyCaps != nvconf.DefaultDriverCaps {
		t.Fatalf("nvproxy grants = %+v, want default caps %v", g, nvconf.DefaultDriverCaps)
	}

	g, err = extensionDeviceGrants("linux", ExtensionLockdown{DeviceFilters: []string{"nvproxy:compute", "nvproxy:graphics,utility"}}, true)
	if err != nil {
		t.Fatalf("nvproxy caps: %v", err)
	}
	if want := nvconf.CapCompute | nvconf.CapGraphics | nvconf.CapUtility; g.nvproxyCaps != want {
		t.Fatalf("merged caps = %v, want %v", g.nvproxyCaps, want)
	}

	g, err = extensionDeviceGrants("linux", ExtensionLockdown{DeviceFilters: []string{"nvproxy:all"}}, true)
	if err != nil || g.nvproxyCaps&nvconf.AllContainerDriverCaps != nvconf.AllContainerDriverCaps {
		t.Fatalf("nvproxy:all grants %+v, err %v", g, err)
	}

	for _, bad := range []string{"", "nvproxy2", "NVPROXY", "tpuproxy", "nvproxy:bogus", "nvproxy:"} {
		if _, err := extensionDeviceGrants("linux", ExtensionLockdown{DeviceFilters: []string{bad}}, true); !errors.Is(err, ErrInvalidConfig) {
			t.Errorf("DeviceFilters %q: err = %v, want ErrInvalidConfig", bad, err)
		}
	}
}

// TestExtensionDeviceFilterNVProxyNeedsTag checks that a build without the
// nvproxy rules rejects the name cleanly instead of reaching the runsc filter
// config, which panics in such a build.
func TestExtensionDeviceFilterNVProxyNeedsTag(t *testing.T) {
	_, err := extensionDeviceGrants("linux", ExtensionLockdown{DeviceFilters: []string{"nvproxy"}}, false)
	if !errors.Is(err, ErrInvalidConfig) || !strings.Contains(err.Error(), "-tags nvproxy") {
		t.Fatalf("nvproxy without the tag: err = %v, want ErrInvalidConfig naming -tags nvproxy", err)
	}
	_, err = extensionDeviceGrants("linux", ExtensionLockdown{DeviceFilters: []string{"nvproxy"}}, nvproxyFiltersBuilt)
	if nvproxyFiltersBuilt != (err == nil) {
		t.Fatalf("this build (nvproxy rules %t): err = %v", nvproxyFiltersBuilt, err)
	}
}

func TestCheckDeviceLockdownNeedsLandlockV5(t *testing.T) {
	g := deviceGrants{paths: []string{"/dev/nvidiactl"}}
	if err := checkDeviceLockdown(deviceGrants{}, "linux", true, 0); err != nil {
		t.Fatalf("no grants: %v", err)
	}
	if err := checkDeviceLockdown(g, "linux", false, minDeviceLandlockABI); err != nil {
		t.Fatalf("ABI v%d: %v", minDeviceLandlockABI, err)
	}
	if err := checkDeviceLockdown(g, "linux", false, 7); err != nil {
		t.Fatalf("ABI v7: %v", err)
	}
	for _, abi := range []int{0, 1, 4} {
		if err := checkDeviceLockdown(g, "linux", false, abi); !errors.Is(err, ErrPlatformUnavailable) {
			t.Errorf("ABI v%d: err = %v, want ErrPlatformUnavailable", abi, err)
		}
	}
	if err := checkDeviceLockdown(g, "linux", true, 6); !errors.Is(err, ErrInvalidConfig) {
		t.Errorf("AllowBindAttach: err = %v, want ErrInvalidConfig", err)
	}
	if err := checkDeviceLockdown(g, "android", false, 6); !errors.Is(err, ErrInvalidConfig) {
		t.Errorf("android: err = %v, want ErrInvalidConfig", err)
	}
	filtersOnly := deviceGrants{nvproxy: true, nvproxyCaps: nvconf.DefaultDriverCaps}
	if err := checkDeviceLockdown(filtersOnly, "linux", false, 4); err == nil {
		t.Error("filters only on ABI v4 accepted")
	}
}

func TestDeviceGrantsCovers(t *testing.T) {
	recorded := deviceGrants{}
	recorded.merge(deviceGrants{paths: []string{"/dev/nvidia0", "/dev/nvidiactl"}})
	recorded.merge(deviceGrants{nvproxy: true, nvproxyCaps: nvconf.CapCompute | nvconf.CapUtility})

	cases := []struct {
		name string
		req  deviceGrants
		want bool
	}{
		{"nothing", deviceGrants{}, true},
		{"subset", deviceGrants{paths: []string{"/dev/nvidiactl"}}, true},
		{"same filter", deviceGrants{nvproxy: true, nvproxyCaps: nvconf.CapCompute}, true},
		{"other path", deviceGrants{paths: []string{"/dev/nvidia1"}}, false},
		{"wider caps", deviceGrants{nvproxy: true, nvproxyCaps: nvconf.CapGraphics}, false},
	}
	for _, tc := range cases {
		if got := recorded.covers(tc.req); got != tc.want {
			t.Errorf("%s: covers = %t, want %t", tc.name, got, tc.want)
		}
	}
	if (deviceGrants{}).covers(deviceGrants{nvproxy: true}) {
		t.Error("empty grants cover an nvproxy filter")
	}
}

// TestExtensionLockdownGrantSatisfiedDevices checks the second-sandbox guard
// with the device fields against a recorded process lockdown.
func TestExtensionLockdownGrantSatisfiedDevices(t *testing.T) {
	extLockdownMu.Lock()
	savedFDs, savedDevices := extLockdownRecvMsgFD, extLockdownDevices
	extLockdownRecvMsgFD, extLockdownDevices = nil, deviceGrants{}
	extLockdownMu.Unlock()
	t.Cleanup(func() {
		extLockdownMu.Lock()
		extLockdownRecvMsgFD, extLockdownDevices = savedFDs, savedDevices
		extLockdownMu.Unlock()
	})

	dev := deviceGrants{paths: []string{"/dev/nvidiactl"}, nvproxy: true, nvproxyCaps: nvconf.DefaultDriverCaps}
	if extensionLockdownGrantSatisfied(ExtensionLockdown{}, dev) {
		t.Fatal("device grants satisfied before any lockdown was recorded")
	}
	if !extensionLockdownGrantSatisfied(ExtensionLockdown{}, deviceGrants{}) {
		t.Fatal("no grants not satisfied")
	}

	recordProcessExtensionLockdown([]int{7}, dev)
	if !extensionLockdownGrantSatisfied(ExtensionLockdown{RecvMsgFDs: []int{7}}, dev) {
		t.Fatal("recorded grants not satisfied")
	}
	if extensionLockdownGrantSatisfied(ExtensionLockdown{}, deviceGrants{paths: []string{"/dev/nvidia0"}}) {
		t.Fatal("unrecorded device path satisfied")
	}
	if extensionLockdownGrantSatisfied(ExtensionLockdown{}, deviceGrants{nvproxy: true, nvproxyCaps: nvconf.CapGraphics}) {
		t.Fatal("unrecorded nvproxy capability satisfied")
	}

	// The first record wins, as with RecvMsgFDs.
	recordProcessExtensionLockdown(nil, deviceGrants{paths: []string{"/dev/nvidia0"}})
	if extensionLockdownGrantSatisfied(ExtensionLockdown{}, deviceGrants{paths: []string{"/dev/nvidia0"}}) {
		t.Fatal("a later record widened the process grants")
	}
}
