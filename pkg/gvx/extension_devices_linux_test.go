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
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"z.gfire.dev/gvx/internal/xsys/unix"

	"z.gfire.dev/gvx/pkg/hostlockdown"
	"z.gfire.dev/gvx/pkg/seccomp"
	"z.gfire.dev/gvx/runsc/boot/filter/config"
)

// withLandlockABI replaces the Landlock ABI probe for one test.
func withLandlockABI(t *testing.T, abi int) {
	t.Helper()
	saved := landlockABI
	landlockABI = func() int { return abi }
	t.Cleanup(func() { landlockABI = saved })
}

func openDeviceTestSandbox(t *testing.T, cfg Config) (*Sandbox, error) {
	t.Helper()
	if hostlockdown.IsLockedDown() {
		t.Skip("process already locked down")
	}
	sb := &Sandbox{cfg: cfg, platName: "systrap"}
	t.Cleanup(func() { _ = sb.Close() })
	return sb, sb.openExtensions(context.Background())
}

func TestOpenExtensionsDevicesNeedLandlockV5(t *testing.T) {
	ext := &conformanceExtension{name: "dev", hostDevices: []string{"/dev/null"}}
	for _, abi := range []int{0, 4} {
		withLandlockABI(t, abi)
		if _, err := openDeviceTestSandbox(t, Config{Extensions: []Extension{ext}}); !errors.Is(err, ErrPlatformUnavailable) {
			t.Fatalf("Landlock ABI v%d: err = %v, want ErrPlatformUnavailable", abi, err)
		}
	}

	withLandlockABI(t, 6)
	if _, err := openDeviceTestSandbox(t, Config{Extensions: []Extension{ext}, AllowBindAttach: true}); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("AllowBindAttach: err = %v, want ErrInvalidConfig", err)
	}

	sb, err := openDeviceTestSandbox(t, Config{Extensions: []Extension{ext}})
	if err != nil {
		t.Fatalf("Landlock ABI v6: %v", err)
	}
	fd := sb.extensionHostDevDirFD()
	if fd < 0 {
		t.Fatal("no pinned /dev descriptor")
	}
	var st unix.Stat_t
	if err := unix.Fstatat(fd, "null", &st, 0); err != nil {
		t.Fatalf("fstatat(pinned /dev, null): %v", err)
	}
	mounts := sb.extensionDeviceMounts()
	if len(mounts) != 1 || mounts[0].Path != "/dev/null" || !mounts[0].Device {
		t.Fatalf("device mounts = %+v", mounts)
	}

	// The descriptor is pinned once per process.
	sb2, err := openDeviceTestSandbox(t, Config{Extensions: []Extension{ext}})
	if err != nil {
		t.Fatal(err)
	}
	if got := sb2.extensionHostDevDirFD(); got != fd {
		t.Fatalf("second sandbox descriptor %d, want %d", got, fd)
	}
}

func TestOpenExtensionsDevicesWithoutLockdown(t *testing.T) {
	withLandlockABI(t, 0)
	ext := &conformanceExtension{name: "dev", hostDevices: []string{"/dev/null"}}
	sb, err := openDeviceTestSandbox(t, Config{Extensions: []Extension{ext}, DisableHostLockdown: true})
	if err != nil {
		t.Fatalf("DisableHostLockdown: %v", err)
	}
	if sb.extensionHostDevDirFD() < 0 {
		t.Fatal("no pinned /dev descriptor without lockdown")
	}
}

func TestOpenExtensionsDevicesRejectsNonDevices(t *testing.T) {
	withLandlockABI(t, 6)
	for _, p := range []string{"/dev/gvx-test-missing-device", "/dev/shm"} {
		ext := &conformanceExtension{name: "dev", hostDevices: []string{p}}
		if _, err := openDeviceTestSandbox(t, Config{Extensions: []Extension{ext}}); err == nil {
			t.Errorf("HostDevices %q accepted", p)
		}
	}
	ext := &conformanceExtension{name: "dev", hostDevices: []string{"/etc/passwd"}}
	if _, err := openDeviceTestSandbox(t, Config{Extensions: []Extension{ext}}); !errors.Is(err, ErrInvalidConfig) {
		t.Errorf("HostDevices outside /dev: err = %v, want ErrInvalidConfig", err)
	}
}

func TestExtensionDeviceSeccompRules(t *testing.T) {
	sb := &Sandbox{}
	var opt config.Options
	if rules := sb.extensionDeviceSeccompRules(&opt); rules.Size() != 0 || opt.NVProxy {
		t.Fatalf("no grants: rules %v, NVProxy %t", rules, opt.NVProxy)
	}

	fd, err := pinHostDevDir()
	if err != nil {
		t.Fatal(err)
	}
	sb.extDevices = deviceGrants{paths: []string{"/dev/null"}}
	rules := sb.extensionDeviceSeccompRules(&opt)
	if !rules.Has(unix.SYS_OPENAT) {
		t.Fatal("no openat rule for the pinned /dev descriptor")
	}
	want := seccomp.MakeSyscallRules(map[uintptr]seccomp.SyscallRule{
		unix.SYS_OPENAT: seccomp.PerArg{
			seccomp.EqualTo(uintptr(fd)),
			seccomp.AnyValue{},
			seccomp.MaskedEqual(unix.O_NOFOLLOW|unix.O_CREAT|unix.O_TRUNC|(unix.O_TMPFILE&^unix.O_DIRECTORY), unix.O_NOFOLLOW),
			seccomp.AnyValue{},
		},
	})
	if rules.String() != want.String() {
		t.Fatalf("rules = %v, want %v", rules, want)
	}
	if opt.NVProxy {
		t.Fatal("NVProxy set without the nvproxy filter")
	}

	sb.extDevices.nvproxy = true
	sb.extDevices.nvproxyCaps = 3
	opt = config.Options{}
	sb.extensionDeviceSeccompRules(&opt)
	if opt.NVProxy != nvproxyFiltersBuilt {
		t.Fatalf("NVProxy = %t, want %t (nvproxy rules in this build)", opt.NVProxy, nvproxyFiltersBuilt)
	}
	if nvproxyFiltersBuilt && opt.NVProxyCaps != 3 {
		t.Fatalf("NVProxyCaps = %v, want 3", opt.NVProxyCaps)
	}
}

func TestCheckHostDevicesRejectsSymlink(t *testing.T) {
	link := filepath.Join(t.TempDir(), "null-link")
	if err := os.Symlink("/dev/null", link); err != nil {
		t.Fatal(err)
	}
	if err := checkHostDevices([]string{link}); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("symlink to char device: err = %v, want ErrInvalidConfig", err)
	}
}
