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
	"fmt"
	"io"
	"path"
	"slices"
	"strings"
	"sync"

	"z.gfire.dev/gvx/pkg/hostlockdown"
	"z.gfire.dev/gvx/pkg/sentry/devices/nvproxy/nvconf"
)

// hostDevRoot is the host directory below which ExtensionLockdown.HostDevices
// must lie. Core pins it as one O_PATH directory descriptor.
const hostDevRoot = "/dev"

// minDeviceLandlockABI is the first Landlock ABI that handles
// LANDLOCK_ACCESS_FS_IOCTL_DEV. Device grants need it, because an older ABI
// leaves ioctl(2) on every opened device unrestricted.
const minDeviceLandlockABI = 5

// minDeviceLandlockABIOptIn is the oldest Landlock ABI that
// Config.DeviceLandlockV4 accepts.
const minDeviceLandlockABIOptIn = 4

// deviceLandlockV4Warning is written to Config.Warnings when device grants
// rely on Config.DeviceLandlockV4. IOCTL_DEV only covers devices opened after
// the ruleset is enforced, and host mounts never receive it, so on ABI v5 the
// one extra denial is ioctl(2) on device nodes that already exist inside a
// mounted host directory. A rootless Sentry cannot create new device nodes.
const deviceLandlockV4Warning = "gvx: warning: extension host devices under Landlock ABI v%d: without IOCTL_DEV (ABI v5), the allowed device ioctls can also reach device nodes that already exist inside mounted host directories\n"

// deviceFilterNVProxy names the core-owned nvproxy seccomp rule set.
const deviceFilterNVProxy = "nvproxy"

// deviceGrants is the union of the HostDevices and DeviceFilters of the bound
// extensions of one Sandbox, or the grants recorded for the process.
type deviceGrants struct {
	// paths lists the host device paths, sorted and unique.
	paths []string
	// nvproxy enables the nvproxy ioctl and mmap rules for nvproxyCaps.
	nvproxy     bool
	nvproxyCaps nvconf.DriverCaps
}

// empty reports whether g grants nothing.
func (g deviceGrants) empty() bool {
	return len(g.paths) == 0 && !g.nvproxy
}

// merge adds the grants of o to g.
func (g *deviceGrants) merge(o deviceGrants) {
	for _, p := range o.paths {
		if i, found := slices.BinarySearch(g.paths, p); !found {
			g.paths = slices.Insert(g.paths, i, p)
		}
	}
	if o.nvproxy {
		g.nvproxy = true
		g.nvproxyCaps |= o.nvproxyCaps
	}
}

// covers reports whether g already grants everything that o asks for.
func (g deviceGrants) covers(o deviceGrants) bool {
	for _, p := range o.paths {
		if _, found := slices.BinarySearch(g.paths, p); !found {
			return false
		}
	}
	if o.nvproxy && (!g.nvproxy || o.nvproxyCaps&^g.nvproxyCaps != 0) {
		return false
	}
	return true
}

// relPaths returns the device paths relative to hostDevRoot, for openat(2)
// on the pinned descriptor.
func (g deviceGrants) relPaths() []string {
	out := make([]string, 0, len(g.paths))
	for _, p := range g.paths {
		out = append(out, strings.TrimPrefix(p, hostDevRoot+"/"))
	}
	return out
}

// extensionDeviceGrants validates the device fields of req for a host with
// goos and returns them as deviceGrants. nvproxyFilters reports whether this
// build carries the nvproxy seccomp rules.
func extensionDeviceGrants(goos string, req ExtensionLockdown, nvproxyFilters bool) (deviceGrants, error) {
	var g deviceGrants
	if len(req.HostDevices) == 0 && len(req.DeviceFilters) == 0 {
		return g, nil
	}
	if goos != "linux" {
		return g, fmt.Errorf("%w: HostDevices and DeviceFilters need a Linux host, not %s", ErrInvalidConfig, goos)
	}
	for _, p := range req.HostDevices {
		if err := validateHostDevicePath(p); err != nil {
			return g, err
		}
		g.merge(deviceGrants{paths: []string{p}})
	}
	for _, name := range req.DeviceFilters {
		f, err := parseDeviceFilter(name, nvproxyFilters)
		if err != nil {
			return g, err
		}
		g.merge(f)
	}
	return g, nil
}

// validateHostDevicePath accepts an absolute, clean path strictly below
// hostDevRoot with no traversal and no NUL byte.
func validateHostDevicePath(p string) error {
	switch {
	case p == "":
		return fmt.Errorf("%w: empty HostDevices entry", ErrInvalidConfig)
	case strings.ContainsRune(p, 0):
		return fmt.Errorf("%w: HostDevices entry %q contains a NUL byte", ErrInvalidConfig, p)
	case !path.IsAbs(p):
		return fmt.Errorf("%w: HostDevices entry %q is not absolute", ErrInvalidConfig, p)
	case path.Clean(p) != p:
		return fmt.Errorf("%w: HostDevices entry %q is not clean", ErrInvalidConfig, p)
	case !strings.HasPrefix(p, hostDevRoot+"/"):
		return fmt.Errorf("%w: HostDevices entry %q is not below %s", ErrInvalidConfig, p, hostDevRoot)
	}
	for _, elem := range strings.Split(p, "/") {
		if elem == ".." {
			return fmt.Errorf("%w: HostDevices entry %q has a .. element", ErrInvalidConfig, p)
		}
	}
	return nil
}

// parseDeviceFilter maps one DeviceFilters name to core rules. "nvproxy"
// selects the default nvproxy driver capabilities and "nvproxy:<caps>" a
// comma-separated list of them.
func parseDeviceFilter(name string, nvproxyFilters bool) (deviceGrants, error) {
	base, arg, hasArg := strings.Cut(name, ":")
	switch base {
	case deviceFilterNVProxy:
		if !nvproxyFilters {
			return deviceGrants{}, fmt.Errorf("%w: DeviceFilters %q needs a Linux build with -tags nvproxy", ErrInvalidConfig, name)
		}
		caps := nvconf.DefaultDriverCaps
		if hasArg {
			parsed, all, err := nvconf.DriverCapsFromString(arg)
			if err != nil {
				return deviceGrants{}, fmt.Errorf("%w: DeviceFilters %q: %v", ErrInvalidConfig, name, err)
			}
			if all {
				parsed |= nvconf.AllContainerDriverCaps
			}
			if parsed == 0 {
				return deviceGrants{}, fmt.Errorf("%w: DeviceFilters %q names no capability", ErrInvalidConfig, name)
			}
			caps = parsed
		}
		return deviceGrants{nvproxy: true, nvproxyCaps: caps}, nil
	default:
		return deviceGrants{}, fmt.Errorf("%w: unknown DeviceFilters name %q", ErrInvalidConfig, name)
	}
}

// checkDeviceLockdown refuses device grants under a host lockdown that would
// not enforce Landlock at minDeviceLandlockABI or later. Without that ABI, an
// openat(2) relative to the pinned /dev descriptor could reach every host
// device. abi is the Landlock ABI of the running kernel, or of the ruleset
// that hostlockdown.Apply enforced. With allowV4, ABI v4 is accepted and
// weak reports it so the caller can warn.
func checkDeviceLockdown(g deviceGrants, goos string, allowBindAttach bool, abi int, allowV4 bool) (weak bool, err error) {
	if g.empty() {
		return false, nil
	}
	if goos == "android" {
		return false, fmt.Errorf("%w: extension host devices need Landlock, which Android skips", ErrInvalidConfig)
	}
	if allowBindAttach {
		return false, fmt.Errorf("%w: extension host devices need Landlock, which AllowBindAttach skips", ErrInvalidConfig)
	}
	if abi < minDeviceLandlockABI {
		if allowV4 && abi >= minDeviceLandlockABIOptIn {
			return true, nil
		}
		if abi == 0 {
			return false, fmt.Errorf("%w: extension host devices need Landlock ABI v%d or later; Landlock is not available", ErrPlatformUnavailable, minDeviceLandlockABI)
		}
		return false, fmt.Errorf("%w: extension host devices need Landlock ABI v%d or later; the kernel has v%d (set DeviceLandlockV4 to accept v%d)", ErrPlatformUnavailable, minDeviceLandlockABI, abi, minDeviceLandlockABIOptIn)
	}
	return false, nil
}

// The host /dev directory descriptor that core pins for device grants. It is
// opened once per process and never closed: the seccomp filter of a locked
// process allows openat(2) relative to this descriptor number, so closing it
// would let an unrelated file reuse the number.
var (
	hostDevDirMu sync.Mutex
	hostDevDirFD = -1
)

// pinHostDevDir returns the pinned /dev descriptor, opening it on first use.
func pinHostDevDir() (int, error) {
	hostDevDirMu.Lock()
	defer hostDevDirMu.Unlock()
	if hostDevDirFD >= 0 {
		return hostDevDirFD, nil
	}
	fd, err := openHostDevDir()
	if err != nil {
		return -1, fmt.Errorf("gvx: pin %s for extension host devices: %w", hostDevRoot, err)
	}
	hostDevDirFD = fd
	return fd, nil
}

// extensionHostDevDirFD returns the pinned /dev descriptor when the bound
// extensions of s list host devices, else -1.
func (s *Sandbox) extensionHostDevDirFD() int {
	if len(s.extDevices.paths) == 0 {
		return -1
	}
	hostDevDirMu.Lock()
	defer hostDevDirMu.Unlock()
	return hostDevDirFD
}

// extensionDeviceMounts returns the lockdown device mounts of the host
// devices that the bound extensions of s list.
func (s *Sandbox) extensionDeviceMounts() []hostlockdown.HostMount {
	out := make([]hostlockdown.HostMount, 0, len(s.extDevices.paths))
	for _, p := range s.extDevices.paths {
		out = append(out, hostlockdown.HostMount{Path: p, Device: true})
	}
	return out
}

// warnDeviceLandlockV4 writes deviceLandlockV4Warning to w when weak is set.
func warnDeviceLandlockV4(w io.Writer, weak bool, abi int) {
	if weak && w != nil {
		fmt.Fprintf(w, deviceLandlockV4Warning, abi)
	}
}
