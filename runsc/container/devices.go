//go:build linux

// Copyright 2026 The gVisor Authors.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     https://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package container

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"strconv"
	"strings"

	specs "github.com/opencontainers/runtime-spec/specs-go"
	"z.gfire.dev/gvx/internal/xsys/unix"
	"z.gfire.dev/gvx/pkg/abi/nvgpu"
	"z.gfire.dev/gvx/pkg/log"
	"z.gfire.dev/gvx/pkg/sentry/platform/platformdesc"
	"z.gfire.dev/gvx/runsc/cgroup"
	"z.gfire.dev/gvx/runsc/cmd/sandboxsetup"
	"z.gfire.dev/gvx/runsc/config"
	"z.gfire.dev/gvx/runsc/specutils"
)

// Overridden in tests.
var (
	cpuIdleStateCapEnabled = sandboxsetup.CPUIdleStateCapEnabled
	hostDeviceRule         = deviceRuleForPath
)

// sandboxDeviceRules returns the device cgroup rules for the host devices that
// runsc, the sentry and the gofer open on behalf of a container with the given
// spec.
func sandboxDeviceRules(conf *config.Config, spec *specs.Spec) ([]cgroup.DeviceRule, error) {
	rules := []cgroup.DeviceRule{
		// runsc runs in the sandbox cgroup while it spawns the sandbox processes
		// when it cannot clone them directly into the cgroup, and opens
		// /dev/null and pseudo-terminals for them.
		{Type: "c", Major: 1, Minor: 3, Access: "rw"},
		{Type: "c", Major: 5, Minor: 2, Access: "rw"},
		{Type: "c", Major: 136, Minor: cgroup.DeviceAny, Access: "rw"},
		// The gofer creates overlayfs whiteouts in overlay upper layers.
		{Type: "c", Major: 0, Minor: 0, Access: "m"},
	}
	// A device that does not exist is left to whatever opens it later, which
	// reports the error.
	add := func(path, access string) error {
		r, err := hostDeviceRule(path, access)
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		if err != nil {
			return err
		}
		rules = append(rules, r)
		return nil
	}
	// The sentry may hold /dev/cpu_dma_latency open to cap host CPU idle
	// states. It decides this at boot from the root container's spec.
	if specutils.IsRootContainer(spec) && cpuIdleStateCapEnabled(spec, conf) {
		if err := add("/dev/cpu_dma_latency", "w"); err != nil {
			return nil, err
		}
	}
	// runsc opens the platform's device and donates it to the sentry.
	p, err := platformdesc.Lookup(conf.Platform)
	if err != nil {
		return nil, err
	}
	if p.Device != "" {
		path := conf.PlatformDeviceFor(conf.Platform)
		if path == "" {
			path = p.Device
		}
		if err := add(path, "rw"); err != nil {
			return nil, err
		}
	}
	if spec.Linux != nil {
		filter := newSpecDeviceFilter(conf, spec)
		for _, dev := range spec.Linux.Devices {
			if !filter.needsHostAccess(&dev) {
				continue
			}
			if err := add(dev.Path, "rw"); err != nil {
				// A spec entry whose host path is not a device has no host
				// device to allow.
				if errors.Is(err, errNotDevice) {
					continue
				}
				return nil, err
			}
		}
	}
	if specutils.GPUFunctionalityRequestedViaHook(spec, conf) {
		// nvidia-container-cli, which may run in the sandbox cgroup, creates
		// the device files for the GPUs visible to the container inside its
		// rootfs, where the image can spoof them. Allow the NVIDIA drivers'
		// devices by major number instead.
		majors, err := nvidiaCharMajors()
		if err != nil {
			return nil, err
		}
		for _, major := range majors {
			rules = append(rules, cgroup.DeviceRule{Type: "c", Major: major, Minor: cgroup.DeviceAny, Access: "rwm"})
		}
	}
	return rules, nil
}

// specDeviceFilter selects the spec devices that a sandbox process may open
// on the host.
type specDeviceFilter struct {
	// hooks is true if the spec has CreateContainer hooks. The gofer runs
	// them as host programs, which may open any device that the spec lists.
	hooks bool

	// passthrough is true if the character device policy allows device files
	// on gofer mounts to be opened on the host. Otherwise, the sentry
	// implements a character device or fails to open it. The sentry
	// implements no block devices under any policy.
	passthrough bool

	// nvproxy, tpuproxy and rdmaproxy are true if the device proxy is
	// enabled.
	nvproxy, tpuproxy, rdmaproxy bool

	// devGofer is true if the container has a dev gofer.
	// A spec with no root filesystem starts no gofer.
	devGofer bool
}

func newSpecDeviceFilter(conf *config.Config, spec *specs.Spec) specDeviceFilter {
	return specDeviceFilter{
		hooks:       spec.Hooks != nil && len(spec.Hooks.CreateContainer) > 0,
		passthrough: conf.CharacterDevicePolicy.AllowsPassthrough(),
		nvproxy:     specutils.NVProxyEnabled(spec, conf),
		tpuproxy:    specutils.TPUProxyEnabled(spec, conf),
		rdmaproxy:   specutils.RDMAEnabled(spec, conf),
		devGofer:    spec.Root != nil && shouldCreateDeviceGofer(spec, conf),
	}
}

// needsHostAccess returns true if a sandbox process may open the host device
// of the spec entry dev.
func (f *specDeviceFilter) needsHostAccess(dev *specs.LinuxDevice) bool {
	if f.hooks {
		return true
	}
	if (dev.Type == "c" || dev.Type == "u") && f.passthrough {
		return true
	}
	// Device proxies use the devices that the gofer mounts for the dev gofer.
	return f.devGofer && sandboxsetup.ShouldExposeDevice(dev.Path, f.nvproxy, f.tpuproxy, f.rdmaproxy)
}

// errNotDevice is wrapped by errors for paths that are not devices.
var errNotDevice = errors.New("not a device")

// deviceRuleForPath returns an error that wraps errNotDevice for a path that
// is not a device.
func deviceRuleForPath(path, access string) (cgroup.DeviceRule, error) {
	var st unix.Stat_t
	if err := unix.Stat(path, &st); err != nil {
		return cgroup.DeviceRule{}, fmt.Errorf("stat(%q): %w", path, err)
	}
	r := cgroup.DeviceRule{
		Major:  int64(unix.Major(st.Rdev)),
		Minor:  int64(unix.Minor(st.Rdev)),
		Access: access,
	}
	switch st.Mode & unix.S_IFMT {
	case unix.S_IFCHR:
		r.Type = "c"
	case unix.S_IFBLK:
		r.Type = "b"
	default:
		return r, fmt.Errorf("%q: %w", path, errNotDevice)
	}
	return r, nil
}

// nvidiaCharMajors returns the character device major numbers of the NVIDIA
// drivers whose devices nvproxy exposes.
func nvidiaCharMajors() ([]int64, error) {
	f, err := os.Open("/proc/devices")
	if err != nil {
		return nil, err
	}
	defer f.Close()
	// The frontend driver's major number is fixed; the other drivers' are
	// allocated dynamically.
	majors, err := parseDeviceMajors(f, []string{"nvidia-uvm", "nvidia-caps", "nvidia-caps-imex-channels"})
	if err != nil {
		return nil, err
	}
	return append([]int64{nvgpu.NV_MAJOR_DEVICE_NUMBER}, majors...), nil
}

// parseDeviceMajors returns the major numbers of the named devices listed in
// /proc/devices.
func parseDeviceMajors(r io.Reader, names []string) ([]int64, error) {
	var majors []int64
	s := bufio.NewScanner(r)
	for s.Scan() {
		fields := strings.Fields(s.Text())
		if len(fields) != 2 || !slices.Contains(names, fields[1]) {
			continue
		}
		major, err := strconv.ParseInt(fields[0], 10, 64)
		if err != nil {
			return nil, fmt.Errorf("parsing /proc/devices line %q: %w", s.Text(), err)
		}
		majors = append(majors, major)
	}
	return majors, s.Err()
}

// allowDevices extends the sandbox cgroup cg with the host devices that the
// sandbox opens on behalf of a container with the given spec, as the device
// cgroup policy allows.
func allowDevices(conf *config.Config, policy config.DeviceCgroupPolicy, cg cgroup.Cgroup, spec *specs.Spec) error {
	if cg == nil {
		return nil
	}
	if policy == config.DeviceCgroupSkip {
		log.Warningf("SECURITY: Skipping sandbox device cgroup rules (--device-cgroup=%s)", policy)
		return nil
	}
	rules, err := sandboxDeviceRules(conf, spec)
	if err != nil {
		return err
	}
	if err := cg.AllowDevices(rules); err != nil {
		if policy == config.DeviceCgroupBestEffort {
			log.Warningf("SECURITY: Could not apply sandbox device cgroup rules (--device-cgroup=%s): %v", policy, err)
			return nil
		}
		return fmt.Errorf("configuring device cgroup: %w", err)
	}
	return nil
}
