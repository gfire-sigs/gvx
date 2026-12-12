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

package nvproxy

import (
	"errors"
	"fmt"
	"strconv"
	"strings"

	"z.gfire.dev/gvx/pkg/sentry/devices/nvproxy/nvconf"
)

// EnvDriverVersion names the environment variable that sets the nvproxy
// driver version when --gpu-driver-version is not passed. Hosts that share
// one tested setting can export it once instead of passing the flag per run.
const EnvDriverVersion = "GVX_GPU_DRIVER_VERSION"

// EnvAllowLandlockV4 names the environment variable that accepts a host
// lockdown with Landlock ABI v4, which lacks IOCTL_DEV, for --gpus. "1" or
// "true" sets gvx.Config.DeviceLandlockV4; gvx then warns on every run that
// relies on it, naming the gap: nvproxy's ioctls can also reach device nodes
// that already exist inside mounted host directories.
const EnvAllowLandlockV4 = "GVX_GPU_ALLOW_LANDLOCK_V4"

// ErrUnsupportedDriver reports a host driver that nvproxy does not support
// and that no explicit driver version overrides.
var ErrUnsupportedDriver = errors.New("nvproxy: unsupported host NVIDIA driver")

// ResolveDriverVersion returns the nvproxy driver version for a host running
// driver host. A non-empty override must name a supported version and wins.
// Otherwise host must itself be supported. An unsupported host fails with
// ErrUnsupportedDriver and a hint naming the closest supported release on the
// same branch; nothing is substituted silently, because nvproxy matches the
// driver's ioctl structures exactly.
func ResolveDriverVersion(host, override string, supported []nvconf.DriverVersion) (nvconf.DriverVersion, error) {
	if override != "" {
		v, err := nvconf.DriverVersionFrom(override)
		if err != nil {
			return nvconf.DriverVersion{}, fmt.Errorf("nvproxy: driver version %q: %w", override, err)
		}
		if !contains(supported, v) {
			return nvconf.DriverVersion{}, fmt.Errorf("nvproxy: driver version %s is not supported by this build%s", v, branchList(supported, v.Major()))
		}
		return v, nil
	}
	v, err := nvconf.DriverVersionFrom(host)
	if err != nil {
		return nvconf.DriverVersion{}, fmt.Errorf("nvproxy: host driver version %q: %w", host, err)
	}
	if contains(supported, v) {
		return v, nil
	}
	closest, ok := closestOnBranch(supported, v)
	if !ok {
		return nvconf.DriverVersion{}, fmt.Errorf("%w %s: no supported release on branch %d%s", ErrUnsupportedDriver, v, v.Major(), latestHint(supported))
	}
	return nvconf.DriverVersion{}, fmt.Errorf("%w %s: the closest supported release on branch %d is %s; to try it, pass --gpu-driver-version=%s or set %s=%s, and test your workloads with it first", ErrUnsupportedDriver, v, v.Major(), closest, closest, EnvDriverVersion, closest)
}

func contains(list []nvconf.DriverVersion, v nvconf.DriverVersion) bool {
	for _, s := range list {
		if s.Equals(v) {
			return true
		}
	}
	return false
}

// closestOnBranch returns the newest supported release on v's branch that is
// not newer than v, or else the oldest newer one.
func closestOnBranch(list []nvconf.DriverVersion, v nvconf.DriverVersion) (nvconf.DriverVersion, bool) {
	var below, above nvconf.DriverVersion
	haveBelow, haveAbove := false, false
	for _, s := range list {
		if s.Major() != v.Major() {
			continue
		}
		if v.IsGreaterThan(s) {
			if !haveBelow || s.IsGreaterThan(below) {
				below, haveBelow = s, true
			}
		} else if !haveAbove || above.IsGreaterThan(s) {
			above, haveAbove = s, true
		}
	}
	if haveBelow {
		return below, true
	}
	return above, haveAbove
}

func branchList(list []nvconf.DriverVersion, major int) string {
	var names []string
	for _, s := range list {
		if s.Major() == major {
			names = append(names, s.String())
		}
	}
	if len(names) == 0 {
		return "; no supported release on branch " + strconv.Itoa(major) + latestHint(list)
	}
	return "; supported on branch " + strconv.Itoa(major) + ": " + strings.Join(names, ", ")
}

func latestHint(list []nvconf.DriverVersion) string {
	if len(list) == 0 {
		return ""
	}
	latest := list[0]
	for _, s := range list[1:] {
		if s.IsGreaterThan(latest) {
			latest = s
		}
	}
	return " (latest supported is " + latest.String() + ")"
}
