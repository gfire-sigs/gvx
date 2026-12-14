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
	"fmt"

	"z.gfire.dev/gvx/pkg/gvx"
	"z.gfire.dev/gvx/pkg/sentry/devices/nvproxy/nvconf"
)

// supportedCaps are the driver capabilities that this extension can serve.
// It grants no device for fabric-imex-mgmt, and nvproxy supports neither
// display nor compat32.
const supportedCaps = nvconf.AllContainerDriverCaps | nvconf.CapProfiling | nvconf.CapRDMA

// parseCaps parses a comma-separated capability list, as in
// NVIDIA_DRIVER_CAPABILITIES, and refuses capabilities outside supportedCaps.
func parseCaps(s string) (nvconf.DriverCaps, error) {
	caps, all, err := nvconf.DriverCapsFromString(s)
	if err != nil {
		return 0, fmt.Errorf("%w: GPU capabilities %q: %v", gvx.ErrInvalidConfig, s, err)
	}
	if all {
		caps |= nvconf.AllContainerDriverCaps
	}
	if caps == 0 {
		return 0, fmt.Errorf("%w: GPU capabilities %q name no capability", gvx.ErrInvalidConfig, s)
	}
	if extra := caps &^ supportedCaps; extra != 0 {
		return 0, fmt.Errorf("%w: GPU capabilities %q: %s not supported", gvx.ErrInvalidConfig, s, extra)
	}
	return caps, nil
}

// devicePaths lists the host device files that nvproxy opens for the GPUs
// with minors: the control device, UVM, UVM tools when uvmTools is set (the
// profiling capability), and each /dev/nvidia<N>.
func devicePaths(minors []uint32, uvmTools bool) []string {
	paths := []string{"/dev/nvidiactl", "/dev/nvidia-uvm"}
	if uvmTools {
		paths = append(paths, "/dev/nvidia-uvm-tools")
	}
	for _, m := range minors {
		paths = append(paths, fmt.Sprintf("/dev/nvidia%d", m))
	}
	return paths
}

// lockdownRequirements declares the host devices and the core nvproxy
// seccomp rules for caps. Core turns them into Landlock device grants, an
// openat(2) rule on its pinned /dev descriptor, and the nvproxy ioctl and
// mmap rules.
func lockdownRequirements(minors []uint32, uvmTools bool, caps nvconf.DriverCaps) gvx.ExtensionLockdown {
	return gvx.ExtensionLockdown{
		HostDevices:   devicePaths(minors, uvmTools),
		DeviceFilters: []string{"nvproxy:" + caps.String()},
	}
}
