//go:build linux && !android && nvproxy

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
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"sync"

	"z.gfire.dev/gvx/pkg/abi/nvgpu"
	"z.gfire.dev/gvx/pkg/gvx"
	"z.gfire.dev/gvx/pkg/sentry/devices/nvproxy"
	"z.gfire.dev/gvx/pkg/sentry/devices/nvproxy/nvconf"
	"z.gfire.dev/gvx/pkg/sentry/fsimpl/sys"
)

// hostSupported reports whether this build can pass NVIDIA GPUs to the guest.
const hostSupported = true

var nvidiaMinorName = regexp.MustCompile(`^nvidia(0|[1-9][0-9]*)$`)

// hostDev is the host /dev directory. Tests replace it.
var hostDev = "/dev"

// hostProbe caches the immutable host NVIDIA discovery facts gathered before
// host lockdown so subsequent sandboxes in the same locked-down process can
// reuse them without invoking blocked open/stat/readdir syscalls.
type hostProbe struct {
	raw         string
	params      *nvconf.HostSettings
	minors      []uint32
	uvmTools    bool
	uvmToolsErr error
}

var (
	hostProbeMu     sync.Mutex
	cachedHostProbe *hostProbe
)

func probeHost() (*hostProbe, error) {
	hostProbeMu.Lock()
	defer hostProbeMu.Unlock()
	if cachedHostProbe != nil && hostDev == "/dev" {
		return cachedHostProbe, nil
	}
	raw, err := nvconf.HostDriverVersion()
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("%w: nvproxy: %v", gvx.ErrPlatformUnavailable, err)
		}
		return nil, fmt.Errorf("nvproxy: %w", err)
	}
	params, err := nvconf.GetHostSettings(nvconf.HostSettingsOptions{})
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("%w: nvproxy: %v", gvx.ErrPlatformUnavailable, err)
		}
		return nil, fmt.Errorf("nvproxy: %w", err)
	}
	if _, err := os.Stat(filepath.Join(hostDev, "nvidia-uvm")); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("%w: GPU passthrough needs %s/nvidia-uvm (is the nvidia_uvm kernel module loaded?): %v", gvx.ErrPlatformUnavailable, hostDev, err)
		}
		return nil, fmt.Errorf("nvproxy: stat %s/nvidia-uvm: %w", hostDev, err)
	}
	minors, err := hostMinors()
	if err != nil {
		return nil, err
	}
	_, uvmToolsErr := os.Stat(filepath.Join(hostDev, "nvidia-uvm-tools"))
	p := &hostProbe{
		raw:         raw,
		params:      params,
		minors:      minors,
		uvmTools:    uvmToolsErr == nil,
		uvmToolsErr: uvmToolsErr,
	}
	if hostDev == "/dev" {
		cachedHostProbe = p
	}
	return p, nil
}

// bound holds the host NVIDIA state probed before lockdown. It opens no host
// descriptor itself: core pins /dev and passes it to AttachKernel.
type bound struct {
	mu       sync.Mutex
	closed   bool
	host     string
	version  nvconf.DriverVersion
	caps     nvconf.DriverCaps
	params   *nvconf.HostSettings
	minors   []uint32
	uvmTools bool
	info     *nvproxy.DeviceInfo
}

// openHost probes the host driver, resolves the nvproxy driver version and
// lists the host device files before lockdown.
func openHost(_ context.Context, opts Options, env gvx.PreLockdownEnv) (gvx.BoundExtension, error) {
	nvproxy.Init()
	caps, err := parseCaps(opts.Caps)
	if err != nil {
		return nil, err
	}
	probe, err := probeHost()
	if err != nil {
		return nil, err
	}
	version, err := ResolveDriverVersion(probe.raw, opts.DriverVersion, nvproxy.SupportedDrivers())
	if err != nil {
		return nil, err
	}
	b := &bound{
		host:    probe.raw,
		version: version,
		caps:    caps,
		params:  probe.params,
		minors:  slices.Clone(probe.minors),
	}
	if caps&nvconf.CapProfiling != 0 {
		if !probe.uvmTools {
			return nil, fmt.Errorf("%w: GPU capability profiling needs %s/nvidia-uvm-tools: %v", gvx.ErrPlatformUnavailable, hostDev, probe.uvmToolsErr)
		}
		b.uvmTools = true
	}
	if env.Logf != nil {
		env.Logf("host driver %s, nvproxy driver %s, capabilities %s, devices %v", probe.raw, version, caps, b.minors)
	}
	return b, nil
}

// hostMinors lists the /dev/nvidia<N> minors present on the host.
func hostMinors() ([]uint32, error) {
	entries, err := os.ReadDir(hostDev)
	if err != nil {
		return nil, fmt.Errorf("nvproxy: list %s: %w", hostDev, err)
	}
	var minors []uint32
	for _, e := range entries {
		if m := nvidiaMinorName.FindStringSubmatch(e.Name()); m != nil {
			n, err := strconv.ParseUint(m[1], 10, 32)
			if err == nil && n <= nvgpu.NV_MINOR_DEVICE_NUMBER_REGULAR_MAX {
				minors = append(minors, uint32(n))
			}
		}
	}
	if len(minors) == 0 {
		return nil, fmt.Errorf("%w: no /dev/nvidia<N> device on the host", gvx.ErrPlatformUnavailable)
	}
	sort.Slice(minors, func(i, j int) bool { return minors[i] < minors[j] })
	return minors, nil
}

// devicePaths lists the host device files that nvproxy opens.
func (b *bound) devicePaths() []string {
	return devicePaths(b.minors, b.uvmTools)
}

// NeedsHelperSpawn implements gvx.BoundExtension.NeedsHelperSpawn.
func (*bound) NeedsHelperSpawn() bool { return false }

// LockdownRequirements implements gvx.BoundExtension.LockdownRequirements.
// It lists the host device files that nvproxy opens and the core nvproxy
// seccomp rules for the enabled driver capabilities.
func (b *bound) LockdownRequirements() gvx.ExtensionLockdown {
	return lockdownRequirements(b.minors, b.uvmTools, b.caps)
}

// CheckpointPolicy implements gvx.BoundExtension.CheckpointPolicy.
func (*bound) CheckpointPolicy() gvx.CheckpointPolicy { return gvx.CheckpointUnsupported }

// SysfsTopologies implements gvx.BoundExtension.SysfsTopologies.
func (*bound) SysfsTopologies() []sys.TopologyAddition { return nil }

// AttachKernel implements gvx.BoundExtension.AttachKernel. It registers the
// nvproxy devices and asks devtmpfs to create their guest device files.
func (b *bound) AttachKernel(_ context.Context, kenv *gvx.KernelEnv) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.closed {
		return gvx.ErrSandboxClosing
	}
	if b.info != nil {
		return fmt.Errorf("nvproxy: already attached")
	}
	if kenv.HostDevDirFD < 0 {
		return fmt.Errorf("nvproxy: core pinned no %s descriptor", hostDev)
	}
	// Core pins one /dev descriptor per process and never closes it, so every
	// sandbox in the process shares the value.
	nvproxy.SetHostDevDirFD(kenv.HostDevDirFD)
	info, err := nvproxy.Register(kenv.VFS, &nvproxy.Options{
		DriverVersion:    b.version,
		DriverCaps:       b.caps,
		HostSettings:     b.params,
		DeviceFileMinors: b.minors,
	})
	if err != nil {
		return fmt.Errorf("nvproxy: %w", err)
	}
	b.info = info
	return nil
}

// AbortPending implements gvx.BoundExtension.AbortPending.
func (*bound) AbortPending() {}

// Close implements gvx.BoundExtension.Close. The extension owns no host
// descriptor, so Close only marks the binding closed.
func (b *bound) Close(bool) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.closed = true
	return nil
}

// Inspect implements gvx.BoundExtension.Inspect.
func (b *bound) Inspect() (json.RawMessage, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return marshal(map[string]any{
		"host_driver":    b.host,
		"nvproxy_driver": b.version.String(),
		"capabilities":   b.caps.String(),
		"devices":        b.devicePaths(),
	})
}

// Stats implements gvx.BoundExtension.Stats.
func (*bound) Stats() (json.RawMessage, error) { return nil, nil }
