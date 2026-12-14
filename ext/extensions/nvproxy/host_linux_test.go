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
	"os"
	"path/filepath"
	"slices"
	"testing"

	"z.gfire.dev/gvx/pkg/gvx"
	"z.gfire.dev/gvx/pkg/sentry/devices/nvproxy/nvconf"
)

func TestHostMinors(t *testing.T) {
	dir := t.TempDir()
	for _, name := range []string{"nvidia0", "nvidia00", "nvidia12", "nvidia247", "nvidia248", "nvidiactl", "nvidia-uvm", "nvidia-modeset", "nvidia256", "null"} {
		if err := os.WriteFile(filepath.Join(dir, name), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	saved := hostDev
	hostDev = dir
	t.Cleanup(func() { hostDev = saved })

	minors, err := hostMinors()
	if err != nil {
		t.Fatal(err)
	}
	if want := []uint32{0, 12, 247}; !slices.Equal(minors, want) {
		t.Fatalf("minors = %v, want %v", minors, want)
	}

	hostDev = t.TempDir()
	if _, err := hostMinors(); !errors.Is(err, gvx.ErrPlatformUnavailable) {
		t.Fatalf("no GPUs: err %v, want ErrPlatformUnavailable", err)
	}
}

func TestBoundLockdownRequirements(t *testing.T) {
	b := &bound{minors: []uint32{0, 1}, caps: nvconf.DefaultDriverCaps}
	req := b.LockdownRequirements()
	want := []string{"/dev/nvidiactl", "/dev/nvidia-uvm", "/dev/nvidia0", "/dev/nvidia1"}
	if !slices.Equal(req.HostDevices, want) {
		t.Fatalf("HostDevices = %q, want %q", req.HostDevices, want)
	}
	if !slices.Equal(req.DeviceFilters, []string{"nvproxy:compute,utility"}) {
		t.Fatalf("DeviceFilters = %q", req.DeviceFilters)
	}
	if b.NeedsHelperSpawn() || b.CheckpointPolicy() != gvx.CheckpointUnsupported {
		t.Fatal("bound must not spawn helpers and must refuse checkpoints")
	}

	bProf := &bound{host: "570.195.03", minors: []uint32{0}, uvmTools: true, caps: nvconf.DefaultDriverCaps | nvconf.CapProfiling}
	reqProf := bProf.LockdownRequirements()
	if !slices.Contains(reqProf.HostDevices, "/dev/nvidia-uvm-tools") {
		t.Fatalf("profiling HostDevices = %q, want /dev/nvidia-uvm-tools", reqProf.HostDevices)
	}
	raw, err := bProf.Inspect()
	if err != nil {
		t.Fatalf("Inspect: %v", err)
	}
	var parsed map[string]any
	if err := json.Unmarshal(raw, &parsed); err != nil {
		t.Fatalf("Inspect JSON: %v", err)
	}
	if parsed["host_driver"] != "570.195.03" {
		t.Errorf("Inspect host_driver = %v, want 570.195.03", parsed["host_driver"])
	}
}

func TestBoundAttachKernelNeedsCoreDescriptor(t *testing.T) {
	b := &bound{minors: []uint32{0}, caps: nvconf.DefaultDriverCaps}
	if err := b.AttachKernel(context.Background(), &gvx.KernelEnv{HostDevDirFD: -1}); err == nil {
		t.Fatal("AttachKernel without a pinned /dev descriptor succeeded")
	}
	if err := b.Close(true); err != nil {
		t.Fatal(err)
	}
	if err := b.Close(false); err != nil {
		t.Fatalf("second Close: %v", err)
	}
	if err := b.AttachKernel(context.Background(), &gvx.KernelEnv{HostDevDirFD: 3}); !errors.Is(err, gvx.ErrSandboxClosing) {
		t.Fatalf("AttachKernel after Close: err %v, want ErrSandboxClosing", err)
	}
}
