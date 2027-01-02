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

package exttest

import (
	"runtime"
	"slices"
	"testing"

	"z.gfire.dev/gvx/pkg/gvx"
)

func TestBuildLayerTarProducesNonEmptyArchive(t *testing.T) {
	tarBytes := BuildLayerTar(t, GuestFile{Name: "etc/hello.txt", Data: []byte("hi\n")})
	if len(tarBytes) == 0 {
		t.Fatal("BuildLayerTar returned empty slice")
	}
}

func TestKVMAvailableMatchesHostProbe(t *testing.T) {
	t.Setenv("GVX_E2E_REQUIRE_KVM", "")
	if runtime.GOOS != "linux" {
		t.Skipf("KVM backend needs linux, not %s", runtime.GOOS)
	}
	available, detail := KVMAvailable(t)
	info, err := gvx.ProbeSystemInfoWithOptions(gvx.SystemInfoOptions{
		CacheDir:  t.TempDir(),
		VolumeDir: t.TempDir(),
	})
	if err != nil {
		t.Fatalf("ProbeSystemInfoWithOptions: %v", err)
	}
	want := slices.Contains(info.AvailableBackends, string(gvx.PlatformKVM))
	if available != want {
		t.Errorf("KVMAvailable() = %v (%s), want %v from ProbeSystemInfo", available, detail, want)
	}
	if !available && detail == "" {
		t.Error("KVMAvailable() returned an unavailable result without a detail")
	}
}

func TestKVMBackendAvailableAcceptsProbedResult(t *testing.T) {
	t.Setenv("GVX_E2E_REQUIRE_KVM", "")
	missing := gvx.SystemInfo{
		AvailableBackends: []string{string(gvx.PlatformSystrap)},
		BackendDetails:    map[string]string{string(gvx.PlatformKVM): "no /dev/kvm"},
	}
	if available, detail := KVMBackendAvailable(t, missing); available || detail != "no /dev/kvm" {
		t.Errorf("KVMBackendAvailable(missing) = (%v, %q), want (false, no /dev/kvm)", available, detail)
	}
	present := gvx.SystemInfo{AvailableBackends: []string{string(gvx.PlatformKVM)}}
	if available, detail := KVMBackendAvailable(t, present); !available || detail != "" {
		t.Errorf("KVMBackendAvailable(present) = (%v, %q), want (true, empty)", available, detail)
	}
}

func TestSystrapHostBlockSizeReportsHostBlocks(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skipf("systrap host blocks need linux, not %s", runtime.GOOS)
	}
	size, err := SystrapHostBlockSize(t)
	if err != nil {
		t.Skipf("systrap unavailable: %v", err)
	}
	if size != 0 && size != 16<<10 {
		t.Errorf("SystrapHostBlockSize() = %d, want 0 or 16384", size)
	}
}
