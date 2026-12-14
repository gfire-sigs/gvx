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
	"sync"
	"testing"
)

func TestDevicePathnames(t *testing.T) {
	var none Options
	if got := none.devicePathname("nvidiactl"); got != "" {
		t.Errorf("nil minors: nvidiactl pathname %q, want empty", got)
	}
	if got := none.regularDevicePathname(0); got != "" {
		t.Errorf("nil minors: nvidia0 pathname %q, want empty", got)
	}
	opts := Options{DeviceFileMinors: []uint32{0, 2}}
	if got := opts.devicePathname("nvidia-uvm"); got != "nvidia-uvm" {
		t.Errorf("nvidia-uvm pathname %q", got)
	}
	for minor, want := range map[uint32]string{0: "nvidia0", 1: "", 2: "nvidia2"} {
		if got := opts.regularDevicePathname(minor); got != want {
			t.Errorf("minor %d pathname %q, want %q", minor, got, want)
		}
	}
}

func TestSetHostDevDirFD(t *testing.T) {
	saved := HostDevDirFD()
	t.Cleanup(func() { SetHostDevDirFD(saved) })

	SetHostDevDirFD(-1)
	if got := HostDevDirFD(); got != -1 {
		t.Fatalf("HostDevDirFD() = %d, want -1", got)
	}
	SetHostDevDirFD(7)
	if got := HostDevDirFD(); got != 7 {
		t.Fatalf("HostDevDirFD() = %d, want 7", got)
	}
	var wg sync.WaitGroup
	for range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 100 {
				SetHostDevDirFD(7)
				_ = HostDevDirFD()
			}
		}()
	}
	wg.Wait()
}
