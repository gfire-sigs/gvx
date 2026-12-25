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
	"testing"

	"z.gfire.dev/gvx/pkg/sentry/vfs"
)

// dmaHeapPathname is the path of the DMA heap under /dev.
const dmaHeapPathname = "dma_heap/system"

// TestDMAHeapRegisteredOnlyWithAndroidDevices verifies that /dev/dma_heap/system
// is registered when the Android extension attaches and is absent when
// Config.AndroidDevices is off.
func TestDMAHeapRegisteredOnlyWithAndroidDevices(t *testing.T) {
	for _, tc := range []struct {
		name           string
		androidDevices bool
	}{
		{"option on registers the DMA heap", true},
		{"option off registers no DMA heap", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			vfsObj, _, _ := newAndroidTestVFS(t)
			if err := registerKernelVFS(vfsObj, nil, tc.androidDevices); err != nil {
				t.Fatalf("registerKernelVFS: %v", err)
			}
			attachAndroidTestExtension(t, vfsObj, tc.androidDevices)
			registered := false
			if err := vfsObj.ForEachDevice(func(p string, kind vfs.DeviceKind, _, minor uint32, _ uint16) error {
				if p == dmaHeapPathname && kind == vfs.CharDevice && minor == 0 {
					registered = true
				}
				return nil
			}); err != nil {
				t.Fatalf("ForEachDevice: %v", err)
			}
			if registered != tc.androidDevices {
				t.Errorf("%s is registered: %v, want %v", dmaHeapPathname, registered, tc.androidDevices)
			}
		})
	}
}
