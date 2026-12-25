//go:build linux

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
	"reflect"
	"slices"
	"testing"

	filterconfig "z.gfire.dev/gvx/runsc/boot/filter/config"
)

// TestSeccompFilterConfigOptionsParity fails whenever an upstream gVisor sync
// adds, removes, or retypes an exported field on runsc/boot/filter/config.Options.
//
// pkg/gvx/syscallfilter_linux.go builds host seccomp filters from this struct
// directly. Upstream changes such as renaming HostFilesystem to HostFS or adding
// filter knobs can tighten or alter rules silently during a sync. When this test
// fails, audit pkg/gvx/syscallfilter_linux.go before updating the snapshot.
func TestSeccompFilterConfigOptionsParity(t *testing.T) {
	t.Parallel()

	typ := reflect.TypeFor[filterconfig.Options]()
	var got []string
	for field := range typ.Fields() {
		if !field.IsExported() {
			continue
		}
		got = append(got, fmt.Sprintf("%s:%s", field.Name, field.Type.String()))
	}
	slices.Sort(got)

	want := []string{
		"CgoEnabled:bool",
		"ControllerFD:uint32",
		"HostFS:config.HostFSAccess",
		"HostNetwork:bool",
		"HostNetworkRawSockets:bool",
		"NVProxy:bool",
		"NVProxyCaps:nvconf.DriverCaps",
		"OmitInstrumentation:bool",
		"Platform:platform.SeccompInfo",
		"PluginNetwork:bool",
		"ProcSelfFD:uint32",
		"ProfileEnable:bool",
		"RDMAProxy:bool",
		"TPUProxy:bool",
		"VendorSyscalls:precompiledseccomp.VarSyscallNumbers",
	}
	slices.Sort(want)

	if !slices.Equal(got, want) {
		t.Fatalf("runsc/boot/filter/config.Options exported fields changed:\n got: %v\nwant: %v\naudit pkg/gvx/syscallfilter_linux.go for the changed option before updating this snapshot", got, want)
	}
}
