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

package acceptprog

import "testing"

// segProbePackage is the guest program that writes the segment registers of a
// traced child.
const segProbePackage = "z.gfire.dev/gvx/internal/acceptprog/segprobe"

// BuildSegProbe compiles the guest segprobe for the Linux architecture goarch
// and returns the path of the static ET_EXEC executable.
func BuildSegProbe(tb testing.TB, goarch string) string {
	tb.Helper()
	return buildStaticGuest(tb, segProbePackage, "segprobe", goarch, 0)
}
