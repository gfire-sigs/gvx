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

package proc

import (
	"testing"

	"z.gfire.dev/gvx/pkg/errors/linuxerr"
)

// androidOnlyProcFiles lists the sysctl files that only an Android guest
// keeps. The stack stores their values and does not apply them.
var androidOnlyProcFiles = []string{
	ipv6LinkConfPath("lo", "accept_ra_defrtr"),
	ipv6LinkConfPath("lo", "use_tempaddr"),
	ipv6LinkConfPath("lo", "disable_ipv6"),
	neighPath("ipv6", "lo", "base_reachable_time_ms"),
	neighPath("ipv6", "lo", "retrans_time_ms"),
	"/sys/kernel/kptr_restrict",
	"/sys/vm/mmap_rnd_bits",
}

// everyGuestProcFiles lists sysctl files that every guest keeps, next to the
// files of androidOnlyProcFiles.
var everyGuestProcFiles = []string{
	ipv6LinkConfPath("lo", "accept_ra"),
	neighPath("ipv4", "lo", "base_reachable_time_ms"),
	"/sys/kernel/panic",
}

// TestAndroidOnlySysctlFiles verifies that the files of androidOnlyProcFiles
// exist only on an Android guest. Each file of everyGuestProcFiles exists on both
// guests. Another guest gives ENOENT for the Android-only files, as Linux gives
// for a file that its kernel does not have.
func TestAndroidOnlySysctlFiles(t *testing.T) {
	for _, android := range []bool{false, true} {
		st := newIPv6LinkStack(t, "lo")
		ctx, vfsObj, creds, root := mountNeighLinksFor(t, android, st)
		for _, path := range androidOnlyProcFiles {
			err := tryOpenProcPath(ctx, vfsObj, creds, root, path)
			if android && err != nil {
				t.Errorf("Android guest: OpenAt(%s) err = %v, want nil", path, err)
			}
			if !android && !linuxerr.Equals(linuxerr.ENOENT, err) {
				t.Errorf("guest that is not Android: OpenAt(%s) err = %v, want ENOENT", path, err)
			}
		}
		for _, path := range everyGuestProcFiles {
			if err := tryOpenProcPath(ctx, vfsObj, creds, root, path); err != nil {
				t.Errorf("android=%v: OpenAt(%s) err = %v, want nil", android, path, err)
			}
		}
	}
}
