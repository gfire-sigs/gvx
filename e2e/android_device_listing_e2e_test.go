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

//go:build darwin || windows || linux

package e2e

import (
	_ "embed" // devListOn and devListOff
	"strings"
	"testing"

	"z.gfire.dev/gvx/internal/acceptprog"
)

// devListOn and devListOff are the expected listings of a guest with and without
// the Android devices. The test binary contains them, because the Android and
// 16 KB page harnesses run the binary without testdata.
//
//go:embed testdata/android_device_listing_on.txt
var devListOn string

//go:embed testdata/android_device_listing_off.txt
var devListOff string

// devListPaths are the paths that devlistprobe prints before and after the
// loop attach. The sysfs paths cover the /sys/devices/virtual/block folder,
// which the mount of /sys builds only from the named disks that exist at that
// mount. The loop folders show the state of the attach.
var devListPaths = []string{
	"/sys",
	"/sys/block",
	"/sys/class",
	"/sys/class/block",
	"/sys/class/misc",
	"/sys/dev/block",
	"/sys/dev/char",
	"/sys/devices",
	"/sys/devices/virtual",
	"/sys/devices/virtual/block",
	"/sys/devices/virtual/block/loop0",
	"/sys/devices/virtual/block/loop0/loop",
	"/sys/devices/virtual/misc",
	"/sys/block/loop0",
	"/sys/block/loop0/loop",
	"/dev",
	"/dev/dma_heap",
	"F:/proc/devices",
	"F:/proc/misc",
	"/proc/pressure",
	"E:/proc/vmstat",
	"E:/proc/zoneinfo",
	"S:/proc/filesystems",
	"F:/sys/block/loop0/dev",
	"F:/sys/block/loop0/size",
	"F:/sys/block/loop0/loop/backing_file",
	"F:/sys/block/loop0/loop/offset",
}

// devListArgv returns the argument list of devlistprobe: the listing, the
// attach, and the listing again.
func devListArgv() []string {
	argv := []string{"/bin/app"}
	argv = append(argv, devListPaths...)
	argv = append(argv, "attach")
	return append(argv, devListPaths...)
}

// TestE2EAndroidDeviceListing verifies the device, sysfs, and /proc listings of a
// guest with the Android devices, and of a guest without them. The expected
// files are gvx output, recorded from this tree. They are not a Linux reference.
// The option-off file equals the output of main at commit 2f83380f, plus the
// line of /dev/console that main added in commit a7802464. The same probe, run
// without the option by commit 2f83380f on systrap and on whpx, printed the
// other lines on 2026-12-13. A change to the option-off guest must keep that
// match. Otherwise, this comment must name the commit that breaks it.
// The filesystem lines are sorted, because the order of /proc/filesystems
// changes between boots. The /proc/pressure entries show that the guest flag is
// set before the mount of /proc.
func TestE2EAndroidDeviceListing(t *testing.T) {
	path := acceptprog.BuildDevListProbe(t, hostArch())
	for _, b := range gateBackends() {
		t.Run(b.name, func(t *testing.T) {
			requireBackend(t, b)
			for _, tc := range []struct {
				name string
				on   bool
				want string
			}{
				{"option on", true, devListOn},
				{"option off", false, devListOff},
			} {
				t.Run(tc.name, func(t *testing.T) {
					code, stdout, stderr, err := runHostProgramConfig(t, b.plat, path, devListArgv(), nil, androidDevicesOption(tc.on))
					if err != nil {
						t.Fatalf("run devlistprobe on %s: %v\nstdout:\n%s\nstderr:\n%s", b.name, err, stdout, stderr)
					}
					if code != 0 {
						t.Fatalf("devlistprobe on %s exited with %d\nstdout:\n%s\nstderr:\n%s", b.name, code, stdout, stderr)
					}
					got := strings.Split(strings.TrimSuffix(stdout, "\n"), "\n")
					// A Windows checkout with core.autocrlf=true gives the files CRLF line ends.
					text := strings.ReplaceAll(tc.want, "\r\n", "\n")
					wantLines := strings.Split(strings.TrimSuffix(text, "\n"), "\n")
					if diff, report := diffProbeLines(got, wantLines); diff > 0 {
						t.Errorf("%d different lines of the listing on %s:\n%s", diff, b.name, report)
					}
				})
			}
		})
	}
}
