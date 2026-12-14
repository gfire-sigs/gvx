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

//go:build linux && !android

package e2e

import (
	"context"
	"errors"
	"os/exec"
	"runtime"
	"strings"
	"testing"
	"time"

	"z.gfire.dev/gvx/internal/acceptprog"
	"z.gfire.dev/gvx/internal/xsys/unix"
)

// TestParityProbeNetlinkGroupsOnHostKernel runs the netlink-groups check of
// parityprobe on the host Linux kernel. A Linux kernel is the oracle of that
// check, so a failure here means the check is wrong, not the sentry.
func TestParityProbeNetlinkGroupsOnHostKernel(t *testing.T) {
	fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW|unix.SOCK_CLOEXEC, unix.NETLINK_ROUTE)
	if err != nil {
		if errors.Is(err, unix.EPERM) || errors.Is(err, unix.EACCES) || errors.Is(err, unix.EAFNOSUPPORT) {
			t.Skipf("the host refuses NETLINK_ROUTE sockets: %v", err)
		}
		t.Fatalf("socket(NETLINK_ROUTE) on host: %v", err)
	}
	_ = unix.Close(fd)

	bin := acceptprog.BuildParityProbe(t, runtime.GOARCH)
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()

	out, err := exec.CommandContext(ctx, bin, "netlink-groups").CombinedOutput()
	got := strings.TrimSpace(string(out))

	if err != nil || got != "PASS netlink-groups" {
		t.Fatalf("parityprobe netlink-groups on the host kernel = %q, %v, want PASS netlink-groups", got, err)
	}
}
