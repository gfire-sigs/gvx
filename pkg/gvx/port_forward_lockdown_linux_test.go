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

//go:build linux

package gvx

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"z.gfire.dev/gvx/pkg/gvx/tuning"
	"z.gfire.dev/gvx/pkg/hostlockdown"
	"z.gfire.dev/gvx/pkg/netbackend"
)

const unixPortLockdownChildEnv = "GVX_TEST_UNIX_PORT_LOCKDOWN_CHILD"

// TestUnixPortForwardCloseUnderLinuxSeccomp verifies that closing a pre-bound
// host Unix port-forward listener after Linux HostFSNone seccomp lockdown does
// not trigger SIGSYS via unlinkat.
func TestUnixPortForwardCloseUnderLinuxSeccomp(t *testing.T) {
	if sock := os.Getenv(unixPortLockdownChildEnv); sock != "" {
		pf := netbackend.NewPortForwarder(tuning.Values{})
		if err := pf.PreBind([]netbackend.PortForwardRule{{Proto: "tcp", GuestPort: 2375, HostSocket: sock}}); err != nil {
			t.Fatalf("PreBind(%s): %v", sock, err)
		}
		if _, err := applyNetLinkTestLockdownOpts(hostlockdown.Options{}); err != nil {
			t.Fatalf("applyNetLinkTestLockdownOpts: %v", err)
		}
		if err := pf.Close(); err != nil {
			t.Fatalf("PortForwarder.Close under Linux seccomp: %v", err)
		}
		return
	}

	dir, err := os.MkdirTemp("", "gvx-unix-seccomp")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	sock := filepath.Join(dir, "docker.sock")

	cmd := exec.Command(os.Args[0], "-test.run=^TestUnixPortForwardCloseUnderLinuxSeccomp$", "-test.v")
	cmd.Env = append(os.Environ(), unixPortLockdownChildEnv+"="+sock)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("child exited with %v (expected clean teardown without SIGSYS):\n%s", err, out)
	}
	if info, statErr := os.Lstat(sock); statErr != nil || info.Mode()&os.ModeSocket == 0 {
		t.Fatalf("socket after locked-down close = (%v, %v), want leftover socket file", info, statErr)
	}
}
