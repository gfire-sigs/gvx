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

package memutil

import (
	"testing"

	"z.gfire.dev/gvx/internal/xsys/unix"
)

// TestCreateMemFDCloseOnExec verifies that default and caller flags produce a
// close-on-exec descriptor while preserving requested sealing.
func TestCreateMemFDCloseOnExec(t *testing.T) {
	for _, tc := range []struct {
		name  string
		flags int
		seal  bool
	}{
		{name: "default", flags: 0},
		{name: "allow-sealing", flags: unix.MFD_ALLOW_SEALING, seal: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fd, err := CreateMemFD("gvx-memfd-cloexec-test", tc.flags)
			if err != nil {
				t.Fatalf("CreateMemFD: %v", err)
			}
			defer func() {
				if err := unix.Close(fd); err != nil {
					t.Errorf("Close(%d): %v", fd, err)
				}
			}()

			fdFlags, err := unix.FcntlInt(uintptr(fd), unix.F_GETFD, 0)
			if err != nil {
				t.Fatalf("F_GETFD(%d): %v", fd, err)
			}
			if fdFlags&unix.FD_CLOEXEC == 0 {
				t.Fatalf("F_GETFD(%d) flags = %#x, want FD_CLOEXEC", fd, fdFlags)
			}
			if !tc.seal {
				return
			}
			if _, err := unix.FcntlInt(uintptr(fd), unix.F_ADD_SEALS, unix.F_SEAL_SHRINK); err != nil {
				t.Fatalf("F_ADD_SEALS(%d): %v", fd, err)
			}
		})
	}
}
