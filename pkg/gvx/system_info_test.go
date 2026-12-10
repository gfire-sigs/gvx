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
	"errors"
	"fmt"
	"runtime"
	"testing"

	"z.gfire.dev/gvx/internal/xsys/unix"
	"z.gfire.dev/gvx/pkg/hostlockdown"
)

func TestFormatLinuxHostLockdown(t *testing.T) {
	tests := []struct {
		name string
		abi  int
		err  error
		want string
	}{
		{
			name: "ABIv1",
			abi:  1,
			want: "landlock (ABI 1) + seccomp",
		},
		{
			name: "ABIv6",
			abi:  6,
			want: "landlock (ABI 6) + seccomp",
		},
		{
			name: "ENOSYS",
			err:  fmt.Errorf("%w: %w", hostlockdown.ErrUnsupported, unix.ENOSYS),
			want: "seccomp (Landlock unavailable: ENOSYS)",
		},
		{
			name: "EOPNOTSUPP",
			err:  fmt.Errorf("%w: %w", hostlockdown.ErrUnsupported, unix.EOPNOTSUPP),
			want: "seccomp (Landlock unavailable: EOPNOTSUPP)",
		},
		{
			name: "EPERM",
			err:  fmt.Errorf("%w: %w", hostlockdown.ErrUnsupported, unix.EPERM),
			want: "seccomp (Landlock unavailable: EPERM)",
		},
		{
			name: "UnsupportedDetailWithoutErrno",
			err:  fmt.Errorf("%w: Landlock is Linux-only", hostlockdown.ErrUnsupported),
			want: "seccomp (Landlock unavailable: Landlock is Linux-only)",
		},
		{
			name: "BareUnsupported",
			err:  hostlockdown.ErrUnsupported,
			want: "seccomp (Landlock unavailable)",
		},
		{
			name: "UnexpectedErrno",
			err:  fmt.Errorf("hostlockdown: query Landlock ABI version: %w", unix.EINVAL),
			want: "seccomp (Landlock probe failed: EINVAL)",
		},
		{
			name: "GenericError",
			err:  errors.New("probe failed"),
			want: "seccomp (Landlock probe failed: probe failed)",
		},
		{
			name: "ZeroABIWithoutError",
			abi:  0,
			want: "seccomp (Landlock unavailable)",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := formatLinuxHostLockdown(tc.abi, tc.err); got != tc.want {
				t.Fatalf("formatLinuxHostLockdown(%d, %v) = %q, want %q", tc.abi, tc.err, got, tc.want)
			}
		})
	}
}

func TestHostLockdownProfileNameByOS(t *testing.T) {
	cases := []struct {
		goos string
		want string
	}{
		{"windows", "restricted-token+job-object+file-broker"},
		{"darwin", "seatbelt"},
		{"android", "selinux+seccomp"},
		{"freebsd", "none"},
	}
	for _, tc := range cases {
		if got := hostLockdownProfileName(tc.goos); got != tc.want {
			t.Errorf("hostLockdownProfileName(%q) = %q, want %q", tc.goos, got, tc.want)
		}
	}

	info, err := ProbeSystemInfoWithOptions(SystemInfoOptions{
		CacheDir:  t.TempDir(),
		VolumeDir: t.TempDir(),
	})
	if err != nil {
		t.Fatalf("ProbeSystemInfoWithOptions: %v", err)
	}
	switch runtime.GOOS {
	case "darwin":
		if info.HostLockdown != "seatbelt" {
			t.Fatalf("HostLockdown = %q, want seatbelt", info.HostLockdown)
		}
	case "windows":
		if info.HostLockdown != "restricted-token+job-object+file-broker" {
			t.Fatalf("HostLockdown = %q, want Windows profile", info.HostLockdown)
		}
	case "android":
		if info.HostLockdown != "selinux+seccomp" {
			t.Fatalf("HostLockdown = %q, want selinux+seccomp", info.HostLockdown)
		}
	case "linux":
		abi, probeErr := hostlockdown.ProbeLandlockABI()
		want := formatLinuxHostLockdown(abi, probeErr)
		if info.HostLockdown != want {
			t.Fatalf("HostLockdown on linux = %q, want %q (from ProbeLandlockABI=(%d, %v))", info.HostLockdown, want, abi, probeErr)
		}
	}
}
