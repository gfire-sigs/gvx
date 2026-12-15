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

import "testing"

func TestIsGVisorKernelRelease(t *testing.T) {
	for _, tc := range []struct {
		name    string
		release string
		want    bool
	}{
		{name: "gVisor", release: "4.19.0-gvisor", want: true},
		{name: "Linux", release: "7.0.0-43-generic", want: false},
		{name: "empty", release: "", want: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := isGVisorKernelRelease(tc.release); got != tc.want {
				t.Fatalf("isGVisorKernelRelease(%q) = %v, want %v", tc.release, got, tc.want)
			}
		})
	}
}

func TestDisableSystrapSyscallPatchingEnv(t *testing.T) {
	t.Setenv("GVX_SYSTRAP_DISABLE_SYSCALL_PATCHING", "1")
	if !disableSystrapSyscallPatching() {
		t.Fatal("disableSystrapSyscallPatching() = false with env override")
	}
}
