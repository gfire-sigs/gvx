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

package gvx

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestKVMAutoEligible(t *testing.T) {
	dir := t.TempDir()
	write := func(name, body string, mode os.FileMode) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(body), mode); err != nil {
			t.Fatal(err)
		}
		return p
	}
	metal := write("metal", "processor\t: 0\nflags\t\t: fpu vme sse vmx\n", 0o600)
	guest := write("guest", "processor\t: 0\nflags\t\t: fpu vme hypervisor sse\n", 0o600)
	arm := write("arm", "processor\t: 0\nFeatures\t: fp asimd\n", 0o600)
	dev := write("dev", "", 0o600)
	roDev := write("rodev", "", 0o400)

	tests := []struct {
		name, cpuinfo, dev string
		wantSkip           bool
	}{
		{"bare metal", metal, dev, false},
		{"arm64 without flags line", arm, dev, false},
		{"guest vm", guest, dev, true},
		{"missing device", metal, filepath.Join(dir, "absent"), true},
		{"read-only device", metal, roDev, os.Geteuid() != 0},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := kvmAutoEligible(tc.cpuinfo, tc.dev)
			if got := errors.Is(err, errKVMSkipped); got != tc.wantSkip {
				t.Fatalf("kvmAutoEligible = %v, want skip=%v", err, tc.wantSkip)
			}
		})
	}
}
