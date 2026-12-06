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

package overlay

import (
	"testing"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/sentry/kernel/auth"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
)

func scratchTestDentry(scratch bool, mode linux.FileMode, uid uint32) *dentry {
	d := &dentry{fs: &filesystem{opts: FilesystemOptions{Scratch: scratch}}}
	d.mode.Store(uint32(mode))
	d.uid.Store(uid)
	d.gid.Store(0)
	return d
}

func TestScratchGrantsWriteOnly(t *testing.T) {
	ns := auth.NewRootUserNamespace()
	user := auth.NewUserCredentials(1000, 1000, nil, nil, ns)
	for _, tc := range []struct {
		name    string
		scratch bool
		mode    linux.FileMode
		ats     vfs.AccessTypes
		wantErr bool
	}{
		{"default denies write to root dir", false, linux.ModeDirectory | 0o2755, vfs.MayWrite | vfs.MayExec, true},
		{"scratch allows write to root dir", true, linux.ModeDirectory | 0o2755, vfs.MayWrite | vfs.MayExec, false},
		{"scratch allows write to read-only file", true, linux.ModeRegular | 0o444, vfs.MayWrite, false},
		{"scratch keeps read check", true, linux.ModeRegular | 0o600, vfs.MayRead, true},
		{"scratch keeps read check with write", true, linux.ModeRegular | 0o600, vfs.MayRead | vfs.MayWrite, true},
		{"scratch keeps exec check", true, linux.ModeDirectory | 0o700, vfs.MayWrite | vfs.MayExec, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := scratchTestDentry(tc.scratch, tc.mode, 0)
			err := d.checkPermissions(user, tc.ats)
			if (err != nil) != tc.wantErr {
				t.Fatalf("checkPermissions = %v, wantErr %v", err, tc.wantErr)
			}
		})
	}
}

func TestScratchIgnoresSticky(t *testing.T) {
	ns := auth.NewRootUserNamespace()
	user := auth.NewUserCredentials(1000, 1000, nil, nil, ns)
	for _, scratch := range []bool{false, true} {
		parent := scratchTestDentry(scratch, linux.ModeDirectory|linux.ModeSticky|0o777, 0)
		child := scratchTestDentry(scratch, linux.ModeRegular|0o644, 2000)
		err := parent.mayDelete(user, child)
		if scratch && err != nil {
			t.Errorf("scratch mayDelete = %v, want nil", err)
		}
		if !scratch && err == nil {
			t.Errorf("default mayDelete = nil, want an error for another user's file in a sticky dir")
		}
	}
}
