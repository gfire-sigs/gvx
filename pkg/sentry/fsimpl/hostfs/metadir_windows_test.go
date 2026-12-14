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

//go:build windows

package hostfs

import (
	"errors"
	"os"
	"testing"

	"golang.org/x/sys/windows"
)

func TestWrapMetaLockOpenErrorWindowsStatus(t *testing.T) {
	for _, tc := range []struct {
		name         string
		rawErr       error
		externalMeta bool
		wantSentinel bool
		wantPerm     bool
	}{
		{name: "STATUS_ACCESS_DENIED", rawErr: windows.STATUS_ACCESS_DENIED, wantSentinel: true, wantPerm: true},
		{name: "STATUS_PRIVILEGE_NOT_HELD", rawErr: windows.STATUS_PRIVILEGE_NOT_HELD, wantSentinel: true},
		{name: "STATUS_MEDIA_WRITE_PROTECTED", rawErr: windows.STATUS_MEDIA_WRITE_PROTECTED, wantSentinel: true},
		{name: "ERROR_WRITE_PROTECT", rawErr: windows.ERROR_WRITE_PROTECT, wantSentinel: true},
		{name: "STATUS_ACCESS_DENIED external", rawErr: windows.STATUS_ACCESS_DENIED, externalMeta: true, wantPerm: true},
		{name: "STATUS_MEDIA_WRITE_PROTECTED external", rawErr: windows.STATUS_MEDIA_WRITE_PROTECTED, externalMeta: true},
		{name: "STATUS_FILE_IS_A_DIRECTORY", rawErr: windows.STATUS_FILE_IS_A_DIRECTORY, wantSentinel: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cause := hostError("open", MetaLockFileName, tc.rawErr)
			wrapped := wrapMetaLockOpenError(cause, tc.externalMeta)
			if !errors.Is(wrapped, tc.rawErr) {
				t.Fatalf("wrapped error %v lost cause %v", wrapped, tc.rawErr)
			}
			if tc.wantPerm && !errors.Is(wrapped, os.ErrPermission) {
				t.Errorf("errors.Is(%v, os.ErrPermission) = false, want true", wrapped)
			}
			if got := errors.Is(wrapped, ErrMetaDirNotWritable); got != tc.wantSentinel {
				t.Errorf("errors.Is(%v, ErrMetaDirNotWritable) = %t, want %t", wrapped, got, tc.wantSentinel)
			}
		})
	}
}
