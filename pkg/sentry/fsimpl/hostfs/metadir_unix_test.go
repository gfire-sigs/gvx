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

//go:build unix

package hostfs

import (
	"errors"
	"fmt"
	"os"
	"testing"

	"z.gfire.dev/gvx/internal/xsys/unix"
)

func TestWrapMetaLockOpenErrorUnixErrnos(t *testing.T) {
	wrapUnix := func(errno unix.Errno) error {
		return fmt.Errorf("hostfs: open %q: %w", MetaLockFileName, errno)
	}
	for _, tc := range []struct {
		name         string
		errno        unix.Errno
		externalMeta bool
		wantSentinel bool
		wantPerm     bool
	}{
		{name: "EACCES", errno: unix.EACCES, wantSentinel: true, wantPerm: true},
		{name: "EPERM", errno: unix.EPERM, wantSentinel: true, wantPerm: true},
		{name: "EROFS", errno: unix.EROFS, wantSentinel: true},
		{name: "EACCES external", errno: unix.EACCES, externalMeta: true, wantPerm: true},
		{name: "EROFS external", errno: unix.EROFS, externalMeta: true},
		{name: "EISDIR", errno: unix.EISDIR},
		{name: "EIO", errno: unix.EIO},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cause := wrapUnix(tc.errno)
			wrapped := wrapMetaLockOpenError(cause, tc.externalMeta)
			if !errors.Is(wrapped, tc.errno) {
				t.Fatalf("wrapped error %v lost errno %v", wrapped, tc.errno)
			}
			if got := errors.Is(wrapped, os.ErrPermission); got != tc.wantPerm {
				t.Errorf("errors.Is(%v, os.ErrPermission) = %t, want %t", wrapped, got, tc.wantPerm)
			}
			if got := errors.Is(wrapped, ErrMetaDirNotWritable); got != tc.wantSentinel {
				t.Errorf("errors.Is(%v, ErrMetaDirNotWritable) = %t, want %t", wrapped, got, tc.wantSentinel)
			}
		})
	}
}
