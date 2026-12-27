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

package linux

import (
	"strings"
	"testing"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/sentry/arch"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
)

// readUnameRelease runs unameXplat on worker w and returns the release field
// of the result. The release is the third field of linux.UtsName.
func readUnameRelease(t *testing.T, w *sxWorker) string {
	t.Helper()
	var err error
	w.run(func(task *kernel.Task) {
		_, _, err = unameXplat(task, amd64Uname, arch.SyscallArguments{{Value: uintptr(w.scratch)}})
	})
	if err != nil {
		t.Fatalf("uname: %v", err)
	}
	const field = linux.UTSLen + 1
	buf := w.get(t, w.scratch, 3*field)
	return strings.TrimRight(string(buf[2*field:]), "\x00")
}

// TestUnameXplatReportsAndroidRelease checks the release of an Android guest.
func TestUnameXplatReportsAndroidRelease(t *testing.T) {
	f := newSxFixture(t, true)
	if got, want := readUnameRelease(t, f.a), "5.4.289-gvisor"; got != want {
		t.Errorf("uname release = %q, want %q", got, want)
	}
}

// TestUnameXplatReportsOtherRelease checks the release of a kernel that does
// not run an Android guest.
func TestUnameXplatReportsOtherRelease(t *testing.T) {
	f := newSxFixture(t, false)
	if got, want := readUnameRelease(t, f.a), "4.19.0-gvisor"; got != want {
		t.Errorf("uname release = %q, want %q", got, want)
	}
}
