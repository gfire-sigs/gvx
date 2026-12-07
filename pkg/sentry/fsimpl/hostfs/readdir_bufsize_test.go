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

//go:build !windows

package hostfs

import (
	"runtime"
	"testing"
	"unsafe"

	"z.gfire.dev/gvx/internal/xsys/unix"
)

// TestDirentBufferSize checks that one getdents buffer holds the largest
// directory record of the host OS, and that Linux keeps it small enough for
// the NFS client to see lstats between reads.
func TestDirentBufferSize(t *testing.T) {
	maxRecord := int(unsafe.Sizeof(unix.Dirent{}))
	if direntBufferSize < maxRecord {
		t.Fatalf("direntBufferSize = %d, below one maximal host dirent (%d)", direntBufferSize, maxRecord)
	}
	if runtime.GOOS == "linux" && direntBufferSize > 8*1024 {
		t.Fatalf("direntBufferSize = %d on linux, want at most 8 KiB", direntBufferSize)
	}
}
