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
)

// TestDirentBufferSize checks that one getdents buffer holds the largest
// directory record, and that Linux keeps it small enough for the NFS client to
// see lstats between reads.
func TestDirentBufferSize(t *testing.T) {
	// A linux_dirent64 record: 19 bytes of header, a 255-byte name, its NUL,
	// rounded up to 8 bytes.
	const maxRecord = 280
	if direntBufferSize < maxRecord {
		t.Fatalf("direntBufferSize = %d, below one maximal record (%d)", direntBufferSize, maxRecord)
	}
	if runtime.GOOS == "linux" && direntBufferSize > 8*1024 {
		t.Fatalf("direntBufferSize = %d on linux, want at most 8 KiB", direntBufferSize)
	}
}
