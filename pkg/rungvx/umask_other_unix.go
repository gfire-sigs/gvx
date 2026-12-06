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

//go:build !linux && !windows

package rungvx

import (
	"sync"
	"syscall"
)

var hostUmaskMu sync.Mutex

// hostProcessUmask returns the current host process file mode creation mask.
// Non-Linux Unix hosts lack a lock-free query API, so this temporarily swaps
// the process-wide mask to fail-closed 0077 while serialized by hostUmaskMu.
// Concurrent goroutines outside hostProcessUmask that create host files during
// CLI flag parsing could observe the transient 0077 mask; pkg/gvx never calls
// syscall.Umask directly.
func hostProcessUmask() uint32 {
	hostUmaskMu.Lock()
	defer hostUmaskMu.Unlock()
	old := syscall.Umask(0o077)
	syscall.Umask(old)
	return uint32(old) & 0o777
}
