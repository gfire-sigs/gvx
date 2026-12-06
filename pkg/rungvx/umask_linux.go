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

package rungvx

import (
	"os"
	"strings"
	"sync"
	"syscall"

	"z.gfire.dev/gvx/pkg/gvx"
)

var hostUmaskMu sync.Mutex

// hostProcessUmask returns the current host process file mode creation mask.
// It reads /proc/self/status first so concurrent goroutines never observe a
// temporary umask swap, falling back to syscall.Umask if /proc is unavailable.
func hostProcessUmask() uint32 {
	if data, err := os.ReadFile("/proc/self/status"); err == nil {
		if mask, ok := parseProcStatusUmask(string(data)); ok {
			return mask
		}
	}
	hostUmaskMu.Lock()
	defer hostUmaskMu.Unlock()
	old := syscall.Umask(0o077)
	syscall.Umask(old)
	return uint32(old) & 0o777
}

func parseProcStatusUmask(status string) (uint32, bool) {
	for _, line := range strings.Split(status, "\n") {
		rest, ok := strings.CutPrefix(line, "Umask:")
		if !ok {
			continue
		}
		mask, err := gvx.ParseUmask(strings.TrimSpace(rest))
		if err != nil {
			return 0, false
		}
		return mask, true
	}
	return 0, false
}
