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

package gvx

import (
	"fmt"
	"os"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"

	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/hostlockdown"
	"z.gfire.dev/gvx/pkg/log"
	"z.gfire.dev/gvx/pkg/sentry/pgalloc"
)

// HugepagesEnv selects how the Sentry memory file uses host transparent huge
// pages. "auto" (default) follows the host THP policy of runsc. "on" requests
// huge pages whenever shmem allows them, and "off" never requests them.
const HugepagesEnv = "GVX_HUGEPAGES"

const thpSysfsDir = "/sys/kernel/mm/transparent_hugepage/"

// hostTHP holds the selected host THP options for shmem and defrag. An empty
// field means the value could not be read.
type hostTHP struct {
	ShmemEnabled string
	Defrag       string
}

// cachedHostTHP caches the pre-lockdown host THP sysfs probe so subsequent
// sandboxes in the same process do not hit seccomp EPERM on openat.
var cachedHostTHP = sync.OnceValue(readHostTHPPreLockdown)

// hostTHPOverride lets tests replace the host THP source without data races.
var hostTHPOverride atomic.Pointer[func() hostTHP]

func currentHostTHP() hostTHP {
	if fn := hostTHPOverride.Load(); fn != nil {
		return (*fn)()
	}
	return cachedHostTHP()
}

// readHostTHPPreLockdown reads host THP settings from sysfs before lockdown.
func readHostTHPPreLockdown() hostTHP {
	if runtime.GOOS != "linux" || hostlockdown.IsLockedDown() {
		return hostTHP{}
	}
	return readHostTHP()
}

// readHostTHP reads the host THP settings from sysfs.
func readHostTHP() hostTHP {
	return hostTHP{
		ShmemEnabled: readTHPOption(thpSysfsDir + "shmem_enabled"),
		Defrag:       readTHPOption(thpSysfsDir + "defrag"),
	}
}

func readTHPOption(path string) string {
	b, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	return parseTHPOption(string(b))
}

// parseTHPOption returns the bracketed option of a THP sysfs file, such as
// "advise" from "always within_size [advise] never deny force".
func parseTHPOption(s string) string {
	for f := range strings.FieldsSeq(s) {
		if len(f) > 2 && f[0] == '[' && f[len(f)-1] == ']' {
			return f[1 : len(f)-1]
		}
	}
	return ""
}

// configureMemoryFileHugepages applies host transparent huge page options to
// opts on Linux hosts whose page size matches hostarch.PageSize. Non-Linux
// hosts (including Android) skip sysfs reads and log nothing.
func configureMemoryFileHugepages(opts *pgalloc.MemoryFileOpts) {
	if runtime.GOOS != "linux" {
		return
	}
	if hostPageSize := os.Getpagesize(); hostPageSize != int(hostarch.PageSize) {
		log.Infof("gvx: memory file huge pages off: host page size %d differs from guest page size %d", hostPageSize, hostarch.PageSize)
		return
	}
	mode := strings.ToLower(strings.TrimSpace(os.Getenv(HugepagesEnv)))
	switch mode {
	case "off":
		log.Infof("gvx: memory file huge pages off: %s=off", HugepagesEnv)
		return
	case "", "auto", "on":
	default:
		log.Warningf("gvx: memory file huge pages off: unknown %s value %q", HugepagesEnv, mode)
		return
	}
	reason, _ := hugepageOpts(mode, currentHostTHP(), opts)
	log.Infof("gvx: memory file huge pages %s", reason)
}

// hugepageOpts sets the huge page fields of opts for the given mode and host
// settings and returns a short log reason plus a warning flag. The "auto"
// policy matches runsc createMemoryFile. With shmem_enabled=advise it declines
// when defrag is madvise or defer+madvise, because MADV_HUGEPAGE allocations
// can stall in direct compaction. "on" accepts that risk.
func hugepageOpts(mode string, thp hostTHP, opts *pgalloc.MemoryFileOpts) (string, bool) {
	mode = strings.ToLower(strings.TrimSpace(mode))
	switch mode {
	case "off":
		return "off: " + HugepagesEnv + "=off", false
	case "", "auto", "on":
	default:
		return fmt.Sprintf("off: unknown %s value %q", HugepagesEnv, mode), true
	}
	switch thp.ShmemEnabled {
	case "always", "within_size":
		// memfds default to huge pages; small allocations ask for small ones.
		opts.ExpectHugepages = true
		opts.AdviseNoHugepage = true
		return "on: shmem_enabled=" + thp.ShmemEnabled, false
	case "force":
		opts.ExpectHugepages = true
		return "on: shmem_enabled=force", false
	case "advise":
		return adviseHugepageOpts(mode, thp.Defrag, opts), false
	case "":
		return "off: shmem_enabled unknown", false
	default:
		return "off: shmem_enabled=" + thp.ShmemEnabled, false
	}
}

func adviseHugepageOpts(mode, defrag string, opts *pgalloc.MemoryFileOpts) string {
	switch defrag {
	case "always", "defer", "never":
	case "madvise", "defer+madvise":
		if mode != "on" {
			return "off: shmem_enabled=advise, defrag=" + defrag + " (set " + HugepagesEnv + "=on to override)"
		}
	default:
		if mode != "on" {
			return "off: shmem_enabled=advise, defrag unknown"
		}
	}
	opts.ExpectHugepages = true
	opts.AdviseHugepage = true
	if defrag == "" {
		defrag = "unknown"
	}
	return "on: shmem_enabled=advise, defrag=" + defrag
}
