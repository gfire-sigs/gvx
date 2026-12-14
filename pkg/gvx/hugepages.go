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

const (
	// HugepagesEnv selects how the Sentry memory file uses host transparent
	// huge pages. "auto" (default) follows the host THP policy of runsc. "on"
	// requests huge pages whenever shmem allows them. "off" disables them.
	HugepagesEnv = "GVX_HUGEPAGES"

	thpSysfsDir       = "/sys/kernel/mm/transparent_hugepage/"
	maxTHPOptionBytes = 4096
	maxTHPTokenLen    = 32
	maxHugePageBytes  = 2 << 20
)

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

// warmHostTHP populates the pre-lockdown host THP cache so later sandboxes in
// the same process see the host policy even if the first sandbox disabled it.
func warmHostTHP() {
	_ = cachedHostTHP()
}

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

func isTHPTokenChar(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_' || c == '+' || c == '-'
}

// parseTHPOption returns the single bracketed option of a THP sysfs file, such
// as "advise" from "always within_size [advise] never deny force".
func parseTHPOption(s string) string {
	var found string
	for f := range strings.FieldsSeq(s) {
		if len(f) <= 2 || f[0] != '[' || f[len(f)-1] != ']' {
			continue
		}
		tok := f[1 : len(f)-1]
		if len(tok) > maxTHPTokenLen || found != "" {
			return ""
		}
		for i := range len(tok) {
			if !isTHPTokenChar(tok[i]) {
				return ""
			}
		}
		found = tok
	}
	return found
}

func applyNoHugepageIfHostForcesShmem(thp hostTHP, opts *pgalloc.MemoryFileOpts) {
	if thp.ShmemEnabled == "always" || thp.ShmemEnabled == "within_size" {
		opts.AdviseNoHugepage = true
	}
}

// configureMemoryFileHugepages applies host transparent huge page options to
// opts on Linux hosts with matching page size and huge pages of at most 2 MiB.
// Non-Linux hosts skip sysfs reads and log nothing.
func configureMemoryFileHugepages(opts *pgalloc.MemoryFileOpts) {
	if runtime.GOOS != "linux" {
		return
	}
	thp := currentHostTHP()
	if hostPageSize := os.Getpagesize(); hostPageSize != int(hostarch.PageSize) {
		applyNoHugepageIfHostForcesShmem(thp, opts)
		log.Infof("gvx: memory file huge pages off: host page size %d differs from guest page size %d", hostPageSize, hostarch.PageSize)
		return
	}
	if hostarch.HugePageSize > maxHugePageBytes {
		applyNoHugepageIfHostForcesShmem(thp, opts)
		log.Infof("gvx: memory file huge pages off: huge page size %d exceeds %d", hostarch.HugePageSize, maxHugePageBytes)
		return
	}
	reason, warn := hugepageOpts(os.Getenv(HugepagesEnv), thp, opts)
	if warn {
		log.Warningf("gvx: memory file huge pages %s", reason)
		return
	}
	log.Infof("gvx: memory file huge pages %s", reason)
}

// hugepageOpts sets the huge page fields of opts for mode and thp. It returns
// a short log reason and whether to log a warning. The "auto" policy matches
// runsc createMemoryFile. With shmem_enabled=advise it declines when defrag is
// madvise or defer+madvise to avoid direct compaction stalls.
func hugepageOpts(mode string, thp hostTHP, opts *pgalloc.MemoryFileOpts) (string, bool) {
	mode = strings.ToLower(strings.TrimSpace(mode))
	switch mode {
	case "off":
		applyNoHugepageIfHostForcesShmem(thp, opts)
		return "off: " + HugepagesEnv + "=off", false
	case "", "auto", "on":
	default:
		applyNoHugepageIfHostForcesShmem(thp, opts)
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
	case "never", "deny":
		return "off: shmem_enabled=" + thp.ShmemEnabled, false
	case "":
		return "off: shmem_enabled unknown", false
	default:
		return fmt.Sprintf("off: shmem_enabled=%q", thp.ShmemEnabled), false
	}
}

func adviseHugepageOpts(mode, defrag string, opts *pgalloc.MemoryFileOpts) string {
	switch defrag {
	case "always", "defer", "never":
		opts.ExpectHugepages = true
		opts.AdviseHugepage = true
		return "on: shmem_enabled=advise, defrag=" + defrag
	case "madvise", "defer+madvise":
		if mode != "on" {
			return "off: shmem_enabled=advise, defrag=" + defrag + " (set " + HugepagesEnv + "=on to override)"
		}
		opts.ExpectHugepages = true
		opts.AdviseHugepage = true
		return "on: shmem_enabled=advise, defrag=" + defrag
	default:
		if mode != "on" {
			return "off: shmem_enabled=advise, defrag unknown"
		}
		opts.ExpectHugepages = true
		opts.AdviseHugepage = true
		if defrag == "" {
			return "on: shmem_enabled=advise, defrag=unknown"
		}
		return fmt.Sprintf("on: shmem_enabled=advise, defrag=%q", defrag)
	}
}
