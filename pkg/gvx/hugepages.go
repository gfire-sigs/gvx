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
	"os"
	"strings"

	"z.gfire.dev/gvx/pkg/sentry/pgalloc"
)

// HugepagesEnv selects how the Sentry memory file uses host transparent huge
// pages: "auto" (default) follows the host THP settings with the same policy
// as runsc, "on" requests huge pages whenever the host allows them for shmem,
// and "off" never requests them.
const HugepagesEnv = "GVX_HUGEPAGES"

const thpSysfsDir = "/sys/kernel/mm/transparent_hugepage/"

// hostTHP holds the selected host THP options for shmem and defrag. An empty
// field means the value could not be read.
type hostTHP struct {
	ShmemEnabled string
	Defrag       string
}

// hostTHPSource returns the host THP settings. Tests replace it to force the
// huge page path on hosts that do not allow it.
var hostTHPSource = readHostTHP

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
	for _, f := range strings.Fields(s) {
		if len(f) > 2 && f[0] == '[' && f[len(f)-1] == ']' {
			return f[1 : len(f)-1]
		}
	}
	return ""
}

// hugepageOpts sets the huge page fields of opts for the given mode and host
// settings and returns a short reason for the log. The "auto" policy matches
// runsc createMemoryFile: with shmem_enabled=advise it declines when defrag
// is madvise or defer+madvise, since MADV_HUGEPAGE allocations may then stall
// in direct compaction where host anonymous memory would not. "on" accepts
// that risk.
func hugepageOpts(mode string, thp hostTHP, opts *pgalloc.MemoryFileOpts) string {
	switch mode {
	case "off":
		return "off: " + HugepagesEnv + "=off"
	case "", "auto", "on":
	default:
		return "off: unknown " + HugepagesEnv + " value " + mode
	}
	switch thp.ShmemEnabled {
	case "always", "within_size":
		// memfds default to huge pages; small allocations ask for small ones.
		opts.ExpectHugepages = true
		opts.AdviseNoHugepage = true
		return "on: shmem_enabled=" + thp.ShmemEnabled
	case "force":
		opts.ExpectHugepages = true
		return "on: shmem_enabled=force"
	case "advise":
		switch thp.Defrag {
		case "always", "defer", "never":
		case "madvise", "defer+madvise":
			if mode != "on" {
				return "off: shmem_enabled=advise, defrag=" + thp.Defrag + " (set " + HugepagesEnv + "=on to override)"
			}
		default:
			if mode != "on" {
				return "off: shmem_enabled=advise, defrag unknown"
			}
		}
		opts.ExpectHugepages = true
		opts.AdviseHugepage = true
		return "on: shmem_enabled=advise, defrag=" + thp.Defrag
	case "":
		return "off: shmem_enabled unknown"
	default:
		return "off: shmem_enabled=" + thp.ShmemEnabled
	}
}
