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
	"runtime"
	"strings"

	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/log"
	"z.gfire.dev/gvx/pkg/sentry/memmap"
	"z.gfire.dev/gvx/pkg/sentry/pgalloc"
	"z.gfire.dev/gvx/pkg/sentry/usage"
)

// DirectMmapEnv set to "off", "0", or "false" makes read-only mappings of host
// files use the chunk cache instead of mapping the host file directly.
const DirectMmapEnv = "GVX_DIRECT_MMAP"

// sharedChunkMemory is true on Linux, Android, and Windows, and false on macOS.
// Linux, Android, and Windows systrap platforms map writable guest pages by the
// host descriptor or handle of the memory file, whereas macOS platforms map
// guest pages by host pointer.
const sharedChunkMemory = runtime.GOOS == "linux" || runtime.GOOS == "android" || runtime.GOOS == "windows"

// parseDirectMmapEnv interprets GVX_DIRECT_MMAP. Empty, "on", "1", and "true"
// enable direct mmap. "off", "0", and "false" disable it. Unrecognized values
// disable it and return warn=true.
func parseDirectMmapEnv(raw string) (enabled bool, warn bool) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", "on", "1", "true":
		return true, false
	case "off", "0", "false":
		return false, false
	default:
		return false, true
	}
}

// directMmapEnabled reports whether hostfs workspaces of s may map host files
// directly for read-only and private mappings. It disables direct mmap on
// non-Linux hosts, 16 KiB hosts, forced systrap sub-block mode (composite
// pages copy from host files without safecopy), and KVM (precommit touches
// host mappings without safecopy).
func (s *Sandbox) directMmapEnabled() bool {
	if runtime.GOOS != "linux" && runtime.GOOS != "android" {
		return false
	}
	if os.Getpagesize() != int(hostarch.PageSize) {
		return false
	}
	if s.platName == string(PlatformKVM) {
		return false
	}
	if os.Getenv("GVX_SYSTRAP_SUBBLOCKS") == "1" {
		return false
	}
	raw := os.Getenv(DirectMmapEnv)
	enabled, warn := parseDirectMmapEnv(raw)
	if warn {
		log.Warningf("gvx: hostfs direct mmap off: unknown %s value %q", DirectMmapEnv, strings.TrimSpace(raw))
	}
	return enabled
}

// AllocateChunk implements hostfs.ChunkMemory.
func (m *memoryFileChunks) AllocateChunk(length uint64) (memmap.FileRange, error) {
	return m.Allocate(length, pgalloc.AllocOpts{Kind: usage.Anonymous})
}

// attachChunkMemory moves the chunks of mapped files into the kernel memory
// file when the platform needs it, and configures hostfs direct mmap for each
// workspace. It covers every bind mount, hostfs volume, and ext4lite volume.
// It must run before the first mapping.
func (s *Sandbox) attachChunkMemory() {
	directMmap := s.directMmapEnabled()
	for _, ws := range s.workspaces {
		ws.SetDirectMmap(directMmap)
	}
	if !sharedChunkMemory || s.memFile == nil {
		return
	}
	chunks := &memoryFileChunks{MemoryFile: s.memFile}
	for _, ws := range s.workspaces {
		ws.SetChunkMemory(chunks)
	}
	for _, vol := range s.volumes {
		vol.SetChunkMemory(chunks)
	}
	if s.rootVolume != nil {
		s.rootVolume.SetChunkMemory(chunks)
	}
}
