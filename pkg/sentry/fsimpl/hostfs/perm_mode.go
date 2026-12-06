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

package hostfs

import "fmt"

// PermMode selects how hostfs persists file permissions and ownership.
type PermMode string

const (
	// PermVirtual keeps host files owner-only (0600/0700) and stores guest
	// POSIX permissions, ownership, virtual symlinks, and metadata in
	// .gvx_meta. It is the default when PermMode is empty.
	PermVirtual PermMode = "virtual"

	// PermHost passes guest file creation modes, chmod, and chown directly to
	// the host Unix filesystem without reading or writing .gvx_meta. S_ISUID
	// is always stripped; S_ISGID and sticky are permitted only on
	// directories. Unsupported on Windows and single-file mounts.
	PermHost PermMode = "host"
)

// parsePermMode validates and normalizes mode. An empty mode selects
// PermVirtual.
func parsePermMode(mode PermMode) (PermMode, error) {
	switch mode {
	case "", PermVirtual:
		return PermVirtual, nil
	case PermHost:
		return PermHost, nil
	default:
		return "", fmt.Errorf("hostfs: unsupported PermMode %q (want %q or %q)", mode, PermVirtual, PermHost)
	}
}

// sanitizeHostMode strips unsafe special mode bits before writing a mode to
// the host filesystem in PermHost mode. S_ISUID is always cleared; S_ISGID and
// sticky bits are preserved only on directories.
func sanitizeHostMode(mode uint32, isDir bool) uint32 {
	if isDir {
		return mode & 0o3777
	}
	return mode & 0o0777
}
