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

import (
	"fmt"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/sentry/kernel/auth"
)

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

	// PermCaller is PermHost for modes, but every guest user owns every file:
	// stat reports the caller as the owner, permission checks use the owner
	// bits, and chown succeeds without an effect. The host files keep the
	// owner of the sandbox process. Containers that run as any user can then
	// share a directory with the host user.
	PermCaller PermMode = "caller"
)

// owner returns the owner of e for creds.
func (i *inode) owner(creds *auth.Credentials, e entry) (auth.KUID, auth.KGID) {
	if i.fs.ws.callerOwns {
		return creds.EffectiveKUID, creds.EffectiveKGID
	}
	return auth.KUID(e.attr.UID), auth.KGID(e.attr.GID)
}

// callerStat replaces the owner in stat if every guest user owns every file.
func (i *inode) callerStat(creds *auth.Credentials, stat *linux.Statx) {
	if i.fs.ws.callerOwns {
		stat.UID, stat.GID = uint32(creds.EffectiveKUID), uint32(creds.EffectiveKGID)
	}
}

// parsePermMode validates and normalizes mode. An empty mode selects
// PermVirtual. PermCaller stores permissions as PermHost does;
// Workspace.callerOwns keeps the difference.
func parsePermMode(mode PermMode) (PermMode, error) {
	switch mode {
	case "", PermVirtual:
		return PermVirtual, nil
	case PermHost, PermCaller:
		return PermHost, nil
	default:
		return "", fmt.Errorf("hostfs: unsupported PermMode %q (want %q, %q, or %q)", mode, PermVirtual, PermHost, PermCaller)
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
