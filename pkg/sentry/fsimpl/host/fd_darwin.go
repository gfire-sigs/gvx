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

//go:build darwin

package host

import (
	"z.gfire.dev/gvx/internal/xsys/unix"
	"z.gfire.dev/gvx/pkg/abi/linux"
)

func isHostFDNotifiable(fd int, fileType linux.FileMode) bool {
	switch fileType {
	case linux.S_IFIFO:
		return true
	case linux.S_IFCHR:
		return IsTTY(fd)
	default:
		return false
	}
}

func (i *inode) retryShortPipeWrite() bool {
	return i.epollable && i.ftype == unix.S_IFIFO
}

// IsTTY returns whether the given file descriptor is a terminal.
func IsTTY(fd int) bool {
	_, err := unix.IoctlGetTermios(fd, unix.TIOCGETA)
	return err == nil
}

func hostStatusFlagsToLinux(flags uint32) uint32 {
	// The access mode values agree; status flags have different bit positions.
	out := flags & unix.O_ACCMODE
	if flags&unix.O_NONBLOCK != 0 {
		out |= linux.O_NONBLOCK
	}
	if flags&unix.O_APPEND != 0 {
		out |= linux.O_APPEND
	}
	if flags&unix.O_DSYNC != 0 {
		out |= linux.O_DSYNC
	}
	if flags&unix.O_SYNC != 0 {
		out |= linux.O_SYNC | linux.O_DSYNC
	}
	return out
}
