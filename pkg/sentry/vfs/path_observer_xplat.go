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

package vfs

import (
	"context"
	"sync/atomic"
)

// PathObserver learns which file systems a path resolution reads. A path can
// cross a mount point, follow an absolute symlink, or leave a mount through
// "..", so the system call arguments do not name these file systems.
//
// The methods run on the goroutine of the resolution, with the context of
// the operation. They must not block and must not start a path resolution.
type PathObserver interface {
	// PathSwitched runs when a resolution leaves the file system from and
	// continues in the file system to. It runs before any operation in to.
	PathSwitched(ctx context.Context, from, to *Filesystem)

	// PathResolved runs when a resolution ends. fs is the file system that
	// received the operation of the resolution.
	PathResolved(ctx context.Context, fs *Filesystem)
}

// pathObserver is the observer of every VirtualFilesystem of the process.
var pathObserver atomic.Pointer[PathObserver]

// SetPathObserver sets the observer of every path resolution of the process.
// The observer stays for the life of the process, so it must find the
// sandbox of a resolution from the context.
func SetPathObserver(o PathObserver) {
	pathObserver.Store(&o)
}

// observeSwitch reports a change of the mount of rp since from.
func (rp *ResolvingPath) observeSwitch(ctx context.Context, from *Mount) {
	o := pathObserver.Load()
	if o == nil || from == nil || rp.mount == nil || from.fs == rp.mount.fs {
		return
	}
	(*o).PathSwitched(ctx, from.fs, rp.mount.fs)
}

// observeEnd reports the end of the resolution of rp.
func (rp *ResolvingPath) observeEnd(ctx context.Context) {
	o := pathObserver.Load()
	if o == nil || rp.mount == nil {
		return
	}
	(*o).PathResolved(ctx, rp.mount.fs)
}
