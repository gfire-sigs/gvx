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

// SyncSkipper is an optional interface of a FilesystemImpl. It is for a file
// system that keeps all its data in other file systems.
type SyncSkipper interface {
	// SkipSync reports that sync(2) can leave out this file system, because
	// it also syncs the file systems below. syncfs(2) still syncs it. This is
	// SB_I_SKIP_SYNC of Linux.
	SkipSync() bool
}

// syncs reports whether sync(2) must call Sync of impl.
func syncs(impl FilesystemImpl) bool {
	s, ok := impl.(SyncSkipper)
	return !ok || !s.SkipSync()
}
