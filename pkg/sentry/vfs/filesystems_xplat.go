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

// GetFilesystemsFunc is GetFilesystems for the file systems whose
// implementation satisfies match. It takes no reference on the other ones, so
// an umount of them still releases them before it returns. match runs with an
// internal lock and must not call vfs.
func (vfs *VirtualFilesystem) GetFilesystemsFunc(match func(FilesystemImpl) bool) []*Filesystem {
	var fss []*Filesystem
	vfs.filesystemsMu.Lock()
	defer vfs.filesystemsMu.Unlock()
	for fs := range vfs.filesystems {
		if match(fs.impl) && fs.TryIncRef() {
			fss = append(fss, fs)
		}
	}
	return fss
}
