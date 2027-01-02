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

// FilesystemTypes returns a copy of every registered filesystem type keyed by
// its registered name. Unlike GenerateProcFilesystems, it includes types
// registered without AllowUserList. One FilesystemType can appear under
// several names.
func (vfs *VirtualFilesystem) FilesystemTypes() map[string]FilesystemType {
	vfs.fsTypesMu.RLock()
	defer vfs.fsTypesMu.RUnlock()
	types := make(map[string]FilesystemType, len(vfs.fsTypes))
	for name, rft := range vfs.fsTypes {
		types[name] = rft.fsType
	}
	return types
}
