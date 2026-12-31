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

package erofs

// ImmutableReadOnly reports that an EROFS image mapping is read-only and
// immutable for the lifetime of the filesystem instance. Hypervisor backends
// use this to map image pages without write access. A backend that must copy
// them retains the copies in a bounded LRU cache across AddressSpace releases.
func (*imageMemmapFile) ImmutableReadOnly() bool { return true }

// NoPosixACL reports that EROFS images never carry POSIX ACL extended
// attributes, allowing overlayfs to skip redundant GetPosixACLAt lookups.
func (*filesystem) NoPosixACL() bool { return true }

// ImmutableReadOnly reports that EROFS inodes never change metadata after
// mount, allowing overlayfs to cache lower-layer Statx results.
func (*filesystem) ImmutableReadOnly() bool { return true }
