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

// xattrSELinux is the extended attribute that holds the SELinux label of a file.
//
// The file systems run their file write permission check before the owner rule
// of CheckXattrPermissions. A caller without write permission on the file gets
// EACCES, although Linux skips that check for security.* names.
// A gofer mount still refuses every security.* write.
const xattrSELinux = "security.selinux"
