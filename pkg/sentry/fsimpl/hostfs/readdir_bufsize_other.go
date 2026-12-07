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

//go:build !darwin && !windows

package hostfs

// direntBufferSize is the buffer size of one getdents call. It stays small on
// Linux so a listing alternates reads with the lstat of entries of unknown
// type. The NFS client keeps using READDIRPLUS, which brings the attributes
// with the names, only while it sees those lookups between reads. One 64 KiB
// read of a large NFSv3 directory falls back to plain READDIR, and each lstat
// then costs a GETATTR round trip.
const direntBufferSize = 8 * 1024
