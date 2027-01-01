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

// SupportsFallocateModes reports whether the implementation validates
// nonzero modes. Other implementations could interpret a punch as an
// allocation, so neither fallocate nor MADV_REMOVE may forward it to them.
func (fd *FileDescription) SupportsFallocateModes() bool {
	_, ok := fd.impl.(interface{ ServesFallocateModes() })
	return ok
}

// TryDecRefNotLast drops one reference of fd unless it is the last. It
// returns false, and changes nothing, when fd holds one real reference or
// none. It never runs Release, so a goroutine that must not block may call
// it and hand a last reference to one that may. Unlike DecRef, it writes no
// reference log, so this sibling file needs no import beyond the vfs
// package. FileDescriptionenableLogging is a false constant.
func (fd *FileDescription) TryDecRefNotLast() bool {
	for {
		v := fd.FileDescriptionRefs.refCount.Load()
		// The low 32 bits count real references; the high bits count
		// speculative TryIncRef references (file_description_refs.go).
		if int32(v) <= 1 {
			return false
		}
		if fd.FileDescriptionRefs.refCount.CompareAndSwap(v, v-1) {
			return true
		}
	}
}
