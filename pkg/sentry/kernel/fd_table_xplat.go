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

package kernel

import (
	"z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
)

// TryDecRefNotLast drops one reference of f unless it is the last. It
// returns false, and changes nothing, when f holds one real reference or
// none. A caller that must not close every descriptor of f inline uses it
// and hands the last reference to a goroutine that may block. Unlike
// DecRef, it writes no reference log; FDTableenableLogging is a false
// constant.
func (f *FDTable) TryDecRefNotLast() bool {
	for {
		v := f.refCount.Load()
		// The low 32 bits count real references; the high bits count
		// speculative TryIncRef references (fd_table_refs.go).
		if int32(v) <= 1 {
			return false
		}
		if f.refCount.CompareAndSwap(v, v-1) {
			return true
		}
	}
}

// RemoveCond atomically removes fd from f if fd is present and allow(file)
// returns true. On removal, the table's reference on the returned
// FileDescription is transferred to the caller, which must call DecRef. When
// fd is absent or allow returns false, f is left unchanged and RemoveCond
// returns (nil, false).
//
// Preconditions: allow runs while f.mu is held and must not acquire FDTable
// locks or block.
func (f *FDTable) RemoveCond(ctx context.Context, fd int32, allow func(*vfs.FileDescription) bool) (*vfs.FileDescription, bool) {
	if fd < 0 {
		return nil, false
	}

	f.mu.Lock()
	file, _, _ := f.get(fd)
	if file == nil || (allow != nil && !allow(file)) {
		f.mu.Unlock()
		return nil, false
	}
	df := f.set(fd, nil, FDFlags{})
	if df != nil {
		f.fdBitmap.Remove(uint32(fd))
	}
	f.mu.Unlock()

	if df != nil {
		f.fileUnlock(ctx, df)
		return df, true
	}
	return nil, false
}
