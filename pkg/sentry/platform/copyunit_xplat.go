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

package platform

// CopyUnitPlatform is an optional interface of a Platform. A platform
// implements it when AddressSpace.MapFile maps a small range at a low cost. The
// memory manager then breaks copy-on-write in small units, so that processes
// keep more of the memory that they share after a fork.
type CopyUnitPlatform interface {
	// CopyUnit returns the alignment of the range that one write fault copies.
	// The value is a power-of-2 multiple of hostarch.PageSize, and at most
	// hostarch.HugePageSize. The value 0 selects hostarch.HugePageSize. The
	// result does not change while the platform runs.
	CopyUnit() uint64
}
