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

package mm

import (
	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/sentry/memmap"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
)

// MadviseRemove punches holes in the backing files of shared mappings.
// Like msync, it processes mapped ranges on both sides of a gap before
// reporting ENOMEM. Each iteration looks up the next VMA afresh because
// filesystem operations and the final file release must run without mappingMu.
//
// +checklocksexclude:mm.mappingMu
// +checklocksexclude:mm.activeMu
func (mm *MemoryManager) MadviseRemove(ctx context.Context, addr hostarch.Addr, length uint64) error {
	ar, err := madviseAddrRange(hostarch.UntaggedUserAddr(addr), length)
	if err != nil {
		return err
	}
	var gap bool
	for ar.Start < ar.End {
		mm.mappingMu.RLock()
		seg := mm.vmas.LowerBoundSegment(ar.Start)
		if !seg.Ok() || seg.Start() >= ar.End {
			mm.mappingMu.RUnlock()
			return linuxerr.ENOMEM
		}
		gap = gap || ar.Start < seg.Start()
		part := seg.Range().Intersect(ar)
		file, mr, err := removeTargetLocked(seg, part)
		mm.mappingMu.RUnlock()
		if err != nil {
			return err
		}
		err = file.Allocate(ctx, linux.FALLOC_FL_PUNCH_HOLE|linux.FALLOC_FL_KEEP_SIZE, mr.Start, mr.Length())
		file.DecRef(ctx)
		if err != nil {
			return err
		}
		ar.Start = part.End
	}
	if gap {
		return linuxerr.ENOMEM
	}
	return nil
}

// removeTargetLocked returns a referenced file and the file offsets to punch.
// The caller holds mappingMu for reading. Linux checks VM_MAYWRITE, so a
// temporary mprotect(PROT_READ) does not revoke a shared writer's access.
func removeTargetLocked(seg vmaIterator, part hostarch.AddrRange) (*vfs.FileDescription, memmap.MappableRange, error) {
	v := seg.ValuePtr()
	if v.mlockMode != memmap.MLockNone || v.mappable == nil || v.id == nil {
		return nil, memmap.MappableRange{}, linuxerr.EINVAL
	}
	if !v.canWriteMappableLocked() {
		return nil, memmap.MappableRange{}, linuxerr.EACCES
	}
	file, ok := v.id.(*vfs.FileDescription)
	if !ok || !file.SupportsFallocateModes() {
		return nil, memmap.MappableRange{}, linuxerr.EOPNOTSUPP
	}
	file.IncRef()
	return file, seg.mappableRangeOf(part), nil
}
