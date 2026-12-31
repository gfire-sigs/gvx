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

package fsutil

import (
	"z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/safemem"
	"z.gfire.dev/gvx/pkg/sentry/memmap"
	"z.gfire.dev/gvx/pkg/sentry/pgalloc"
)

// Reserve allocates zeroed backing for gaps in the page-aligned range mr.
// allocated reports each newly backed range, including any partial allocation
// before an error. It must not mutate s.
func (s *FileRangeSet) Reserve(ctx context.Context, mr memmap.MappableRange, mf *pgalloc.MemoryFile, opts pgalloc.AllocOpts, allocated func(memmap.MappableRange)) (uint64, error) {
	return s.fill(ctx, mr, mr, 0, mf, opts, nil, allocated)
}

// ZeroPartialPage zeroes the given bytes if the containing page is allocated.
//
// Preconditions: mr is nonempty and wholly contained in one page.
func (s *FileRangeSet) ZeroPartialPage(mr memmap.MappableRange, mf *pgalloc.MemoryFile) error {
	seg := s.FindSegment(mr.Start)
	if !seg.Ok() {
		return nil
	}
	ims, err := mf.MapInternal(seg.FileRangeOf(mr), hostarch.Write)
	if err != nil {
		return err
	}
	if mf.IsDiskBacked() {
		// A logically allocated page may still fault if its host storage
		// has not been committed and the backing filesystem is full.
		for ; !ims.IsEmpty(); ims = ims.Tail() {
			if _, err := safemem.Zero(safemem.BlockFromUnsafeSlice(ims.Head().ToSlice())); err != nil {
				return linuxerr.EIO
			}
		}
		return nil
	}
	_, err = safemem.ZeroSeq(ims)
	return err
}
