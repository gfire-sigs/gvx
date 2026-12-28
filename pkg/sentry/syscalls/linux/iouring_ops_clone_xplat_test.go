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

package linux

import (
	"fmt"
	"math"
	"testing"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/sentry/arch"
	"z.gfire.dev/gvx/pkg/sentry/iouring"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/sentry/kernel/auth"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
)

const (
	cloneReplace = linux.IORING_REGISTER_DST_REPLACE

	// noPage marks an empty slot in expectSlots.
	noPage = -1
)

// cloneRig pairs a source ring (the embedded ringRig) with a destination ring
// in the same task. Both use buffers in the same pages.
type cloneRig struct {
	*ringRig

	dst     *ringRig
	pages   hostarch.Addr
	nrPages uint64
	arg     hostarch.Addr
	sink    int32
}

// runCloneTest runs fn with a source ring that has nrPages buffers, one for
// each page, and with a destination ring that has none.
func runCloneTest(t *testing.T, name string, nrPages uint64, fn func(*cloneRig) error) {
	t.Helper()
	runRingTest(t, name, 0, func(r *ringRig) error {
		c, err := newCloneRig(r, nrPages)
		if err != nil {
			return err
		}
		if err := c.registerTagged(0, nrPages, 0); err != nil {
			return err
		}
		if err := fn(c); err != nil {
			return err
		}
		return c.dst.arena.err
	})
}

// newCloneRig adds a destination ring and nrPages pages to r.
func newCloneRig(r *ringRig, nrPages uint64) (*cloneRig, error) {
	pages, err := r.pages(nrPages)
	if err != nil {
		return nil, err
	}
	scratch := r.h.scratch + hostarch.Addr(hostarch.PageSize)
	ring, err := newTaskRingHelper(r.task, scratch, 32, 0)
	if err != nil {
		return nil, err
	}
	sink, err := createTaskRegularFD(r.task, "/clone.dat", nil)
	if err != nil {
		return nil, err
	}
	return &cloneRig{
		ringRig: r,
		dst:     &ringRig{taskRingHelper: ring, h: r.h, arena: newUserArena(r.task, scratch)},
		pages:   pages,
		nrPages: nrPages,
		arg:     hostarch.Addr(r.arena.reserve((*linux.IOUringCloneBuffers)(nil).SizeBytes())),
		sink:    sink,
	}, nil
}

// registerTagged registers pages [first, first+n) as the buffers of the ring c
// embeds. Buffer i has tag firstTag+i, or no tag when firstTag is 0.
func (c *cloneRig) registerTagged(first, n, firstTag uint64) error {
	return registerTaggedPages(c.ringRig, c.pages, first, n, firstTag)
}

func registerTaggedPages(r *ringRig, pages hostarch.Addr, first, n, firstTag uint64) error {
	var iovs, tags []byte
	for i := range n {
		iov, tag := pageIovec(pages, first+i), uint64(0)
		if firstTag != 0 {
			tag = firstTag + i
		}
		iovs = hostarch.ByteOrder.AppendUint64(iovs, iov[0])
		iovs = hostarch.ByteOrder.AppendUint64(iovs, iov[1])
		tags = hostarch.ByteOrder.AppendUint64(tags, tag)
	}
	reg := linux.IOUringRsrcRegister{Nr: uint32(n), Data: r.arena.put(iovs), Tags: r.arena.put(tags)}
	buf := make([]byte, reg.SizeBytes())
	reg.MarshalBytes(buf)
	if err := registerIOUringOp(r.task, r.ringFD, linux.IORING_REGISTER_BUFFERS2, hostarch.Addr(r.arena.put(buf)), uint32(len(buf))); err != nil {
		return fmt.Errorf("REGISTER_BUFFERS2: %w", err)
	}
	return nil
}

// cloneStep is one REGISTER_CLONE_BUFFERS call and its expected error.
type cloneStep struct {
	name string
	arg  linux.IOUringCloneBuffers
	want error
}

// expectClones runs steps on the ring dst. When SRC_REGISTERED is unset and
// SrcFD is zero, it substitutes the source ring descriptor.
func (c *cloneRig) expectClones(dst *ringRig, steps ...cloneStep) error {
	for _, s := range steps {
		if s.arg.SrcFD == 0 && s.arg.Flags&linux.IORING_REGISTER_SRC_REGISTERED == 0 {
			s.arg.SrcFD = uint32(c.ringFD)
		}
		buf := make([]byte, s.arg.SizeBytes())
		s.arg.MarshalBytes(buf)
		c.arena.overwrite(uint64(c.arg), buf)
		if err := dst.expectRegisters([]registerStep{{s.name, linux.IORING_REGISTER_CLONE_BUFFERS, c.arg, 1, s.want}}); err != nil {
			return err
		}
	}
	return nil
}

// expectSlots verifies that r's fixed buffer table matches want, where want[i]
// is the expected page index for slot i (or noPage for an empty slot), and
// that slot len(want) is out of range.
func (c *cloneRig) expectSlots(step string, r *ringRig, want ...int) error {
	for slot, wantPage := range append(want, noPage) {
		for page := range c.nrPages {
			res := errRes(linuxerr.EFAULT)
			if int(page) == wantPage {
				res = 1
			}
			write := fixedSQE(linux.IORING_OP_WRITE_FIXED, c.sink, pageIovec(c.pages, page)[0], 1, uint16(slot))
			if err := r.expect(fmt.Sprintf("%s: page %d in slot %d", step, page, slot), write, res); err != nil {
				return err
			}
		}
	}
	return nil
}

func (r *ringRig) unregisterBuffers() error {
	if err := registerIOUringOp(r.task, r.ringFD, linux.IORING_UNREGISTER_BUFFERS, 0, 0); err != nil {
		return fmt.Errorf("UNREGISTER_BUFFERS: %w", err)
	}
	return nil
}

// TestIOUringCloneBuffersSourceErrors verifies the errors before the range
// checks: argument validation, flags, destination table presence, padding, and
// source resolution, in this order.
func TestIOUringCloneBuffersSourceErrors(t *testing.T) {
	type args = linux.IOUringCloneBuffers
	const (
		noFD       = math.MaxUint32
		registered = linux.IORING_REGISTER_SRC_REGISTERED
	)
	pad := [3]uint32{0, 0, 1}
	runCloneTest(t, "iouring-clone-source", 1, func(c *cloneRig) error {
		pathFD, err := openTmpfsFileFD(c.task, "/clone.dat", linux.O_PATH)
		if err != nil {
			return err
		}
		issuer, err := newTaskRingHelper(c.task, c.h.scratch+2*hostarch.Addr(hostarch.PageSize), 8, linux.IORING_SETUP_SINGLE_ISSUER)
		if err != nil {
			return err
		}
		disabledIssuer, err := newTaskRingHelper(c.task, c.h.scratch+3*hostarch.Addr(hostarch.PageSize), 8, linux.IORING_SETUP_SINGLE_ISSUER|linux.IORING_SETUP_R_DISABLED)
		if err != nil {
			return err
		}
		// Pre-copy argument validation and SRC_REGISTERED before any
		// REGISTER_RING_FDS creates a per-task registered ring table.
		if err := c.dst.expectRegisters([]registerStep{
			{"nr_args zero", linux.IORING_REGISTER_CLONE_BUFFERS, c.arg, 0, linuxerr.EINVAL},
			{"nr_args two", linux.IORING_REGISTER_CLONE_BUFFERS, c.arg, 2, linuxerr.EINVAL},
			{"null arg", linux.IORING_REGISTER_CLONE_BUFFERS, 0, 1, linuxerr.EINVAL},
			{"unmapped arg", linux.IORING_REGISTER_CLONE_BUFFERS, hostarch.Addr(0x1000), 1, linuxerr.EFAULT},
		}); err != nil {
			return err
		}
		if err := c.expectClones(c.dst, cloneStep{"registered source without table", args{SrcFD: 0, Flags: registered}, linuxerr.EBADF}); err != nil {
			return err
		}

		// Register c.ringFD in slot 0 and leave slot 1 empty.
		ringFDs := linux.IOUringFilesUpdate{Offset: math.MaxUint32, Fds: uint64(c.ringFD)}
		buf := make([]byte, ringFDs.SizeBytes())
		ringFDs.MarshalBytes(buf)
		if n, err := registerIOUringOpN(c.task, c.ringFD, linux.IORING_REGISTER_RING_FDS, hostarch.Addr(c.arena.put(buf)), 1); err != nil || n != 1 {
			return fmt.Errorf("REGISTER_RING_FDS = (%d, %w), want 1", n, err)
		}
		if err := c.expectClones(
			c.dst,
			cloneStep{"unknown flag", args{Flags: 1 << 2}, linuxerr.EINVAL},
			cloneStep{"padding before the source", args{SrcFD: noFD, Pad: pad}, linuxerr.EINVAL},
			cloneStep{"bad descriptor", args{SrcFD: noFD, SrcOff: 1}, linuxerr.EBADF},
			cloneStep{"non-ring file", args{SrcFD: uint32(c.sink)}, linuxerr.EOPNOTSUPP},
			cloneStep{"O_PATH file", args{SrcFD: uint32(pathFD)}, linuxerr.EBADF},
			cloneStep{"registered index out of range", args{SrcFD: 16, Flags: registered}, linuxerr.EINVAL},
			cloneStep{"negative registered index", args{SrcFD: noFD, Flags: registered}, linuxerr.EINVAL},
			cloneStep{"empty registered slot", args{SrcFD: 1, Flags: registered}, linuxerr.EBADF},
			cloneStep{"SINGLE_ISSUER source of the same task", args{SrcFD: uint32(issuer.ringFD)}, linuxerr.ENXIO},
			cloneStep{"disabled SINGLE_ISSUER source", args{SrcFD: uint32(disabledIssuer.ringFD)}, linuxerr.ENXIO},
			cloneStep{"valid registered source at slot 0", args{SrcFD: 0, Flags: registered}, nil},
			cloneStep{"flag before the table", args{Flags: 1 << 2}, linuxerr.EINVAL},
			cloneStep{"table before the padding", args{SrcFD: noFD, Pad: pad}, linuxerr.EBUSY},
			cloneStep{"table before the source", args{SrcFD: noFD}, linuxerr.EBUSY},
			cloneStep{"DST_REPLACE reaches the source", args{SrcFD: noFD, Flags: cloneReplace}, linuxerr.EBADF},
		); err != nil {
			return err
		}
		if err := c.expectSlots("registered source at slot 0", c.dst, 0); err != nil {
			return err
		}
		// Self-clone using SRC_REGISTERED and USE_REGISTERED_RING on slot 0.
		selfReg := args{SrcFD: 0, Flags: registered | cloneReplace}
		raw := make([]byte, selfReg.SizeBytes())
		selfReg.MarshalBytes(raw)
		c.arena.overwrite(uint64(c.arg), raw)
		if _, _, err := ioUringRegisterXplat(c.task, ioUringRegisterNo, arch.SyscallArguments{
			{Value: 0},
			{Value: linux.IORING_REGISTER_CLONE_BUFFERS | linux.IORING_REGISTER_USE_REGISTERED_RING},
			{Value: uintptr(c.arg)},
			{Value: 1},
		}); err != nil {
			return fmt.Errorf("USE_REGISTERED_RING self-clone: %w", err)
		}
		return c.expectSlots("USE_REGISTERED_RING self-clone", c.ringRig, 0)
	})
}

// TestIOUringCloneBuffersRangeErrors verifies the errors of a bad range and
// their order, as io_clone_buffers in Linux v6.18.14 reports them. A failed
// clone leaves the destination without a table.
func TestIOUringCloneBuffersRangeErrors(t *testing.T) {
	type args = linux.IOUringCloneBuffers
	const maxBuffers = 1 << 14
	runCloneTest(t, "iouring-clone-range", 4, func(c *cloneRig) error {
		if err := c.expectClones(
			c.dst,
			cloneStep{"source offset without a count", args{SrcOff: 1}, linuxerr.EINVAL},
			cloneStep{"destination offset without a count", args{DstOff: 1}, linuxerr.EINVAL},
			cloneStep{"count above the source table", args{Nr: 5}, linuxerr.EINVAL},
			cloneStep{"count before the offsets", args{Nr: 5, SrcOff: math.MaxUint32, DstOff: math.MaxUint32}, linuxerr.EINVAL},
			cloneStep{"source range past the end", args{Nr: 4, SrcOff: 2}, linuxerr.EOVERFLOW},
			cloneStep{"source range that wraps around", args{Nr: 4, SrcOff: math.MaxUint32}, linuxerr.EOVERFLOW},
			cloneStep{"destination range that wraps around", args{Nr: 4, DstOff: math.MaxUint32 - 3}, linuxerr.EOVERFLOW},
			cloneStep{"destination range above the limit", args{Nr: 4, DstOff: maxBuffers - 3}, linuxerr.EINVAL},
			cloneStep{"source range before the limit", args{Nr: 4, SrcOff: 1, DstOff: maxBuffers}, linuxerr.EOVERFLOW},
		); err != nil {
			return err
		}
		if err := c.expectSlots("after the errors", c.dst); err != nil {
			return err
		}
		if err := c.expectClones(c.dst, cloneStep{"destination range at the limit", args{Nr: 4, DstOff: maxBuffers - 4}, nil}); err != nil {
			return err
		}
		if err := c.dst.unregisterBuffers(); err != nil {
			return err
		}
		if err := c.unregisterBuffers(); err != nil {
			return err
		}
		return c.expectClones(
			c.dst,
			cloneStep{"empty source", args{}, linuxerr.ENXIO},
			cloneStep{"empty source with a count", args{Nr: 1}, linuxerr.ENXIO},
			cloneStep{"offset before the empty source", args{SrcOff: 1}, linuxerr.EINVAL},
			cloneStep{"empty source with DST_REPLACE", args{Flags: cloneReplace}, linuxerr.ENXIO},
		)
	})
}

// TestIOUringCloneBuffersOffsets verifies the tables that a clone creates,
// grows, and changes in the middle.
func TestIOUringCloneBuffersOffsets(t *testing.T) {
	type args = linux.IOUringCloneBuffers
	runCloneTest(t, "iouring-clone-offsets", 4, func(c *cloneRig) error {
		for _, s := range []struct {
			cloneStep
			want []int
		}{
			{cloneStep{"new table with empty leading slots", args{SrcOff: 1, DstOff: 2, Nr: 2}, nil}, []int{noPage, noPage, 1, 2}},
			{cloneStep{"second clone", args{Nr: 1}, linuxerr.EBUSY}, []int{noPage, noPage, 1, 2}},
			{cloneStep{"replace the first slot", args{SrcOff: 3, Nr: 1, Flags: cloneReplace}, nil}, []int{3, noPage, 1, 2}},
			{cloneStep{"grow over the last slot", args{DstOff: 3, Nr: 2, Flags: cloneReplace}, nil}, []int{3, noPage, 1, 0, 1}},
			{cloneStep{"grow past the end", args{DstOff: 6, Nr: 1, Flags: cloneReplace}, nil}, []int{3, noPage, 1, 0, 1, noPage, 0}},
			{cloneStep{"replace from the start", args{Flags: cloneReplace}, nil}, []int{0, 1, 2, 3, 1, noPage, 0}},
			{cloneStep{"error on a table", args{Nr: 4, SrcOff: 1, Flags: cloneReplace}, linuxerr.EOVERFLOW}, []int{0, 1, 2, 3, 1, noPage, 0}},
		} {
			if err := c.expectClones(c.dst, s.cloneStep); err != nil {
				return err
			}
			if err := c.expectSlots(s.name, c.dst, s.want...); err != nil {
				return err
			}
		}
		if err := c.dst.unregisterBuffers(); err != nil {
			return err
		}
		if err := c.expectClones(c.dst, cloneStep{"DST_REPLACE without a table", args{DstOff: 1, Nr: 1, Flags: cloneReplace}, nil}); err != nil {
			return err
		}
		if err := c.expectSlots("DST_REPLACE without a table", c.dst, noPage, 0); err != nil {
			return err
		}
		// Full clone (Nr == 0) with DST_REPLACE grows a smaller destination table.
		if err := c.expectClones(c.dst, cloneStep{"full replace grows smaller table", args{Flags: cloneReplace}, nil}); err != nil {
			return err
		}
		return c.expectSlots("full replace grows smaller table", c.dst, 0, 1, 2, 3)
	})
}

// TestIOUringCloneBuffersEmptySlots verifies that an empty source slot empties
// its destination slot at once, although a request in flight still holds the old
// buffer. A second clone of the empty slot does not release that buffer again.
func TestIOUringCloneBuffersEmptySlots(t *testing.T) {
	type args = linux.IOUringCloneBuffers
	runRingTest(t, "iouring-clone-sparse", 0, func(r *ringRig) error {
		c, err := newCloneRig(r, 2)
		if err != nil {
			return err
		}
		if err := c.registerBuffers(pageIovec(c.pages, 0), [2]uint64{}, pageIovec(c.pages, 1)); err != nil {
			return err
		}
		if err := registerTaggedPages(c.dst, c.pages, 0, 2, 100); err != nil {
			return err
		}
		rfd, wfd, err := c.dst.pipe(0)
		if err != nil {
			return err
		}
		if err := c.dst.submitOnly(withUserData(fixedSQE(linux.IORING_OP_READ_FIXED, rfd, pageIovec(c.pages, 0)[0], 8, 0), 1)); err != nil {
			return err
		}
		empty := cloneStep{"clone the empty slot", args{SrcOff: 1, Nr: 1, Flags: cloneReplace}, nil}
		if err := c.expectClones(c.dst, empty, empty); err != nil {
			return err
		}
		if err := c.dst.expectPending("clones of the empty slot"); err != nil {
			return err
		}
		if err := c.expectSlots("clone the empty slot", c.dst, noPage, 1); err != nil {
			return err
		}
		if err := writeTaskFD(c.task, wfd, "inflight"); err != nil {
			return err
		}
		if err := c.dst.expectNext("READ_FIXED", 1, cqeWant{res: 8}); err != nil {
			return err
		}
		if err := c.dst.expectNext("tag of the emptied slot", 100, cqeWant{}); err != nil {
			return err
		}
		if err := c.dst.unregisterBuffers(); err != nil {
			return err
		}
		if err := c.dst.expectNext("tag of the other slot", 101, cqeWant{}); err != nil {
			return err
		}
		if err := c.expectClones(c.dst, cloneStep{"clone all", args{}, nil}); err != nil {
			return err
		}
		return c.expectSlots("clone all", c.dst, 0, noPage, 1)
	})
}

// TestIOUringCloneBuffersTags verifies the tag CQEs of a clone with
// DST_REPLACE. Replaced buffers post their tags in descending slot order.
// Slots outside the destination range keep their tags, and clones carry none.
func TestIOUringCloneBuffersTags(t *testing.T) {
	type args = linux.IOUringCloneBuffers
	runCloneTest(t, "iouring-clone-tags", 4, func(c *cloneRig) error {
		if err := registerTaggedPages(c.dst, c.pages, 0, 4, 100); err != nil {
			return err
		}
		if err := c.expectClones(
			c.dst,
			cloneStep{"error", args{Nr: 4, SrcOff: 1, Flags: cloneReplace}, linuxerr.EOVERFLOW},
			cloneStep{"growth outside the old slots", args{DstOff: 4, Nr: 2, Flags: cloneReplace}, nil},
		); err != nil {
			return err
		}
		if err := c.dst.expectPending("clones that replace no buffer"); err != nil {
			return err
		}
		middle := cloneStep{"replace the middle", args{DstOff: 1, Nr: 2, Flags: cloneReplace}, nil}
		if err := c.expectClones(c.dst, middle); err != nil {
			return err
		}
		for _, tag := range []uint64{102, 101} {
			if err := c.dst.expectNext("tag of a replaced buffer", tag, cqeWant{}); err != nil {
				return err
			}
		}
		if err := c.expectClones(c.dst, middle); err != nil {
			return err
		}
		if err := c.dst.expectPending("replacement of clones"); err != nil {
			return err
		}
		if err := c.dst.unregisterBuffers(); err != nil {
			return err
		}
		if err := c.dst.expectAll("tags of the other slots", map[uint64]int32{100: 0, 103: 0}); err != nil {
			return err
		}
		return c.dst.expectPending("unregister of the clones")
	})
}

// TestIOUringCloneBuffersInflight verifies that a request in flight keeps the
// buffer that a clone replaces, and that the tag follows its completion.
func TestIOUringCloneBuffersInflight(t *testing.T) {
	runCloneTest(t, "iouring-clone-inflight", 4, func(c *cloneRig) error {
		dst := c.dst
		if err := registerTaggedPages(dst, c.pages, 3, 1, 100); err != nil {
			return err
		}
		rfd, wfd, err := dst.pipe(0)
		if err != nil {
			return err
		}
		held := pageIovec(c.pages, 3)[0]
		if err := dst.submitOnly(withUserData(fixedSQE(linux.IORING_OP_READ_FIXED, rfd, held, 8, 0), 1)); err != nil {
			return err
		}
		replace := cloneStep{"replace a buffer in use", linux.IOUringCloneBuffers{Nr: 3, Flags: cloneReplace}, nil}
		if err := c.expectClones(dst, replace); err != nil {
			return err
		}
		if err := dst.expectPending("replace a buffer in use"); err != nil {
			return err
		}
		if err := writeTaskFD(c.task, wfd, "inflight"); err != nil {
			return err
		}
		if err := dst.expectNext("READ_FIXED", 1, cqeWant{res: 8}); err != nil {
			return err
		}
		if err := dst.expectNext("tag", 100, cqeWant{}); err != nil {
			return err
		}
		if err := expectUserBytes(c.task, "READ_FIXED", held, "inflight"); err != nil {
			return err
		}
		return c.expectSlots("after the read", dst, 0, 1, 2)
	})
}

// TestIOUringCloneBuffersSelf verifies self-clones within one ring. The source
// snapshot reflects the table before the clone, even when ranges overlap.
func TestIOUringCloneBuffersSelf(t *testing.T) {
	type args = linux.IOUringCloneBuffers
	runCloneTest(t, "iouring-clone-self", 4, func(c *cloneRig) error {
		for _, s := range []struct {
			cloneStep
			want []int
		}{
			{cloneStep{"without DST_REPLACE", args{}, linuxerr.EBUSY}, []int{0, 1, 2, 3}},
			{cloneStep{"overlap to a higher slot", args{DstOff: 1, Nr: 3, Flags: cloneReplace}, nil}, []int{0, 0, 1, 2}},
			{cloneStep{"overlap to a lower slot", args{SrcOff: 1, Nr: 3, Flags: cloneReplace}, nil}, []int{0, 1, 2, 2}},
			{cloneStep{"growth", args{DstOff: 3, Nr: 4, Flags: cloneReplace}, nil}, []int{0, 1, 2, 0, 1, 2, 2}},
		} {
			if err := c.expectClones(c.ringRig, s.cloneStep); err != nil {
				return err
			}
			if err := c.expectSlots(s.name, c.ringRig, s.want...); err != nil {
				return err
			}
		}
		if err := c.unregisterBuffers(); err != nil {
			return err
		}
		if err := c.expectClones(c.ringRig, cloneStep{"without a table", args{Flags: cloneReplace}, linuxerr.ENXIO}); err != nil {
			return err
		}
		// Tagged self-clone posts evicted slot tags in descending order and
		// preserves tags outside the destination range.
		if err := c.registerTagged(0, 4, 200); err != nil {
			return err
		}
		if err := c.expectClones(c.ringRig, cloneStep{"tagged self-overlap", args{SrcOff: 0, DstOff: 1, Nr: 2, Flags: cloneReplace}, nil}); err != nil {
			return err
		}
		for _, tag := range []uint64{202, 201} {
			if err := c.ringRig.expectNext("self-clone replaced tag", tag, cqeWant{}); err != nil {
				return err
			}
		}
		if err := c.ringRig.expectPending("self-clone untouched slots"); err != nil {
			return err
		}
		if err := c.unregisterBuffers(); err != nil {
			return err
		}
		for _, tag := range []uint64{203, 200} {
			if err := c.ringRig.expectNext("remaining slot tag", tag, cqeWant{}); err != nil {
				return err
			}
		}
		return c.ringRig.expectPending("after tagged self-clone unregister")
	})
}

// TestIOUringCloneBuffersSlotLimit verifies that a clone charges the empty
// leading slots and the growth of a table to the slot limit of its sandbox,
// that a failed clone charges nothing, and that a second sandbox in the same
// process has its own limit.
func TestIOUringCloneBuffersSlotLimit(t *testing.T) {
	type args = linux.IOUringCloneBuffers
	limited := bootIOUringTestTask(t, "iouring-clone-limit")
	other := bootIOUringTestTask(t, "iouring-clone-limit-other")
	// The source ring uses 4 of the 12 slots.
	if err := iouring.SetLimits(limited.k, iouring.Limits{MaxFixedBuffers: 12}); err != nil {
		t.Fatalf("SetLimits: %v", err)
	}
	fill := []cloneStep{
		{"new table at the limit", args{DstOff: 6, Nr: 2}, nil},
		{"replacement at the limit", args{DstOff: 4, Nr: 4, Flags: cloneReplace}, nil},
	}
	setup := func(h *ioUringTaskHarness, task *kernel.Task) (*cloneRig, error) {
		r, err := newRingRig(h, task, 0)
		if err != nil {
			return nil, err
		}
		c, err := newCloneRig(r, 4)
		if err != nil {
			return nil, err
		}
		return c, c.registerTagged(0, 4, 0)
	}
	limited.run(t, func(task *kernel.Task) error {
		c, err := setup(limited, task)
		if err != nil {
			return err
		}
		// The second round needs the slots that UNREGISTER_BUFFERS returned.
		for range 2 {
			if err := c.expectClones(c.dst, cloneStep{"new table above the limit", args{DstOff: 7, Nr: 2}, linuxerr.ENOMEM}); err != nil {
				return err
			}
			if err := c.expectClones(c.dst, fill...); err != nil {
				return err
			}
			if err := c.expectClones(c.dst, cloneStep{"growth above the limit", args{DstOff: 5, Nr: 4, Flags: cloneReplace}, linuxerr.ENOMEM}); err != nil {
				return err
			}
			if err := c.expectClones(c.ringRig, cloneStep{"self-clone growth above the limit", args{SrcFD: uint32(c.ringFD), DstOff: 4, Nr: 1, Flags: cloneReplace}, linuxerr.ENOMEM}); err != nil {
				return err
			}
			if err := c.expectSlots("after the errors", c.dst, noPage, noPage, noPage, noPage, 0, 1, 2, 3); err != nil {
				return err
			}
			if err := c.expectSlots("source after self-clone ENOMEM", c.ringRig, 0, 1, 2, 3); err != nil {
				return err
			}
			if err := c.dst.unregisterBuffers(); err != nil {
				return err
			}
		}
		// The table keeps the first sandbox at its limit.
		return c.expectClones(c.dst, fill...)
	})
	other.run(t, func(task *kernel.Task) error {
		c, err := setup(other, task)
		if err != nil {
			return err
		}
		return c.expectClones(c.dst, cloneStep{"second sandbox", args{DstOff: 20, Nr: 4}, nil})
	})
}

// TestIOUringCloneBuffersOtherUser verifies that rings of one process share
// buffers only when the same real user created them. A creator with
// CAP_IPC_LOCK has no user in this comparison, as in Linux v6.18
// io_uring_create, so root without the capability is another user.
func TestIOUringCloneBuffersOtherUser(t *testing.T) {
	type args = linux.IOUringCloneBuffers
	runCloneTest(t, "iouring-clone-user", 1, func(c *cloneRig) error {
		ring := func() (*ringRig, error) {
			r, err := newTaskRingHelper(c.task, c.h.scratch+2*hostarch.Addr(hostarch.PageSize), 8, 0)
			return &ringRig{taskRingHelper: r}, err
		}
		all := c.task.Credentials().PermittedCaps
		if err := c.task.SetCapabilitySets(all, 0, all&^auth.CapabilitySetOf(linux.CAP_IPC_LOCK)); err != nil {
			return err
		}
		limited, err := ring()
		if err != nil {
			return err
		}
		if err := c.expectClones(limited, cloneStep{"root to root without CAP_IPC_LOCK", args{}, linuxerr.EINVAL}); err != nil {
			return err
		}
		if err := c.task.SetRESUID(1000, 1000, 2000); err != nil {
			return err
		}
		first, err := ring()
		if err != nil {
			return err
		}
		// The second ring has the same real user and another effective user.
		if err := c.task.SetREUID(auth.NoID, 2000); err != nil {
			return err
		}
		second, err := ring()
		if err != nil {
			return err
		}
		// The third ring has a different real user (also without CAP_IPC_LOCK).
		if err := c.task.SetREUID(2000, 2000); err != nil {
			return err
		}
		third, err := ring()
		if err != nil {
			return err
		}
		if err := c.expectClones(first, cloneStep{"root to user", args{}, linuxerr.EINVAL}); err != nil {
			return err
		}
		if err := registerIOUringOp(c.task, first.ringFD, linux.IORING_REGISTER_BUFFERS, hostarch.Addr(c.iovecs(pageIovec(c.pages, 0))), 1); err != nil {
			return err
		}
		fromFirst := args{SrcFD: uint32(first.ringFD)}
		if err := c.expectClones(second, cloneStep{"same real user", fromFirst, nil}); err != nil {
			return err
		}
		if err := c.expectClones(limited, cloneStep{"uid 1000 to limited uid 0", fromFirst, linuxerr.EINVAL}); err != nil {
			return err
		}
		if err := c.expectClones(third, cloneStep{"uid 1000 to uid 2000", fromFirst, linuxerr.EINVAL}); err != nil {
			return err
		}
		return c.expectClones(c.dst, cloneStep{"user to root", fromFirst, linuxerr.EINVAL})
	})
}

// TestIOUringCloneBuffersOtherProcess verifies that rings share buffers only
// when both rings share a creator address space. The calling process does not
// matter, and sibling threads sharing an address space can clone from each
// other unless SINGLE_ISSUER restricts the source ring.
func TestIOUringCloneBuffersOtherProcess(t *testing.T) {
	type args = linux.IOUringCloneBuffers
	h := bootIOUringTestTask(t, "iouring-clone-process")
	var c *cloneRig
	var issuer *taskRingHelper
	var sibTask *kernel.Task
	h.run(t, func(task *kernel.Task) error {
		r, err := newRingRig(h, task, 0)
		if err != nil {
			return err
		}
		if c, err = newCloneRig(r, 1); err != nil {
			return err
		}
		if issuer, err = newTaskRingHelper(task, h.scratch+2*hostarch.Addr(hostarch.PageSize), 8, linux.IORING_SETUP_SINGLE_ISSUER); err != nil {
			return err
		}
		if err := c.registerTagged(0, 1, 0); err != nil {
			return err
		}
		tid, _, err := task.Clone(&linux.CloneArgs{
			Flags: linux.CLONE_VM | linux.CLONE_FS | linux.CLONE_FILES | linux.CLONE_SIGHAND | linux.CLONE_THREAD,
		})
		if err != nil {
			return fmt.Errorf("Clone sibling thread: %w", err)
		}
		sibTask = task.PIDNamespace().TaskWithID(tid)
		if sibTask == nil {
			return fmt.Errorf("missing cloned sibling task tid=%d", tid)
		}
		return nil
	})
	// A sibling thread shares the same MemoryManager, so a ring it creates can
	// clone from c, while a SINGLE_ISSUER source ring still refuses it with EEXIST.
	plat := h.k.Platform.(*ioUringTestPlatform)
	plat.mu.Lock()
	sibPctx := plat.contexts[len(plat.contexts)-1]
	plat.mu.Unlock()
	sib := &ioUringTaskHarness{k: h.k, task: sibTask, pctx: sibPctx, scratch: h.scratch}
	sib.run(t, func(task *kernel.Task) error {
		sibRing, err := newTaskRingHelper(task, h.scratch+3*hostarch.Addr(hostarch.PageSize), 8, 0)
		if err != nil {
			return err
		}
		dst := &ringRig{taskRingHelper: sibRing, h: sib}
		if err := c.expectClones(
			dst,
			cloneStep{"sibling thread SINGLE_ISSUER source", args{SrcFD: uint32(issuer.ringFD)}, linuxerr.EEXIST},
			cloneStep{"sibling thread shared address space", args{SrcFD: uint32(c.ringFD)}, nil},
		); err != nil {
			return err
		}
		return c.expectSlots("sibling thread clone", dst, 0)
	})
	var files []*vfs.FileDescription
	for _, r := range []*taskRingHelper{c.taskRingHelper, c.dst.taskRingHelper, issuer} {
		files = append(files, shareRing(t, h, r))
	}
	defer func() {
		for _, file := range files {
			file.DecRef(h.k.SupervisorContext())
		}
	}()
	peer := spawnPeerTaskWithCreds(t, h, h.task.Credentials())
	peer.run(t, func(task *kernel.Task) error {
		var fds []int32
		for _, file := range files {
			fd, err := task.NewFDFrom(3, file, kernel.FDFlags{})
			if err != nil {
				return err
			}
			fds = append(fds, fd)
		}
		own, err := newRingRig(peer, task, 0)
		if err != nil {
			return err
		}
		clone := &cloneRig{ringRig: own, arg: hostarch.Addr(own.arena.reserve(32))}
		inherited := &ringRig{taskRingHelper: &taskRingHelper{task: task, ringFD: fds[1]}}
		if err := clone.expectClones(
			own,
			cloneStep{"ring of another process", args{SrcFD: uint32(fds[0])}, linuxerr.EINVAL},
			cloneStep{"process before the empty source", args{SrcFD: uint32(fds[1])}, linuxerr.EINVAL},
			cloneStep{"SINGLE_ISSUER before the process", args{SrcFD: uint32(fds[2])}, linuxerr.EEXIST},
		); err != nil {
			return err
		}
		return clone.expectClones(inherited, cloneStep{"two rings of the other process", args{SrcFD: uint32(fds[0])}, nil})
	})
	h.run(t, func(*kernel.Task) error { return c.expectSlots("clone of the peer", c.dst, 0) })
}
