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

package virtgpu

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"slices"
	"sync"
	"testing"
	"time"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/errors"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/sentry/arch"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/sentry/ktime"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
	"z.gfire.dev/gvx/pkg/usermem"
	"z.gfire.dev/gvx/pkg/waiter"
)

// Guest addresses of the sync file tests: the argument and the records.
const (
	syncArgAddr     = hostarch.Addr(0x1000)
	syncRecordsAddr = hostarch.Addr(0x2000)
)

// syncInfoReply is a sync_file_info that the device wrote, decoded with the
// offsets of the contract.
type syncInfoReply struct {
	name      []byte
	status    int32
	flags     uint32
	numFences uint32
	pad       uint32
	records   uint64
}

// syncRecord is a sync_fence_info that the device wrote.
type syncRecord struct {
	objName     []byte
	driverName  []byte
	status      int32
	flags       uint32
	timestampNS uint64
}

// putSyncFileInfo writes a sync_file_info request at syncArgAddr. The name and
// the status hold values that a reply must replace.
func putSyncFileInfo(mem *guestMem, flags, numFences, pad uint32, records hostarch.Addr) {
	b := make([]byte, syncFileInfoSize)
	for i := range syncNameLen {
		b[syncFileInfoNameOff+i] = 'x'
	}
	binary.LittleEndian.PutUint32(b[syncFileInfoStatusOff:], 0x7777)
	binary.LittleEndian.PutUint32(b[syncFileInfoFlagsOff:], flags)
	binary.LittleEndian.PutUint32(b[syncFileInfoNumFencesOff:], numFences)
	binary.LittleEndian.PutUint32(b[syncFileInfoPadOff:], pad)
	binary.LittleEndian.PutUint64(b[syncFileInfoFencesOff:], uint64(records))
	mem.writeBytes(syncArgAddr, b)
}

func getSyncFileInfo(mem *guestMem, addr hostarch.Addr) syncInfoReply {
	b := mem.readBytes(addr, syncFileInfoSize)
	return syncInfoReply{
		name:      b[syncFileInfoNameOff : syncFileInfoNameOff+syncNameLen],
		status:    int32(binary.LittleEndian.Uint32(b[syncFileInfoStatusOff:])),
		flags:     binary.LittleEndian.Uint32(b[syncFileInfoFlagsOff:]),
		numFences: binary.LittleEndian.Uint32(b[syncFileInfoNumFencesOff:]),
		pad:       binary.LittleEndian.Uint32(b[syncFileInfoPadOff:]),
		records:   binary.LittleEndian.Uint64(b[syncFileInfoFencesOff:]),
	}
}

func getSyncRecord(mem *guestMem, i int) syncRecord {
	b := mem.readBytes(syncRecordsAddr+hostarch.Addr(i*syncFenceInfoSize), syncFenceInfoSize)
	return syncRecord{
		objName:     b[syncFenceInfoObjNameOff : syncFenceInfoObjNameOff+syncNameLen],
		driverName:  b[syncFenceInfoDriverNameOff : syncFenceInfoDriverNameOff+syncNameLen],
		status:      int32(binary.LittleEndian.Uint32(b[syncFenceInfoStatusOff:])),
		flags:       binary.LittleEndian.Uint32(b[syncFenceInfoFlagsOff:]),
		timestampNS: binary.LittleEndian.Uint64(b[syncFenceInfoTimestampOff:]),
	}
}

// cName returns the bytes of a name field before its first zero byte. It
// reports false when the field has no zero byte.
func cName(b []byte) (string, bool) {
	before, _, ok := bytes.Cut(b, []byte{0})
	if !ok {
		return string(b), false
	}
	return string(before), true
}

// fillCanary writes the byte 0xab over n bytes at addr.
func fillCanary(mem *guestMem, addr hostarch.Addr, n int) {
	mem.writeBytes(addr, bytes.Repeat([]byte{0xab}, n))
}

func canaryIntact(mem *guestMem, addr hostarch.Addr, n int) bool {
	return bytes.Equal(mem.readBytes(addr, n), bytes.Repeat([]byte{0xab}, n))
}

// fileIoctl runs request cmd on the file of descriptor n in the table of tc.
func fileIoctl(t *testing.T, tc *testTaskCtx, n int32, cmd uint32, mem *guestMem, addr hostarch.Addr) error {
	t.Helper()
	f, _ := tc.fdt.Get(n)
	if f == nil {
		t.Fatalf("no file at descriptor %d", n)
	}
	defer f.DecRef(tc)
	var args arch.SyscallArguments
	args[1] = arch.SyscallArgument{Value: uintptr(cmd)}
	args[2] = arch.SyscallArgument{Value: uintptr(addr)}
	_, err := f.Ioctl(tc, &mem.BytesIO, 0, args)
	return err
}

// syncFileInfo runs SYNC_IOC_FILE_INFO on descriptor n with num_fences set to
// numFences. The records go to syncRecordsAddr.
func syncFileInfo(t *testing.T, tc *testTaskCtx, n int32, mem *guestMem, numFences uint32) (syncInfoReply, error) {
	t.Helper()
	putSyncFileInfo(mem, 0, numFences, 0, syncRecordsAddr)
	err := fileIoctl(t, tc, n, cmdSyncFileInfo, mem, syncArgAddr)
	return getSyncFileInfo(mem, syncArgAddr), err
}

// mustSyncInfo returns the reply and the records of descriptor n. It makes
// the call with num_fences 0 and then the call with the count.
func mustSyncInfo(t *testing.T, tc *testTaskCtx, n int32) (syncInfoReply, []syncRecord) {
	t.Helper()
	mem := newGuestMem()
	info, err := syncFileInfo(t, tc, n, mem, 0)
	if err != nil {
		t.Fatalf("SYNC_IOC_FILE_INFO(fd %d, num_fences 0): %v", n, err)
	}
	count := info.numFences
	info, err = syncFileInfo(t, tc, n, mem, count)
	if err != nil {
		t.Fatalf("SYNC_IOC_FILE_INFO(fd %d, num_fences %d): %v", n, count, err)
	}
	if info.numFences != count {
		t.Fatalf("SYNC_IOC_FILE_INFO(fd %d): num_fences %d after the count %d", n, info.numFences, count)
	}
	recs := make([]syncRecord, count)
	for i := range recs {
		recs[i] = getSyncRecord(mem, i)
	}
	return info, recs
}

// mergeReq holds the fields that a SYNC_IOC_MERGE request gives.
type mergeReq struct {
	name       string
	fd2        int32
	flags, pad uint32
}

// putSyncMerge writes the sync_merge_data of req at syncArgAddr. The fence field
// holds -7, so a test can see whether a refused call wrote a descriptor.
func putSyncMerge(mem *guestMem, req mergeReq) {
	b := make([]byte, syncMergeDataSize)
	copy(b[syncMergeNameOff:syncMergeNameOff+syncNameLen], req.name)
	binary.LittleEndian.PutUint32(b[syncMergeFD2Off:], uint32(req.fd2))
	binary.LittleEndian.PutUint32(b[syncMergeFenceOff:], uint32(0xfffffff9))
	binary.LittleEndian.PutUint32(b[syncMergeFlagsOff:], req.flags)
	binary.LittleEndian.PutUint32(b[syncMergePadOff:], req.pad)
	mem.writeBytes(syncArgAddr, b)
}

// syncMerge runs SYNC_IOC_MERGE with req on descriptor n and returns the fence
// field of the reply.
func syncMerge(t *testing.T, tc *testTaskCtx, n int32, req mergeReq) (int32, error) {
	t.Helper()
	mem := newGuestMem()
	putSyncMerge(mem, req)
	err := fileIoctl(t, tc, n, cmdSyncMerge, mem, syncArgAddr)
	return int32(binary.LittleEndian.Uint32(mem.readBytes(syncArgAddr+syncMergeFenceOff, 4))), err
}

func mustSyncMerge(t *testing.T, tc *testTaskCtx, n, fd2 int32, name string) int32 {
	t.Helper()
	m, err := syncMerge(t, tc, n, mergeReq{name: name, fd2: fd2})
	if err != nil {
		t.Fatalf("SYNC_IOC_MERGE(%d, %d): %v", n, fd2, err)
	}
	return m
}

// execFenceFD runs EXECBUFFER with FENCE_FD_OUT on ring of the context of fd.
// Ring 0 goes without RING_IDX, so a context without rings can use it. It
// returns the new descriptor in the table of tc and the ID of the fence.
func execFenceFD(t *testing.T, node *testNode, tc *testTaskCtx, fd *vfs.FileDescription, ring uint32) (int32, uint64) {
	t.Helper()
	req := virtgpuExecbuffer{Flags: virtgpuExecbufFenceFDOut}
	if ring != 0 {
		req.Flags |= virtgpuExecbufRingIdx
		req.RingIdx = ring
	}
	fake := node.dev.renderer.(*fakeRenderer)
	before := len(fake.submitCalls())
	mem := newGuestMem()
	mem.put(t, syncArgAddr, req)
	if err := node.ioctlWithCtx(tc, fd, cmdVirtgpuExecbuffer, mem, syncArgAddr); err != nil {
		t.Fatalf("EXECBUFFER(ring %d, FENCE_FD_OUT): %v", ring, err)
	}
	var out virtgpuExecbuffer
	mem.get(t, syncArgAddr, &out)
	calls := fake.submitCalls()
	if len(calls) != before+1 || calls[before].fence == nil {
		t.Fatalf("EXECBUFFER made %d fenced submits, want 1", len(calls)-before)
	}
	return out.FenceFD, calls[before].fence.ID
}

// readable reports whether the file of descriptor n is readable.
func readable(t *testing.T, tc *testTaskCtx, n int32) bool {
	t.Helper()
	f, _ := tc.fdt.Get(n)
	if f == nil {
		t.Fatalf("no file at descriptor %d", n)
	}
	defer f.DecRef(tc)
	return f.Readiness(waiter.ReadableEvents)&waiter.ReadableEvents != 0
}

// closeTaskFD closes descriptor n, as close(2) does.
func closeTaskFD(t *testing.T, tc *testTaskCtx, n int32) {
	t.Helper()
	f := tc.fdt.Remove(tc, n)
	if f == nil {
		t.Fatalf("no file at descriptor %d", n)
	}
	f.DecRef(tc)
}

// pendingFences returns the fences of ring of context ctxID that did not
// signal.
func pendingFences(t *testing.T, node *testNode, ctxID, ring uint32) []*fence {
	t.Helper()
	node.dev.mu.Lock()
	c := node.dev.contexts[ctxID]
	node.dev.mu.Unlock()
	if c == nil {
		t.Fatalf("no context %d", ctxID)
	}
	c.fenceMu.Lock()
	defer c.fenceMu.Unlock()
	return slices.Clone(c.pending[ring])
}

func objName(ctxID, ring uint32) string {
	return fmt.Sprintf("ctx%d-ring%d", ctxID, ring)
}

func TestSyncFileRefusesIoctlReadWrite(t *testing.T) {
	node := newTestNode(t, newFakeRenderer())
	sf, err := newSyncFile(node.ctx, node.vfs, nil, "", []*fence{{id: 1}})
	if err != nil {
		t.Fatalf("newSyncFile: %v", err)
	}
	defer sf.DecRef(node.ctx)

	if !sf.Epollable() {
		t.Errorf("Epollable() = false, want true")
	}

	mem := newGuestMem()
	var args arch.SyscallArguments
	args[1] = arch.SyscallArgument{Value: 0x1234}
	if _, err := sf.Ioctl(node.ctx, &mem.BytesIO, 0, args); !linuxerr.Equals(linuxerr.ENOTTY, err) {
		t.Errorf("sync_file Ioctl: got %v, want ENOTTY", err)
	}

	buf := make([]byte, 16)
	if _, err := sf.Read(node.ctx, usermem.BytesIOSequence(buf), vfs.ReadOptions{}); !linuxerr.Equals(linuxerr.EINVAL, err) {
		t.Errorf("sync_file Read: got %v, want EINVAL", err)
	}
	if _, err := sf.Write(node.ctx, usermem.BytesIOSequence(buf), vfs.WriteOptions{}); !linuxerr.Equals(linuxerr.EBADF, err) {
		t.Errorf("sync_file Write: got %v, want EBADF", err)
	}
}

// TestSyncFileABI pins the contract to the values that the guest sent and to
// the documented layouts.
func TestSyncFileABI(t *testing.T) {
	if cmdSyncFileInfo != 0xc0383e04 {
		t.Errorf("SYNC_IOC_FILE_INFO = %#x, want 0xc0383e04", cmdSyncFileInfo)
	}
	if cmdSyncMerge != 0xc0303e03 {
		t.Errorf("SYNC_IOC_MERGE = %#x, want 0xc0303e03", cmdSyncMerge)
	}
	// The last field of each structure ends at its size.
	if got := syncMergePadOff + 4; got != syncMergeDataSize {
		t.Errorf("end of sync_merge_data = %d, want %d", got, syncMergeDataSize)
	}
	if got := syncFileInfoFencesOff + 8; got != syncFileInfoSize {
		t.Errorf("end of sync_file_info = %d, want %d", got, syncFileInfoSize)
	}
	if got := syncFenceInfoTimestampOff + 8; got != syncFenceInfoSize {
		t.Errorf("end of sync_fence_info = %d, want %d", got, syncFenceInfoSize)
	}
	// The two refused requests that the guest sent have the type of a sync
	// file and the numbers 1 and 2.
	for cmd, nr := range map[uint32]uint32{0xc0283e01: 1, 0xc0283e02: 2} {
		if typ := (cmd >> linux.IOC_TYPESHIFT) & 0xff; typ != syncIoctlType || linux.IOC_NR(cmd) != nr {
			t.Errorf("request %#x: type %#x number %d, want type %#x number %d", cmd, typ, linux.IOC_NR(cmd), syncIoctlType, nr)
		}
	}
}

// verifyCountReply verifies the reply of a SYNC_IOC_FILE_INFO call with
// num_fences 0 on a file with one active fence. The file has the name wantName.
func verifyCountReply(t *testing.T, info syncInfoReply, wantName string) {
	t.Helper()
	if info.numFences != 1 {
		t.Errorf("num_fences = %d, want 1", info.numFences)
	}
	if info.status != syncStatusActive {
		t.Errorf("status before the retire = %d, want %d", info.status, syncStatusActive)
	}
	if name, ok := cName(info.name); !ok || name != wantName {
		t.Errorf("name = %q (zero byte %v), want %q", name, ok, wantName)
	}
	if info.flags != 0 || info.pad != 0 || info.records != uint64(syncRecordsAddr) {
		t.Errorf("reply flags %d pad %d sync_fence_info %#x, want 0, 0, %#x", info.flags, info.pad, info.records, syncRecordsAddr)
	}
}

// verifyActiveRecord verifies the record of an active fence with the obj_name
// wantName.
func verifyActiveRecord(t *testing.T, rec syncRecord, wantName string) {
	t.Helper()
	if rec.status != syncStatusActive || rec.timestampNS != 0 {
		t.Errorf("record before the retire: status %d time %d, want %d and 0", rec.status, rec.timestampNS, syncStatusActive)
	}
	if name, ok := cName(rec.driverName); !ok || name != syncDriverName {
		t.Errorf("driver_name = %q (zero byte %v), want %q", name, ok, syncDriverName)
	}
	if name, ok := cName(rec.objName); !ok || name != wantName {
		t.Errorf("obj_name = %q (zero byte %v), want %q", name, ok, wantName)
	}
	if rec.flags != 0 {
		t.Errorf("record flags = %#x, want 0", rec.flags)
	}
}

func TestSyncFileInfo(t *testing.T) {
	t.Run("retire", func(t *testing.T) {
		fake := newFakeRenderer()
		node := newTestNode(t, fake)
		fd := node.openVenus(t)
		defer fd.DecRef(node.ctx)
		ctxID := fake.createdCalls()[0].ctxID
		tc := newTestTaskCtx(t, node.ctx)

		const ring = 2
		n, id := execFenceFD(t, node, tc, fd, ring)
		mem := newGuestMem()

		// The call with num_fences 0 gives the count and writes no record.
		fillCanary(mem, syncRecordsAddr, syncFenceInfoSize)
		info, err := syncFileInfo(t, tc, n, mem, 0)
		if err != nil {
			t.Fatalf("SYNC_IOC_FILE_INFO(num_fences 0): %v", err)
		}
		if !canaryIntact(mem, syncRecordsAddr, syncFenceInfoSize) {
			t.Errorf("the call with num_fences 0 wrote a record")
		}
		verifyCountReply(t, info, objName(ctxID, ring))

		// The second call gives the record.
		if _, err := syncFileInfo(t, tc, n, mem, 1); err != nil {
			t.Fatalf("SYNC_IOC_FILE_INFO(num_fences 1): %v", err)
		}
		verifyActiveRecord(t, getSyncRecord(mem, 0), objName(ctxID, ring))

		before := node.clock.Now().Nanoseconds()
		fake.emitFenceDone(ctxID, ring, id)
		after := node.clock.Now().Nanoseconds()

		info, err = syncFileInfo(t, tc, n, mem, 1)
		if err != nil {
			t.Fatalf("SYNC_IOC_FILE_INFO after the retire: %v", err)
		}
		rec := getSyncRecord(mem, 0)
		if info.status != syncStatusSignaled || rec.status != syncStatusSignaled {
			t.Errorf("status after the retire: file %d record %d, want %d", info.status, rec.status, syncStatusSignaled)
		}
		if ts := int64(rec.timestampNS); ts <= before || ts >= after {
			t.Errorf("timestamp_ns = %d, want a guest time between %d and %d", ts, before, after)
		}
	})

	// A fence that the end of its context or the timeout signals reports 1
	// and the time of that signal.
	for _, end := range []struct {
		name    string
		limits  Limits
		trigger func(t *testing.T, fake *fakeRenderer, ctxID uint32, tc *testTaskCtx, n int32)
	}{
		{
			name: "end of context",
			trigger: func(t *testing.T, fake *fakeRenderer, ctxID uint32, _ *testTaskCtx, _ int32) {
				fake.emitContextLost(ctxID)
			},
		},
		{
			name:   "timeout",
			limits: Limits{FenceTimeout: 20 * time.Millisecond},
			trigger: func(t *testing.T, _ *fakeRenderer, _ uint32, tc *testTaskCtx, n int32) {
				f, _ := tc.fdt.Get(n)
				defer f.DecRef(tc)
				e, ch := waiter.NewChannelEntry(waiter.ReadableEvents)
				if err := f.EventRegister(&e); err != nil {
					t.Fatalf("EventRegister: %v", err)
				}
				defer f.EventUnregister(&e)
				if f.Readiness(waiter.ReadableEvents) != 0 {
					return
				}
				select {
				case <-ch:
				case <-time.After(10 * time.Second):
					t.Fatalf("the fence did not time out")
				}
			},
		},
	} {
		t.Run(end.name, func(t *testing.T) {
			fake := newFakeRenderer()
			node := newTestNodeWithLimits(t, fake, end.limits)
			fd := node.openVenus(t)
			defer fd.DecRef(node.ctx)
			ctxID := fake.createdCalls()[0].ctxID
			tc := newTestTaskCtx(t, node.ctx)

			before := node.clock.Now().Nanoseconds()
			n, _ := execFenceFD(t, node, tc, fd, 0)
			end.trigger(t, fake, ctxID, tc, n)
			after := node.clock.Now().Nanoseconds()

			info, recs := mustSyncInfo(t, tc, n)
			if info.status != syncStatusSignaled || len(recs) != 1 || recs[0].status != syncStatusSignaled {
				t.Fatalf("status: file %d records %+v, want one signaled record", info.status, recs)
			}
			if ts := int64(recs[0].timestampNS); ts <= before || ts >= after {
				t.Errorf("timestamp_ns = %d, want a guest time between %d and %d", ts, before, after)
			}
		})
	}
}

func TestSyncFileRefusals(t *testing.T) {
	fake := newFakeRenderer()
	node := newTestNode(t, fake)
	fd := node.openVenus(t)
	defer fd.DecRef(node.ctx)
	tc := newTestTaskCtx(t, node.ctx)
	n, _ := execFenceFD(t, node, tc, fd, 0)
	fdsBefore := tc.fdt.GetFDs(tc)

	mem := newGuestMem()
	for _, c := range []struct {
		name       string
		flags, pad uint32
	}{
		{name: "flags", flags: 1},
		{name: "pad", pad: 1},
	} {
		putSyncFileInfo(mem, c.flags, 1, c.pad, syncRecordsAddr)
		if err := fileIoctl(t, tc, n, cmdSyncFileInfo, mem, syncArgAddr); !linuxerr.Equals(linuxerr.EINVAL, err) {
			t.Errorf("SYNC_IOC_FILE_INFO with nonzero %s: got %v, want EINVAL", c.name, err)
		}
		if m, err := syncMerge(t, tc, n, mergeReq{name: "m", fd2: n, flags: c.flags, pad: c.pad}); !linuxerr.Equals(linuxerr.EINVAL, err) || m != -7 {
			t.Errorf("SYNC_IOC_MERGE with nonzero %s: got fence %d and %v, want -7 and EINVAL", c.name, m, err)
		}
	}

	if err := fileIoctl(t, tc, n, cmdSyncFileInfo, mem, badGuestAddr); !linuxerr.Equals(linuxerr.EFAULT, err) {
		t.Errorf("SYNC_IOC_FILE_INFO at a bad address: got %v, want EFAULT", err)
	}
	putSyncFileInfo(mem, 0, 1, 0, badGuestAddr)
	if err := fileIoctl(t, tc, n, cmdSyncFileInfo, mem, syncArgAddr); !linuxerr.Equals(linuxerr.EFAULT, err) {
		t.Errorf("SYNC_IOC_FILE_INFO with records at a bad address: got %v, want EFAULT", err)
	}
	if err := fileIoctl(t, tc, n, cmdSyncMerge, mem, badGuestAddr); !linuxerr.Equals(linuxerr.EFAULT, err) {
		t.Errorf("SYNC_IOC_MERGE at a bad address: got %v, want EFAULT", err)
	}

	// Numbers 1 and 2 as the guest sent them, SYNC_IOC_SET_DEADLINE, and the
	// numbers of the served requests with another size.
	for _, cmd := range []uint32{
		0xc0283e01,
		0xc0283e02,
		linux.IOW(syncIoctlType, 5, 16),
		linux.IOWR(syncIoctlType, nrSyncFileInfo, syncMergeDataSize),
		linux.IOWR(syncIoctlType, nrSyncMerge, syncFileInfoSize),
		linux.IOR(syncIoctlType, nrSyncFileInfo, syncFileInfoSize),
	} {
		putSyncFileInfo(mem, 0, 0, 0, syncRecordsAddr)
		if err := fileIoctl(t, tc, n, cmd, mem, syncArgAddr); !linuxerr.Equals(linuxerr.ENOTTY, err) {
			t.Errorf("request %#x: got %v, want ENOTTY", cmd, err)
		}
	}

	if got := tc.fdt.GetFDs(tc); !slices.Equal(got, fdsBefore) {
		t.Errorf("descriptors after the refusals = %v, want %v", got, fdsBefore)
	}
}

// verifyPartialRecords verifies a SYNC_IOC_FILE_INFO call with num_fences 1 on
// descriptor n, whose file has two fences. The call writes one record, with the
// obj_name wantFirst, and gives the count 2.
func verifyPartialRecords(t *testing.T, tc *testTaskCtx, n int32, wantFirst string) {
	t.Helper()
	mem := newGuestMem()
	fillCanary(mem, syncRecordsAddr, 2*syncFenceInfoSize)
	info, err := syncFileInfo(t, tc, n, mem, 1)
	if err != nil {
		t.Fatalf("SYNC_IOC_FILE_INFO(num_fences 1): %v", err)
	}
	if info.numFences != 2 {
		t.Errorf("num_fences after a call with 1 = %d, want 2", info.numFences)
	}
	if name, _ := cName(getSyncRecord(mem, 0).objName); name != wantFirst {
		t.Errorf("first record = %q, want %q", name, wantFirst)
	}
	if !canaryIntact(mem, syncRecordsAddr+syncFenceInfoSize, syncFenceInfoSize) {
		t.Errorf("a call with num_fences 1 wrote a second record")
	}
}

// verifyHalfRetired verifies that the merged file of descriptor m is active
// after one of its two fences retired.
func verifyHalfRetired(t *testing.T, tc *testTaskCtx, m int32) {
	t.Helper()
	if readable(t, tc, m) {
		t.Errorf("merged file %d is readable after one of two fences retired", m)
	}
	if info, _ := mustSyncInfo(t, tc, m); info.status != syncStatusActive {
		t.Errorf("merged file %d: status %d after one of two fences retired, want %d", m, info.status, syncStatusActive)
	}
}

// verifyBothRetired verifies that the merged file of descriptor m and both of
// its fences signaled.
func verifyBothRetired(t *testing.T, tc *testTaskCtx, m int32) {
	t.Helper()
	if !readable(t, tc, m) {
		t.Errorf("merged file %d is not readable after both fences retired", m)
	}
	info, recs := mustSyncInfo(t, tc, m)
	if info.status != syncStatusSignaled || recs[0].status != syncStatusSignaled || recs[1].status != syncStatusSignaled {
		t.Errorf("merged file %d: status %d records %+v after both retired, want all %d", m, info.status, recs, syncStatusSignaled)
	}
}

func TestSyncFileMerge(t *testing.T) {
	t.Run("two contexts", func(t *testing.T) {
		fake := newFakeRenderer()
		node := newTestNode(t, fake)
		fdA := node.openVenus(t)
		defer fdA.DecRef(node.ctx)
		fdB := node.openVenus(t)
		defer fdB.DecRef(node.ctx)
		calls := fake.createdCalls()
		ctxA, ctxB := calls[0].ctxID, calls[1].ctxID
		tc := newTestTaskCtx(t, node.ctx)

		a, idA := execFenceFD(t, node, tc, fdA, 0)
		b, idB := execFenceFD(t, node, tc, fdB, 0)
		ab := mustSyncMerge(t, tc, a, b, "ab")
		ba := mustSyncMerge(t, tc, b, a, "ba")

		for m, want := range map[int32][]string{
			ab: {objName(ctxA, 0), objName(ctxB, 0)},
			ba: {objName(ctxB, 0), objName(ctxA, 0)},
		} {
			info, recs := mustSyncInfo(t, tc, m)
			var got []string
			for _, r := range recs {
				name, _ := cName(r.objName)
				got = append(got, name)
			}
			if info.status != syncStatusActive || !slices.Equal(got, want) {
				t.Errorf("merged file %d: status %d fences %q, want %d and %q", m, info.status, got, syncStatusActive, want)
			}
		}
		abInfo, _ := mustSyncInfo(t, tc, ab)
		if name, ok := cName(abInfo.name); !ok || name != "ab" {
			t.Errorf("name of the merged file = %q (zero byte %v), want %q", name, ok, "ab")
		}

		// A call with num_fences 1 writes one record and gives the count 2.
		verifyPartialRecords(t, tc, ab, objName(ctxA, 0))

		f, _ := tc.fdt.Get(ab)
		e, ch := waiter.NewChannelEntry(waiter.ReadableEvents)
		if err := f.EventRegister(&e); err != nil {
			t.Fatalf("EventRegister: %v", err)
		}
		defer func() {
			f.EventUnregister(&e)
			f.DecRef(tc)
		}()

		// One retire leaves the merged files active, in either order of the
		// fences.
		fake.emitFenceDone(ctxA, 0, idA)
		for _, m := range []int32{ab, ba} {
			verifyHalfRetired(t, tc, m)
		}
		select {
		case <-ch:
			t.Errorf("a waiter of the merged file woke after one of two fences retired")
		default:
		}

		fake.emitFenceDone(ctxB, 0, idB)
		select {
		case <-ch:
		default:
			t.Errorf("a waiter of the merged file did not wake after both fences retired")
		}
		for _, m := range []int32{ab, ba} {
			verifyBothRetired(t, tc, m)
		}
	})

	t.Run("one ring", func(t *testing.T) {
		fake := newFakeRenderer()
		node := newTestNode(t, fake)
		fd := node.openVenus(t)
		defer fd.DecRef(node.ctx)
		ctxID := fake.createdCalls()[0].ctxID
		tc := newTestTaskCtx(t, node.ctx)

		const ring = 1
		x, idX := execFenceFD(t, node, tc, fd, ring)
		y, idY := execFenceFD(t, node, tc, fd, ring)
		if idX >= idY {
			t.Fatalf("fence IDs %d and %d, want the first below the second", idX, idY)
		}
		xy := mustSyncMerge(t, tc, x, y, "xy")
		yx := mustSyncMerge(t, tc, y, x, "yx")
		for _, m := range []int32{xy, yx} {
			if _, recs := mustSyncInfo(t, tc, m); len(recs) != 1 {
				t.Errorf("merged file %d holds %d fences, want 1", m, len(recs))
			}
		}

		// The merged file keeps the later fence, so the retire of the
		// earlier one leaves it active.
		fake.emitFenceDone(ctxID, ring, idX)
		for _, m := range []int32{xy, yx} {
			info, _ := mustSyncInfo(t, tc, m)
			if readable(t, tc, m) || info.status != syncStatusActive {
				t.Errorf("merged file %d: readable %v status %d after the retire of the earlier fence, want false and %d", m, readable(t, tc, m), info.status, syncStatusActive)
			}
		}
		fake.emitFenceDone(ctxID, ring, idY)
		for _, m := range []int32{xy, yx} {
			info, _ := mustSyncInfo(t, tc, m)
			if !readable(t, tc, m) || info.status != syncStatusSignaled {
				t.Errorf("merged file %d: readable %v status %d after the retire of both fences, want true and %d", m, readable(t, tc, m), info.status, syncStatusSignaled)
			}
		}
	})

	t.Run("signaled fences", func(t *testing.T) {
		fake := newFakeRenderer()
		node := newTestNode(t, fake)
		fdA := node.openVenus(t)
		defer fdA.DecRef(node.ctx)
		fdB := node.openVenus(t)
		defer fdB.DecRef(node.ctx)
		calls := fake.createdCalls()
		ctxA, ctxB := calls[0].ctxID, calls[1].ctxID
		tc := newTestTaskCtx(t, node.ctx)

		c, idC := execFenceFD(t, node, tc, fdA, 0)
		d, idD := execFenceFD(t, node, tc, fdB, 0)
		// D signals after C.
		fake.emitFenceDone(ctxA, 0, idC)
		fake.emitFenceDone(ctxB, 0, idD)
		_, recsC := mustSyncInfo(t, tc, c)
		_, recsD := mustSyncInfo(t, tc, d)
		tsC, tsD := recsC[0].timestampNS, recsD[0].timestampNS
		if tsC == 0 || tsC >= tsD {
			t.Fatalf("signal times C %d and D %d, want 0 < C < D", tsC, tsD)
		}

		for _, m := range []int32{mustSyncMerge(t, tc, c, d, "cd"), mustSyncMerge(t, tc, d, c, "dc")} {
			info, recs := mustSyncInfo(t, tc, m)
			if info.status != syncStatusSignaled || len(recs) != 1 {
				t.Fatalf("merged file %d: status %d with %d fences, want %d with 1", m, info.status, len(recs), syncStatusSignaled)
			}
			name, _ := cName(recs[0].objName)
			if recs[0].status != syncStatusSignaled || recs[0].timestampNS != tsD || name != objName(ctxB, 0) {
				t.Errorf("merged file %d: fence %q status %d time %d, want %q, %d, and the latest time %d", m, name, recs[0].status, recs[0].timestampNS, objName(ctxB, 0), syncStatusSignaled, tsD)
			}
			if !readable(t, tc, m) {
				t.Errorf("merged file %d of signaled fences is not readable", m)
			}
		}
	})

	// A fence whose submit is still in flight does not replace an older
	// fence of its ring. A failed submit signals it before the older fence.
	t.Run("fence of a submit in flight", func(t *testing.T) {
		fake := newFakeRenderer()
		node := newTestNode(t, fake)
		fd := node.openVenus(t)
		defer fd.DecRef(node.ctx)
		ctxID := fake.createdCalls()[0].ctxID
		tc := newTestTaskCtx(t, node.ctx)

		x, idX := execFenceFD(t, node, tc, fd, 0)
		fake.mu.Lock()
		fake.submitGate = make(chan struct{})
		fake.submitEntered = make(chan struct{}, 1)
		fake.submitErr = fmt.Errorf("write timeout")
		fake.mu.Unlock()
		done := make(chan error, 1)
		go func() {
			mem := newGuestMem()
			mem.put(t, syncArgAddr, virtgpuExecbuffer{Flags: virtgpuExecbufFenceFDOut})
			done <- node.ioctlWithCtx(tc, fd, cmdVirtgpuExecbuffer, mem, syncArgAddr)
		}()
		<-fake.submitEntered

		// The blocked call installed its output file at the next descriptor.
		inFlight := x + 1
		m, err := syncMerge(t, tc, x, mergeReq{name: "xp", fd2: inFlight})
		close(fake.submitGate)
		if err := <-done; !linuxerr.Equals(linuxerr.EIO, err) {
			t.Fatalf("EXECBUFFER with a failed submit: got %v, want EIO", err)
		}
		if err != nil {
			t.Fatalf("SYNC_IOC_MERGE with the file of a submit in flight: %v", err)
		}
		if _, recs := mustSyncInfo(t, tc, m); len(recs) != 2 {
			t.Errorf("merged file holds %d fences, want 2", len(recs))
		}
		if readable(t, tc, m) {
			t.Errorf("merged file is readable after the failed submit, before the older fence retired")
		}
		fake.emitFenceDone(ctxID, 0, idX)
		if !readable(t, tc, m) {
			t.Errorf("merged file is not readable after the older fence retired")
		}
	})

	t.Run("long name", func(t *testing.T) {
		fake := newFakeRenderer()
		node := newTestNode(t, fake)
		fd := node.openVenus(t)
		defer fd.DecRef(node.ctx)
		tc := newTestTaskCtx(t, node.ctx)
		a, _ := execFenceFD(t, node, tc, fd, 0)

		// A name of 32 bytes without a zero byte keeps its first 31 bytes.
		long := string(bytes.Repeat([]byte{'n'}, syncNameLen))
		m := mustSyncMerge(t, tc, a, a, long)
		info, _ := mustSyncInfo(t, tc, m)
		if name, ok := cName(info.name); !ok || name != long[:syncNameLen-1] {
			t.Errorf("name = %q (zero byte %v), want %q", name, ok, long[:syncNameLen-1])
		}
	})
}

func TestSyncFileMergeErrors(t *testing.T) {
	requireBlobHost(t)
	fake := newFakeSharingRenderer()
	node := newTestNode(t, fake)
	p := newPrimeProc(t, node, fake)
	q := newPrimeProc(t, node, fake)
	res := p.create(primeBackingSize)
	dma := p.mustExport(res.BoHandle)

	f, _ := execFenceFD(t, node, p.tc, p.fd, 0)
	gq, _ := execFenceFD(t, node, q.tc, q.fd, 0)
	g := q.give(p, gq)

	// A sync file of another device.
	otherFake := newFakeRenderer()
	otherNode := newTestNode(t, otherFake)
	otherFD := otherNode.openVenus(t)
	defer otherFD.DecRef(otherNode.ctx)
	foreign, _ := execFenceFD(t, otherNode, p.tc, otherFD, 0)

	// A sync file without fences of a device.
	plain, err := newSyncFile(p.tc, node.vfs, nil, "", []*fence{{}})
	if err != nil {
		t.Fatalf("newSyncFile: %v", err)
	}
	defer plain.DecRef(p.tc)
	plainFD, err := p.tc.fdt.NewFD(p.tc, 0, plain, kernel.FDFlags{})
	if err != nil {
		t.Fatalf("NewFD: %v", err)
	}
	renderFD, err := p.tc.fdt.NewFD(p.tc, 0, p.fd, kernel.FDFlags{})
	if err != nil {
		t.Fatalf("NewFD(render node): %v", err)
	}
	closed := p.give(p, f)
	closeTaskFD(t, p.tc, closed)

	fdsBefore := p.tc.fdt.GetFDs(p.tc)
	for _, c := range []struct {
		name string
		fd2  int32
		want *errors.Error
	}{
		{name: "DMA buffer file", fd2: dma, want: linuxerr.EINVAL},
		{name: "render node", fd2: renderFD, want: linuxerr.EINVAL},
		{name: "sync file of another device", fd2: foreign, want: linuxerr.EINVAL},
		{name: "sync file without a device", fd2: plainFD, want: linuxerr.EINVAL},
		{name: "closed descriptor", fd2: closed, want: linuxerr.EBADF},
		{name: "negative descriptor", fd2: -1, want: linuxerr.EBADF},
	} {
		if m, err := syncMerge(t, p.tc, f, mergeReq{name: "m", fd2: c.fd2}); !linuxerr.Equals(c.want, err) || m != -7 {
			t.Errorf("SYNC_IOC_MERGE with %s: got fence %d and %v, want -7 and %v", c.name, m, err, c.want)
		}
	}
	// A file of the other device refuses a sync file of this device too.
	if m, err := syncMerge(t, p.tc, foreign, mergeReq{name: "m", fd2: f}); !linuxerr.Equals(linuxerr.EINVAL, err) || m != -7 {
		t.Errorf("SYNC_IOC_MERGE of another device with this device: got fence %d and %v, want -7 and EINVAL", m, err)
	}
	if got := p.tc.fdt.GetFDs(p.tc); !slices.Equal(got, fdsBefore) {
		t.Errorf("descriptors after the refusals = %v, want %v", got, fdsBefore)
	}

	// The new descriptor has close-on-exec. A merge of a file with itself
	// holds the same fences.
	fg := mustSyncMerge(t, p.tc, f, g, "fg")
	if !p.tc.fdFlags(fg).CloseOnExec {
		t.Errorf("merged descriptor: close-on-exec is not set")
	}
	for _, src := range []int32{f, fg} {
		_, want := mustSyncInfo(t, p.tc, src)
		self := mustSyncMerge(t, p.tc, src, src, "self")
		if !p.tc.fdFlags(self).CloseOnExec {
			t.Errorf("merged descriptor %d: close-on-exec is not set", self)
		}
		_, got := mustSyncInfo(t, p.tc, self)
		if !slices.EqualFunc(got, want, func(a, b syncRecord) bool { return bytes.Equal(a.objName, b.objName) && a.status == b.status }) {
			t.Errorf("merge of descriptor %d with itself: fences %+v, want %+v", src, got, want)
		}
	}
}

func TestSyncFileReleaseRemovesWaiters(t *testing.T) {
	fake := newFakeRenderer()
	node := newTestNode(t, fake)
	fdA := node.openVenus(t)
	defer fdA.DecRef(node.ctx)
	fdB := node.openVenus(t)
	defer fdB.DecRef(node.ctx)
	calls := fake.createdCalls()
	ctxA, ctxB := calls[0].ctxID, calls[1].ctxID
	tc := newTestTaskCtx(t, node.ctx)

	a, idA := execFenceFD(t, node, tc, fdA, 0)
	b, idB := execFenceFD(t, node, tc, fdB, 0)
	fences := append(pendingFences(t, node, ctxA, 0), pendingFences(t, node, ctxB, 0)...)
	if len(fences) != 2 {
		t.Fatalf("pending fences = %d, want 2", len(fences))
	}
	m := mustSyncMerge(t, tc, a, b, "m")
	closeTaskFD(t, tc, a)
	closeTaskFD(t, tc, b)

	// Only the merged file refers to the fences now.
	for i, f := range fences {
		if f.queue.IsEmpty() {
			t.Fatalf("fence %d has no waiter of the merged file", i)
		}
	}
	closeTaskFD(t, tc, m)
	for i, f := range fences {
		if f.signaled.Load() {
			t.Fatalf("fence %d signaled before the release", i)
		}
		if !f.queue.IsEmpty() {
			t.Errorf("fence %d keeps a waiter after the release of the merged file", i)
		}
	}

	// A signal after the release reaches no file.
	fake.emitFenceDone(ctxA, 0, idA)
	fake.emitFenceDone(ctxB, 0, idB)
}

// TestSyncFileConcurrentUse runs merges, records, waits, signals, and releases
// of sync files at once. A run under the race detector covers the callbacks of
// the files.
func TestSyncFileConcurrentUse(t *testing.T) {
	fake := newFakeRenderer()
	node := newTestNode(t, fake)
	fdA := node.openVenus(t)
	defer fdA.DecRef(node.ctx)
	fdB := node.openVenus(t)
	defer fdB.DecRef(node.ctx)
	calls := fake.createdCalls()
	ctxA, ctxB := calls[0].ctxID, calls[1].ctxID
	tc := newTestTaskCtx(t, node.ctx)

	ioctl := func(n int32, cmd uint32, mem *guestMem) error {
		f, _ := tc.fdt.Get(n)
		if f == nil {
			return linuxerr.EBADF
		}
		defer f.DecRef(tc)
		var args arch.SyscallArguments
		args[1] = arch.SyscallArgument{Value: uintptr(cmd)}
		args[2] = arch.SyscallArgument{Value: uintptr(syncArgAddr)}
		_, err := f.Ioctl(tc, &mem.BytesIO, 0, args)
		return err
	}

	const (
		rounds    = 50
		wakeLimit = 10 * time.Second // for the waiter of each round
	)
	timeout := time.NewTimer(wakeLimit)
	defer timeout.Stop()
	for range rounds {
		a, idA := execFenceFD(t, node, tc, fdA, 0)
		b, idB := execFenceFD(t, node, tc, fdB, 0)
		var wg sync.WaitGroup
		for range 4 {
			wg.Go(func() {
				mem := newGuestMem()
				putSyncMerge(mem, mergeReq{name: "m", fd2: b})
				if err := ioctl(a, cmdSyncMerge, mem); err != nil {
					t.Errorf("SYNC_IOC_MERGE: %v", err)
					return
				}
				m := int32(binary.LittleEndian.Uint32(mem.readBytes(syncArgAddr+syncMergeFenceOff, 4)))
				putSyncFileInfo(mem, 0, 2, 0, syncRecordsAddr)
				if err := ioctl(m, cmdSyncFileInfo, mem); err != nil {
					t.Errorf("SYNC_IOC_FILE_INFO: %v", err)
				}
				if f := tc.fdt.Remove(tc, m); f != nil {
					f.DecRef(tc)
				}
			})
		}
		wg.Go(func() {
			f, _ := tc.fdt.Get(a)
			defer f.DecRef(tc)
			e, ch := waiter.NewChannelEntry(waiter.ReadableEvents)
			f.EventRegister(&e)
			defer f.EventUnregister(&e)
			if f.Readiness(waiter.ReadableEvents) != 0 {
				return
			}
			timeout.Reset(wakeLimit)
			select {
			case <-ch:
			case <-timeout.C:
				t.Errorf("a waiter of the output file did not wake")
			}
		})
		wg.Go(func() {
			fake.emitFenceDone(ctxA, 0, idA)
			fake.emitFenceDone(ctxB, 0, idB)
		})
		wg.Wait()
		fences := []*fence{}
		for _, n := range []int32{a, b} {
			f, _ := tc.fdt.Get(n)
			fences = append(fences, f.Impl().(*syncFileFD).fences...)
			f.DecRef(tc)
			closeTaskFD(t, tc, n)
		}
		for i, f := range fences {
			if !f.queue.IsEmpty() {
				t.Fatalf("fence %d keeps a waiter after the release of every file", i)
			}
		}
	}
}

// TestSyncFileMergeRacesARetire retires a fence between the first reading of
// its state in newSyncFile and the registration of the callback. The merged
// file must still count that signal.
func TestSyncFileMergeRacesARetire(t *testing.T) {
	fake := newFakeRenderer()
	node := newTestNode(t, fake)
	fdA := node.openVenus(t)
	defer fdA.DecRef(node.ctx)
	fdB := node.openVenus(t)
	defer fdB.DecRef(node.ctx)
	calls := fake.createdCalls()
	ctxA, ctxB := calls[0].ctxID, calls[1].ctxID
	tc := newTestTaskCtx(t, node.ctx)

	a, idA := execFenceFD(t, node, tc, fdA, 0)
	b, idB := execFenceFD(t, node, tc, fdB, 0)
	retired := false
	node.dev.syncFileRegisterHook = func(f *fence) {
		if !retired && f.ctxID == ctxA {
			retired = true
			fake.emitFenceDone(ctxA, 0, idA)
		}
	}
	m := mustSyncMerge(t, tc, a, b, "m")
	node.dev.syncFileRegisterHook = nil
	if !retired {
		t.Fatalf("the merge did not register a callback on the active fence")
	}

	f, _ := tc.fdt.Get(m)
	defer f.DecRef(tc)
	e, ch := waiter.NewChannelEntry(waiter.ReadableEvents)
	if err := f.EventRegister(&e); err != nil {
		t.Fatalf("EventRegister: %v", err)
	}
	defer f.EventUnregister(&e)
	if readable(t, tc, m) {
		t.Fatalf("merged file is readable while a fence is active")
	}
	fake.emitFenceDone(ctxB, 0, idB)
	select {
	case <-ch:
	default:
		t.Errorf("a waiter of the merged file did not wake after both fences retired")
	}
	if !readable(t, tc, m) {
		t.Errorf("merged file is not readable after both fences retired")
	}
}

// hookClock is a stepClock that runs onNow before each reading.
type hookClock struct {
	stepClock
	onNow func()
}

func (c *hookClock) Now() ktime.Time {
	if c.onNow != nil {
		c.onNow()
	}
	return c.stepClock.Now()
}

// TestSyncFileSignalStoresTimeFirst reads the sync file while signal reads the
// guest clock. A reader that sees status 1 must also see a nonzero time. The
// test sees an order fault only when the clock reading comes after the
// store of the status. A fault that reads the clock first and then swaps the
// two stores needs the race detector.
func TestSyncFileSignalStoresTimeFirst(t *testing.T) {
	fake := newFakeRenderer()
	node := newTestNode(t, fake)
	clock := &hookClock{}
	node.dev.guestClock = func(context.Context) ktime.Clock { return clock }
	fd := node.openVenus(t)
	defer fd.DecRef(node.ctx)
	ctxID := fake.createdCalls()[0].ctxID
	tc := newTestTaskCtx(t, node.ctx)
	n, id := execFenceFD(t, node, tc, fd, 0)

	var (
		seen   bool
		status int32
		ts     uint64
		err    error
	)
	clock.onNow = func() {
		f, _ := tc.fdt.Get(n)
		if f == nil {
			err = linuxerr.EBADF
			return
		}
		defer f.DecRef(tc)
		mem := newGuestMem()
		putSyncFileInfo(mem, 0, 1, 0, syncRecordsAddr)
		var args arch.SyscallArguments
		args[1] = arch.SyscallArgument{Value: uintptr(cmdSyncFileInfo)}
		args[2] = arch.SyscallArgument{Value: uintptr(syncArgAddr)}
		_, err = f.Ioctl(tc, &mem.BytesIO, 0, args)
		seen = true
		status = getSyncFileInfo(mem, syncArgAddr).status
		ts = getSyncRecord(mem, 0).timestampNS
	}
	fake.emitFenceDone(ctxID, 0, id)
	clock.onNow = nil

	if !seen || err != nil {
		t.Fatalf("the reading during the signal did not run: seen %v, error %v", seen, err)
	}
	if status == syncStatusSignaled && ts == 0 {
		t.Errorf("a reader during the signal saw status %d with time 0", status)
	}
	info, recs := mustSyncInfo(t, tc, n)
	if info.status != syncStatusSignaled || recs[0].timestampNS == 0 {
		t.Errorf("after the signal: status %d time %d, want %d and a nonzero time", info.status, recs[0].timestampNS, syncStatusSignaled)
	}
}

// TestSyncFileLayoutFromDocumentation encodes the request and decodes the
// reply with the literal offsets of the documented layouts. It does not use
// the constants of the package.
func TestSyncFileLayoutFromDocumentation(t *testing.T) {
	fake := newFakeRenderer()
	node := newTestNode(t, fake)
	fd := node.openVenus(t)
	defer fd.DecRef(node.ctx)
	ctxID := fake.createdCalls()[0].ctxID
	tc := newTestTaskCtx(t, node.ctx)
	n, id := execFenceFD(t, node, tc, fd, 3)
	before := node.clock.Now().Nanoseconds()
	fake.emitFenceDone(ctxID, 3, id)
	after := node.clock.Now().Nanoseconds()

	le := binary.LittleEndian
	name := func(s string) []byte {
		b := make([]byte, 32)
		copy(b, s)
		return b
	}

	// struct sync_file_info: name[32] at 0, status at 32, flags at 36,
	// num_fences at 40, pad at 44, sync_fence_info at 48. Size 56.
	const records = 0x2000
	req := make([]byte, 56)
	copy(req[0:32], bytes.Repeat([]byte{'x'}, 32))
	le.PutUint32(req[32:], 0x7777)
	le.PutUint32(req[40:], 1)
	le.PutUint64(req[48:], records)
	mem := newGuestMem()
	mem.writeBytes(syncArgAddr, req)
	if err := fileIoctl(t, tc, n, 0xc0383e04, mem, syncArgAddr); err != nil {
		t.Fatalf("SYNC_IOC_FILE_INFO: %v", err)
	}
	want := make([]byte, 56)
	copy(want[0:32], name(fmt.Sprintf("ctx%d-ring3", ctxID)))
	le.PutUint32(want[32:], 1)
	le.PutUint32(want[40:], 1)
	le.PutUint64(want[48:], records)
	if got := mem.readBytes(syncArgAddr, 56); !bytes.Equal(got, want) {
		t.Errorf("sync_file_info reply\n got %x\nwant %x", got, want)
	}

	// struct sync_fence_info: obj_name[32] at 0, driver_name[32] at 32,
	// status at 64, flags at 68, timestamp_ns at 72. Size 80.
	rec := mem.readBytes(records, 80)
	ts := int64(le.Uint64(rec[72:]))
	if ts <= before || ts >= after {
		t.Errorf("timestamp_ns at offset 72 = %d, want a time between %d and %d", ts, before, after)
	}
	wantRec := make([]byte, 80)
	copy(wantRec[0:32], name(fmt.Sprintf("ctx%d-ring3", ctxID)))
	copy(wantRec[32:64], name("virtio_gpu"))
	le.PutUint32(wantRec[64:], 1)
	le.PutUint64(wantRec[72:], uint64(ts))
	if !bytes.Equal(rec, wantRec) {
		t.Errorf("sync_fence_info record\n got %x\nwant %x", rec, wantRec)
	}

	// struct sync_merge_data: name[32] at 0, fd2 at 32, fence at 36, flags at
	// 40, pad at 44. Size 48. Only fence changes.
	merge := make([]byte, 48)
	copy(merge[0:32], name("doc"))
	le.PutUint32(merge[32:], uint32(n))
	le.PutUint32(merge[36:], 0xfffffff9)
	mem.writeBytes(syncArgAddr, merge)
	if err := fileIoctl(t, tc, n, 0xc0303e03, mem, syncArgAddr); err != nil {
		t.Fatalf("SYNC_IOC_MERGE: %v", err)
	}
	got := mem.readBytes(syncArgAddr, 48)
	m := int32(le.Uint32(got[36:]))
	wantMerge := bytes.Clone(merge)
	le.PutUint32(wantMerge[36:], uint32(m))
	if m < 0 || m == n || !bytes.Equal(got, wantMerge) {
		t.Errorf("sync_merge_data reply\n got %x\nwant a new descriptor at offset 36 of %x", got, merge)
	}
	putSyncFileInfo(mem, 0, 0, 0, syncRecordsAddr)
	if err := fileIoctl(t, tc, m, 0xc0383e04, mem, syncArgAddr); err != nil {
		t.Fatalf("SYNC_IOC_FILE_INFO of the merged file: %v", err)
	}
	if got := mem.readBytes(syncArgAddr, 32); !bytes.Equal(got, name("doc")) {
		t.Errorf("name of the merged file = %q, want %q", got, "doc")
	}
}

// copyOutFailIO refuses each copy-out to addr, and serves each other access
// from IO.
type copyOutFailIO struct {
	usermem.IO
	addr hostarch.Addr
}

func (c *copyOutFailIO) CopyOut(ctx context.Context, addr hostarch.Addr, src []byte, opts usermem.IOOpts) (int, error) {
	if addr == c.addr {
		return 0, linuxerr.EFAULT
	}
	return c.IO.CopyOut(ctx, addr, src, opts)
}

// TestSyncFileMergeRollsBackWhenTheReplyFails makes the copy-out of the reply
// fail. The guest cannot learn the new descriptor, so no new descriptor and
// no new file must remain.
func TestSyncFileMergeRollsBackWhenTheReplyFails(t *testing.T) {
	fake := newFakeRenderer()
	node := newTestNode(t, fake)
	fd := node.openVenus(t)
	defer fd.DecRef(node.ctx)
	tc := newTestTaskCtx(t, node.ctx)
	n, _ := execFenceFD(t, node, tc, fd, 0)
	fdsBefore := tc.fdt.GetFDs(tc)
	filesBefore := node.vfs.NumFiles()

	mem := newGuestMem()
	putSyncMerge(mem, mergeReq{name: "m", fd2: n})
	f, _ := tc.fdt.Get(n)
	var args arch.SyscallArguments
	args[1] = arch.SyscallArgument{Value: uintptr(cmdSyncMerge)}
	args[2] = arch.SyscallArgument{Value: uintptr(syncArgAddr)}
	_, err := f.Ioctl(tc, &copyOutFailIO{IO: &mem.BytesIO, addr: syncArgAddr}, 0, args)
	f.DecRef(tc)
	if !linuxerr.Equals(linuxerr.EFAULT, err) {
		t.Fatalf("SYNC_IOC_MERGE with a failed reply: got %v, want EFAULT", err)
	}
	if got := tc.fdt.GetFDs(tc); !slices.Equal(got, fdsBefore) {
		t.Errorf("descriptors after the failed reply = %v, want %v", got, fdsBefore)
	}
	if got := node.vfs.NumFiles(); got != filesBefore {
		t.Errorf("vfs.NumFiles() after the failed reply = %d, want %d", got, filesBefore)
	}
}

// TestSyncFileSelfMergeOfAFenceInFlight merges a file of a fence whose submit
// is in flight with itself. The result holds that fence once.
func TestSyncFileSelfMergeOfAFenceInFlight(t *testing.T) {
	p := &fence{ctxID: 1, ring: 0, id: 7}
	got, err := mergeFences([]*fence{p}, []*fence{p})
	if err != nil || len(got) != 1 || got[0] != p {
		t.Fatalf("mergeFences of one fence in flight with itself = %v, %v; want the fence once", got, err)
	}
	p.committed.Store(true)
	got, err = mergeFences([]*fence{p}, []*fence{p})
	if err != nil || len(got) != 1 || got[0] != p {
		t.Fatalf("mergeFences of one committed fence with itself = %v, %v; want the fence once", got, err)
	}
}
