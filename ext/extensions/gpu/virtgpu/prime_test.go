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
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"z.gfire.dev/gvx/ext/extensions/gpu/gpuproto"
	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/context"
	gverrors "z.gfire.dev/gvx/pkg/errors"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/safemem"
	"z.gfire.dev/gvx/pkg/sentry/arch"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/sentry/memmap"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
)

const primeBackingSize = blobAlignment

// primeProc is one guest process: a task context with its own descriptor
// table, and one DRM file with a virgl context.
type primeProc struct {
	t      *testing.T
	node   *testNode
	fake   *fakeRenderer
	tc     *testTaskCtx
	fd     *vfs.FileDescription
	ctxID  uint32
	closed bool
}

func newPrimeProc(t *testing.T, node *testNode, fake *fakeRenderer) *primeProc {
	t.Helper()
	before := len(fake.createdCalls())
	tc := newTestTaskCtx(t, node.ctx)
	fd := node.openVirgl(t)
	calls := fake.createdCalls()
	if len(calls) != before+1 {
		fd.DecRef(node.ctx)
		t.Fatalf("CONTEXT_INIT made %d contexts, want 1", len(calls)-before)
	}
	p := &primeProc{t: t, node: node, fake: fake, tc: tc, fd: fd, ctxID: calls[before].ctxID}
	t.Cleanup(p.closeDRM)
	return p
}

// closeDRM drops the reference of the process on its DRM file. It is safe to
// call more than once.
func (p *primeProc) closeDRM() {
	if !p.closed {
		p.closed = true
		p.fd.DecRef(p.node.ctx)
	}
}

func (p *primeProc) ioctl(cmd uint32, mem *guestMem, addr hostarch.Addr) error {
	return p.node.ioctlWithCtx(p.tc, p.fd, cmd, mem, addr)
}

func (p *primeProc) create(size uint32) virtgpuResourceCreate {
	p.t.Helper()
	mem := newGuestMem()
	mem.put(p.t, 0x1000, virtgpuResourceCreate{Size: size})
	if err := p.ioctl(cmdVirtgpuResourceCreate, mem, 0x1000); err != nil {
		p.t.Fatalf("RESOURCE_CREATE: %v", err)
	}
	var out virtgpuResourceCreate
	mem.get(p.t, 0x1000, &out)
	return out
}

// export runs PRIME_HANDLE_TO_FD. The argument starts with the descriptor -7,
// so a test can see whether a refused call wrote one.
func (p *primeProc) export(handle, flags uint32) (int32, error) {
	mem := newGuestMem()
	mem.put(p.t, 0x1000, drmPrimeHandle{Handle: handle, Flags: flags, FD: -7})
	err := p.ioctl(cmdPrimeHandleToFD, mem, 0x1000)
	var out drmPrimeHandle
	mem.get(p.t, 0x1000, &out)
	return out.FD, err
}

func (p *primeProc) mustExport(handle uint32) int32 {
	p.t.Helper()
	fd, err := p.export(handle, drmCloexec|drmRdwr)
	if err != nil {
		p.t.Fatalf("PRIME_HANDLE_TO_FD(%d): %v", handle, err)
	}
	return fd
}

// importFD runs PRIME_FD_TO_HANDLE. The argument starts with the handle 0xdead.
func (p *primeProc) importFD(fd int32) (uint32, error) {
	mem := newGuestMem()
	mem.put(p.t, 0x1000, drmPrimeHandle{FD: fd, Handle: 0xdead})
	err := p.ioctl(cmdPrimeFDToHandle, mem, 0x1000)
	var out drmPrimeHandle
	mem.get(p.t, 0x1000, &out)
	return out.Handle, err
}

func (p *primeProc) mustImport(fd int32) uint32 {
	p.t.Helper()
	h, err := p.importFD(fd)
	if err != nil {
		p.t.Fatalf("PRIME_FD_TO_HANDLE(%d): %v", fd, err)
	}
	return h
}

func (p *primeProc) gemClose(handle uint32) error {
	mem := newGuestMem()
	mem.put(p.t, 0x1000, drmGemClose{Handle: handle})
	return p.ioctl(cmdGemClose, mem, 0x1000)
}

func (p *primeProc) mustGemClose(handle uint32) {
	p.t.Helper()
	if err := p.gemClose(handle); err != nil {
		p.t.Fatalf("GEM_CLOSE(%d): %v", handle, err)
	}
}

// give installs the file of fd in the descriptor table of q, as a socket does
// with a descriptor in a message. It returns the descriptor of q.
func (p *primeProc) give(q *primeProc, fd int32) int32 {
	p.t.Helper()
	f, _ := p.tc.fdt.Get(fd)
	if f == nil {
		p.t.Fatalf("process has no file at descriptor %d", fd)
	}
	defer f.DecRef(p.tc)
	n, err := q.tc.fdt.NewFD(q.tc, 0, f, kernel.FDFlags{})
	if err != nil {
		p.t.Fatalf("NewFD: %v", err)
	}
	return n
}

// closeFD closes the descriptor fd, as close(2) does.
func (p *primeProc) closeFD(fd int32) {
	p.t.Helper()
	f := p.tc.fdt.Remove(p.tc, fd)
	if f == nil {
		p.t.Fatalf("process has no file at descriptor %d", fd)
	}
	f.DecRef(p.tc)
}

// mapHandle maps length bytes of the handle through the render node, as MAP
// and mmap do.
func (p *primeProc) mapHandle(handle uint32, length uint64) memmap.MMapOpts {
	p.t.Helper()
	opts := memmap.MMapOpts{Offset: mustMapOffset(p.t, p.node, p.fd, handle), Length: length}
	if err := p.fd.ConfigureMMap(p.node.ctx, &opts); err != nil {
		p.t.Fatalf("ConfigureMMap(handle %d): %v", handle, err)
	}
	return opts
}

// resourceInfo returns the reply of RESOURCE_INFO for handle.
func (p *primeProc) resourceInfo(handle uint32) virtgpuResourceInfo {
	p.t.Helper()
	mem := newGuestMem()
	mem.put(p.t, 0x1000, virtgpuResourceInfo{BoHandle: handle})
	if err := p.ioctl(cmdVirtgpuResourceInfo, mem, 0x1000); err != nil {
		p.t.Fatalf("RESOURCE_INFO(%d): %v", handle, err)
	}
	var info virtgpuResourceInfo
	mem.get(p.t, 0x1000, &info)
	return info
}

// transferBothWays runs TRANSFER_TO_HOST and then TRANSFER_FROM_HOST on one row
// of handle.
func (p *primeProc) transferBothWays(handle uint32) {
	p.t.Helper()
	mem := newGuestMem()
	mem.put(p.t, 0x1000, virtgpu3DTransfer{BoHandle: handle, Box: virtgpu3DBox{W: 32, H: 1, D: 1}})
	if err := p.ioctl(cmdVirtgpuTransferToHost, mem, 0x1000); err != nil {
		p.t.Fatalf("TRANSFER_TO_HOST(%d): %v", handle, err)
	}
	if err := p.ioctl(cmdVirtgpuTransferFromHost, mem, 0x1000); err != nil {
		p.t.Fatalf("TRANSFER_FROM_HOST(%d): %v", handle, err)
	}
}

// access returns the bytes of a mapping.
func access(t *testing.T, ctx context.Context, opts *memmap.MMapOpts, at hostarch.AccessType) (safemem.BlockSeq, func()) {
	t.Helper()
	req := memmap.MappableRange{Start: opts.Offset, End: opts.Offset + opts.Length}
	ts, err := opts.Mappable.Translate(ctx, req, req, at)
	if err != nil {
		t.Fatalf("Translate: %v", err)
	}
	fr := memmap.FileRange{Start: ts[0].Offset, End: ts[0].Offset + ts[0].Source.Length()}
	ts[0].File.IncRef(fr, 0)
	bs, err := ts[0].File.MapInternal(fr, at)
	if err != nil {
		ts[0].File.DecRef(fr)
		t.Fatalf("MapInternal: %v", err)
	}
	return bs, func() { ts[0].File.DecRef(fr) }
}

func writeMapping(t *testing.T, ctx context.Context, opts *memmap.MMapOpts, data []byte) {
	t.Helper()
	bs, done := access(t, ctx, opts, hostarch.ReadWrite)
	defer done()
	if _, err := safemem.CopySeq(bs, safemem.BlockSeqOf(safemem.BlockFromSafeSlice(data))); err != nil {
		t.Fatalf("write the mapping: %v", err)
	}
}

func readMapping(t *testing.T, ctx context.Context, opts *memmap.MMapOpts, n int) []byte {
	t.Helper()
	bs, done := access(t, ctx, opts, hostarch.Read)
	defer done()
	out := make([]byte, n)
	if _, err := safemem.CopySeq(safemem.BlockSeqOf(safemem.BlockFromSafeSlice(out)), bs); err != nil {
		t.Fatalf("read the mapping: %v", err)
	}
	return out
}

// shareOps are the renderer operations that change which context holds a resource.
var shareOps = []string{"AttachResource", "DetachResource", "UnrefResource"}

// opsOn returns the renderer operations of the kinds on resource resID, in order.
func opsOn(fake *fakeRenderer, resID uint32, kinds ...string) []fakeOp {
	var out []fakeOp
	for _, op := range fake.opLog() {
		if op.resID == resID && slices.Contains(kinds, op.kind) {
			out = append(out, op)
		}
	}
	return out
}

func wantOps(t *testing.T, got []fakeOp, want ...fakeOp) {
	t.Helper()
	if len(got) != len(want) {
		t.Fatalf("operations = %+v, want %+v", got, want)
	}
	for i := range want {
		if got[i].kind != want[i].kind || got[i].ctxID != want[i].ctxID || got[i].resID != want[i].resID {
			t.Fatalf("operation %d = %+v, want %+v (all: %+v)", i, got[i], want[i], got)
		}
	}
}

func primeOp(kind string, ctxID, resID uint32) fakeOp {
	return fakeOp{kind: kind, ctxID: ctxID, resID: resID}
}

func TestPrimeABI(t *testing.T) {
	if got := binary.Size(drmPrimeHandle{}); got != 12 {
		t.Fatalf("sizeof drm_prime_handle = %d, want 12", got)
	}
	// _IOWR('d', nr, 12 bytes) has direction 3 in bits 30 and 31 and size 12 in
	// bits 16 to 29. It has type 'd' (0x64) in bits 8 to 15, and then the number.
	if cmdPrimeHandleToFD != 0xc00c642d || cmdPrimeFDToHandle != 0xc00c642e {
		t.Fatalf("cmdPrimeHandleToFD = %#x, cmdPrimeFDToHandle = %#x, want 0xc00c642d and 0xc00c642e", cmdPrimeHandleToFD, cmdPrimeFDToHandle)
	}
	if drmCloexec != linux.O_CLOEXEC || drmRdwr != linux.O_RDWR {
		t.Fatalf("drmCloexec = %#x, drmRdwr = %#x, want O_CLOEXEC and O_RDWR", drmCloexec, drmRdwr)
	}
	if drmPrimeCapImport != 1 || drmPrimeCapExport != 2 {
		t.Fatalf("prime capabilities = %d and %d, want 1 and 2", drmPrimeCapImport, drmPrimeCapExport)
	}
}

func TestPrimeCapability(t *testing.T) {
	for _, tc := range []struct {
		name string
		fake *fakeRenderer
		want uint64
	}{
		{"renderer that shares resources", newFakeSharingRenderer(), 3},
		{"renderer that does not share", newFakeVirglRenderer(), 0},
		{"venus renderer, also with the flag", func() *fakeRenderer { f := newFakeRenderer(); f.shares = true; return f }(), 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			node := newTestNode(t, tc.fake)
			fd := node.open(t)
			defer fd.DecRef(node.ctx)
			mem := newGuestMem()
			mem.put(t, 0x1000, drmGetCap{Capability: drmCapPrime, Value: 0xdeadbeef})
			if err := node.ioctl(fd, cmdGetCap, mem, 0x1000); err != nil {
				t.Fatalf("GET_CAP(PRIME): %v", err)
			}
			var out drmGetCap
			mem.get(t, 0x1000, &out)
			if out.Value != tc.want {
				t.Fatalf("DRM_CAP_PRIME = %d, want %d", out.Value, tc.want)
			}
		})
	}
}

func TestPrimeIsRefusedWithoutTheFeature(t *testing.T) {
	for _, tc := range []struct {
		name string
		fake *fakeRenderer
	}{
		{"virgl renderer that does not share", newFakeVirglRenderer()},
		{"venus renderer", newFakeRenderer()},
	} {
		t.Run(tc.name, func(t *testing.T) {
			node := newTestNode(t, tc.fake)
			fd := node.open(t)
			defer fd.DecRef(node.ctx)
			dctx := &captureDebugCtx{Context: node.ctx}
			mem := newGuestMem()
			for _, c := range []struct {
				name string
				cmd  uint32
			}{
				{"DRM_IOCTL_PRIME_HANDLE_TO_FD", cmdPrimeHandleToFD},
				{"DRM_IOCTL_PRIME_FD_TO_HANDLE", cmdPrimeFDToHandle},
			} {
				for attempt := range 2 {
					mem.put(t, 0x1000, drmPrimeHandle{Handle: 1, FD: 3})
					if err := node.ioctlWithCtx(dctx, fd, c.cmd, mem, 0x1000); !linuxerr.Equals(linuxerr.EOPNOTSUPP, err) {
						t.Errorf("%s attempt %d: got %v, want EOPNOTSUPP", c.name, attempt+1, err)
					}
				}
				lines := dctx.takeLines()
				if len(lines) != 1 || !strings.Contains(lines[0], "refused ioctl "+c.name) {
					t.Errorf("%s debug lines = %q, want one line that names it", c.name, lines)
				}
			}
			if got := tc.fake.opLog(); len(got) != 0 {
				t.Errorf("renderer operations = %+v, want none", got)
			}
		})
	}
}

func TestPrimeRoundTrip(t *testing.T) {
	requireBlobHost(t)
	fake := newFakeSharingRenderer()
	node := newTestNode(t, fake)
	a := newPrimeProc(t, node, fake)
	b := newPrimeProc(t, node, fake)

	res := a.create(primeBackingSize)
	pattern := bytes.Repeat([]byte{0x5a, 0xc3, 0x11}, 100)
	mapA := a.mapHandle(res.BoHandle, primeBackingSize)
	defer mapA.MappingIdentity.DecRef(node.ctx)
	writeMapping(t, node.ctx, &mapA, pattern)

	fdA := a.mustExport(res.BoHandle)
	if fdA < 3 {
		t.Fatalf("exported descriptor = %d, want a new descriptor of the table", fdA)
	}
	fdB := a.give(b, fdA)
	h := b.mustImport(fdB)
	if h == 0 {
		t.Fatal("PRIME_FD_TO_HANDLE gave handle 0")
	}

	// B names the same resource and the same size.
	if info := b.resourceInfo(h); info.ResHandle != res.ResHandle || info.Size != primeBackingSize {
		t.Fatalf("RESOURCE_INFO = %+v, want resource %d of %d bytes", info, res.ResHandle, primeBackingSize)
	}

	// B maps the same bytes, through the render node and through the DMA buffer file.
	mapB := b.mapHandle(h, primeBackingSize)
	defer mapB.MappingIdentity.DecRef(node.ctx)
	if got := readMapping(t, node.ctx, &mapB, len(pattern)); !bytes.Equal(got, pattern) {
		t.Fatalf("B reads % x, want the bytes that A wrote", got[:8])
	}
	dmabuf, _ := b.tc.fdt.Get(fdB)
	defer dmabuf.DecRef(node.ctx)
	mapD := memmap.MMapOpts{Length: primeBackingSize}
	if err := dmabuf.ConfigureMMap(node.ctx, &mapD); err != nil {
		t.Fatalf("mmap of the DMA buffer file: %v", err)
	}
	defer mapD.MappingIdentity.DecRef(node.ctx)
	if got := readMapping(t, node.ctx, &mapD, len(pattern)); !bytes.Equal(got, pattern) {
		t.Fatalf("the DMA buffer mapping reads % x, want the bytes that A wrote", got[:8])
	}
	if view := fake.blobMemory(res.ResHandle); !bytes.Equal(view[:len(pattern)], pattern) {
		t.Fatal("the view of the renderer lacks the bytes that A wrote")
	}
	// A write through the DMA buffer reaches the other mappings.
	writeMapping(t, node.ctx, &mapD, []byte{9, 8, 7, 6})
	if got := readMapping(t, node.ctx, &mapA, 4); !bytes.Equal(got, []byte{9, 8, 7, 6}) {
		t.Fatalf("A reads % x after a write through the DMA buffer, want 09 08 07 06", got)
	}

	// B can transfer the resource, in its own context.
	b.transferBothWays(h)
	calls := fake.transferCalls()
	if len(calls) != 2 || calls[0].CtxID != b.ctxID || calls[0].ResID != res.ResHandle || calls[1].CtxID != b.ctxID {
		t.Fatalf("transfers = %+v, want two in the context of B on resource %d", calls, res.ResHandle)
	}
}

func TestPrimeDMABufferFlags(t *testing.T) {
	requireBlobHost(t)
	fake := newFakeSharingRenderer()
	node := newTestNode(t, fake)
	a := newPrimeProc(t, node, fake)
	res := a.create(primeBackingSize)

	for _, tc := range []struct {
		name     string
		flags    uint32
		cloexec  bool
		writable bool
		wantErr  *gverrors.Error
	}{
		{"both flags", drmCloexec | drmRdwr, true, true, nil},
		{"close on exec only", drmCloexec, true, false, nil},
		{"read and write only", drmRdwr, false, true, nil},
		{"no flag", 0, false, false, nil},
		{"unknown flag", 1 << 30, false, false, linuxerr.EINVAL},
		{"unknown flag with good flags", drmCloexec | drmRdwr | 0x4, false, false, linuxerr.EINVAL},
		{"O_NONBLOCK is not a DRM flag", linux.O_NONBLOCK, false, false, linuxerr.EINVAL},
	} {
		t.Run(tc.name, func(t *testing.T) {
			before := node.vfs.NumFiles()
			fd, err := a.export(res.BoHandle, tc.flags)
			if tc.wantErr != nil {
				if !linuxerr.Equals(tc.wantErr, err) {
					t.Fatalf("PRIME_HANDLE_TO_FD(%#x) = %v, want %v", tc.flags, err, tc.wantErr)
				}
				if fd != -7 {
					t.Errorf("a refused export wrote descriptor %d into the argument", fd)
				}
				if got := node.vfs.NumFiles(); got != before {
					t.Errorf("a refused export left %d files", got-before)
				}
				return
			}
			if err != nil {
				t.Fatalf("PRIME_HANDLE_TO_FD(%#x): %v", tc.flags, err)
			}
			defer a.closeFD(fd)
			f := a.tc.file(fd)
			if got := a.tc.fdFlags(fd).CloseOnExec; got != tc.cloexec {
				t.Errorf("close-on-exec = %v, want %v", got, tc.cloexec)
			}
			if got := f.IsWritable(); got != tc.writable {
				t.Errorf("writable = %v, want %v", got, tc.writable)
			}
			if _, ok := f.Impl().(*dmaBufFD); !ok {
				t.Errorf("the file is a %T, want a DMA buffer file", f.Impl())
			}
		})
	}
}

func TestPrimeAttachment(t *testing.T) {
	requireBlobHost(t)
	fake := newFakeSharingRenderer()
	node := newTestNode(t, fake)
	a := newPrimeProc(t, node, fake)
	b := newPrimeProc(t, node, fake)
	res := a.create(primeBackingSize)
	r := res.ResHandle
	fdA := a.mustExport(res.BoHandle)
	fdB := a.give(b, fdA)

	// The creating context needs no request: RES_CREATE attached the resource.
	wantOps(t, opsOn(fake, r, shareOps...))

	h := b.mustImport(fdB)
	wantOps(t, opsOn(fake, r, shareOps...),
		primeOp("AttachResource", b.ctxID, r))

	// A second import in the same file names the same handle and sends nothing.
	if again := b.mustImport(fdB); again != h {
		t.Fatalf("second import gave handle %d, want %d", again, h)
	}
	// So does the import of another DMA buffer file of the same resource.
	fd2 := b.mustExport(h)
	if again := b.mustImport(fd2); again != h {
		t.Fatalf("import of a second DMA buffer gave handle %d, want %d", again, h)
	}
	wantOps(t, opsOn(fake, r, shareOps...),
		primeOp("AttachResource", b.ctxID, r))

	// The last handle of B sends one detach request. The resource stays.
	b.mustGemClose(h)
	wantOps(t, opsOn(fake, r, shareOps...),
		primeOp("AttachResource", b.ctxID, r),
		primeOp("DetachResource", b.ctxID, r))
	if err := b.gemClose(h); !linuxerr.Equals(linuxerr.EINVAL, err) {
		t.Fatalf("second GEM_CLOSE: got %v, want EINVAL", err)
	}
	if got := len(opsOn(fake, r, "DetachResource")); got != 1 {
		t.Fatalf("detach requests = %d after a refused close, want 1", got)
	}

	// An import after the detach attaches again.
	h2 := b.mustImport(fdB)
	wantOps(t, opsOn(fake, r, shareOps...),
		primeOp("AttachResource", b.ctxID, r),
		primeOp("DetachResource", b.ctxID, r),
		primeOp("AttachResource", b.ctxID, r))
	b.mustGemClose(h2)
}

func TestPrimeLifetime(t *testing.T) {
	requireBlobHost(t)
	fake := newFakeSharingRenderer()
	node := newTestNode(t, fake)
	a := newPrimeProc(t, node, fake)
	b := newPrimeProc(t, node, fake)
	res := a.create(primeBackingSize)
	r := res.ResHandle
	fdA := a.mustExport(res.BoHandle)
	fdB := a.give(b, fdA)

	if got := node.dev.BlobBytes(); got != primeBackingSize {
		t.Fatalf("BlobBytes = %#x, want %#x", got, primeBackingSize)
	}
	h := b.mustImport(fdB)

	// A closes its handle and its descriptor while B holds a handle. The
	// resource stays: B holds a reference.
	a.mustGemClose(res.BoHandle)
	a.closeFD(fdA)
	wantOps(t, opsOn(fake, r, shareOps...),
		primeOp("AttachResource", b.ctxID, r),
		primeOp("DetachResource", a.ctxID, r))
	if len(fake.unrefCalls()) != 0 {
		t.Fatalf("UnrefResource calls = %+v while B holds a handle", fake.unrefCalls())
	}
	if got := node.dev.BlobBytes(); got != primeBackingSize {
		t.Fatalf("BlobBytes = %#x while B holds a handle, want %#x", got, primeBackingSize)
	}

	// B closes its handle, and the descriptor of B still holds a reference.
	b.mustGemClose(h)
	if len(fake.unrefCalls()) != 0 {
		t.Fatalf("UnrefResource calls = %+v while a DMA buffer file holds the resource", fake.unrefCalls())
	}
	if got := node.dev.BlobBytes(); got != primeBackingSize {
		t.Fatalf("BlobBytes = %#x while a DMA buffer file holds the resource, want %#x", got, primeBackingSize)
	}
	// The resource still works: B imports the file again, and sees the same resource.
	h = b.mustImport(fdB)
	mem := newGuestMem()
	mem.put(t, 0x1000, virtgpuResourceInfo{BoHandle: h})
	if err := b.ioctl(cmdVirtgpuResourceInfo, mem, 0x1000); err != nil {
		t.Fatalf("RESOURCE_INFO after the creator is gone: %v", err)
	}
	b.mustGemClose(h)

	// The last reference drops: one RES_UNREF, in the name of the creating context.
	b.closeFD(fdB)
	wantOps(t, opsOn(fake, r, "UnrefResource"), primeOp("UnrefResource", a.ctxID, r))
	if got := node.dev.BlobBytes(); got != 0 {
		t.Fatalf("BlobBytes = %#x after the last reference, want 0", got)
	}
	if got := node.dev.budget.live.Load(); got != 0 {
		t.Fatalf("live blobs = %d after the last reference, want 0", got)
	}
}

func TestPrimeLastReferenceIsAHandleOfAnImporter(t *testing.T) {
	requireBlobHost(t)
	fake := newFakeSharingRenderer()
	node := newTestNode(t, fake)
	a := newPrimeProc(t, node, fake)
	b := newPrimeProc(t, node, fake)
	res := a.create(primeBackingSize)
	r := res.ResHandle
	fdA := a.mustExport(res.BoHandle)
	fdB := a.give(b, fdA)
	h := b.mustImport(fdB)
	a.closeFD(fdA)
	b.closeFD(fdB)
	a.mustGemClose(res.BoHandle)
	if len(fake.unrefCalls()) != 0 {
		t.Fatalf("UnrefResource calls = %+v while B holds the last handle", fake.unrefCalls())
	}
	// The last reference is the handle of B. One RES_UNREF ends the resource,
	// and no detach request follows it.
	b.mustGemClose(h)
	wantOps(t, opsOn(fake, r, shareOps...),
		primeOp("AttachResource", b.ctxID, r),
		primeOp("DetachResource", a.ctxID, r),
		primeOp("UnrefResource", a.ctxID, r))
	if node.dev.BlobBytes() != 0 {
		t.Fatalf("BlobBytes = %#x, want 0", node.dev.BlobBytes())
	}
}

func TestPrimeResourceOutlivesItsCreatorsFile(t *testing.T) {
	requireBlobHost(t)
	fake := newFakeSharingRenderer()
	node := newTestNode(t, fake)
	a := newPrimeProc(t, node, fake)
	b := newPrimeProc(t, node, fake)
	res := a.create(primeBackingSize)
	r := res.ResHandle
	fdA := a.mustExport(res.BoHandle)
	fdB := a.give(b, fdA)
	a.closeFD(fdA)

	// A leaves with a DMA buffer in flight. Its context is destroyed.
	a.closeDRM()
	if got := fake.destroyedIDs(); !slices.Equal(got, []uint32{a.ctxID}) {
		t.Fatalf("destroyed contexts = %v, want [%d]", got, a.ctxID)
	}
	if len(fake.unrefCalls()) != 0 {
		t.Fatalf("UnrefResource calls = %+v while a DMA buffer holds the resource", fake.unrefCalls())
	}
	// The detach request of A comes before the destruction of its context.
	var order []string
	for _, op := range fake.opLog() {
		if op.kind == "DetachResource" || op.kind == "DestroyContext" {
			order = append(order, op.kind)
		}
	}
	if !slices.Equal(order, []string{"DetachResource", "DestroyContext"}) {
		t.Fatalf("operations of the release = %v, want the detach before the destruction", order)
	}

	// B can still import the DMA buffer and use the resource.
	h := b.mustImport(fdB)
	b.mustGemClose(h)
	b.closeFD(fdB)
	wantOps(t, opsOn(fake, r, shareOps...),
		primeOp("DetachResource", a.ctxID, r),
		primeOp("AttachResource", b.ctxID, r),
		primeOp("DetachResource", b.ctxID, r),
		primeOp("UnrefResource", a.ctxID, r))
}

func TestPrimeReleaseOfAnImporterFileDetaches(t *testing.T) {
	requireBlobHost(t)
	fake := newFakeSharingRenderer()
	node := newTestNode(t, fake)
	a := newPrimeProc(t, node, fake)
	b := newPrimeProc(t, node, fake)
	res := a.create(primeBackingSize)
	r := res.ResHandle
	fdA := a.mustExport(res.BoHandle)
	fdB := a.give(b, fdA)
	b.mustImport(fdB)
	b.closeFD(fdB)

	// B exits without a GEM_CLOSE. The release of its file drops the handle.
	b.closeDRM()
	wantOps(t, opsOn(fake, r, shareOps...),
		primeOp("AttachResource", b.ctxID, r),
		primeOp("DetachResource", b.ctxID, r))
	if got := fake.destroyedIDs(); !slices.Equal(got, []uint32{b.ctxID}) {
		t.Fatalf("destroyed contexts = %v, want [%d]", got, b.ctxID)
	}
	a.mustGemClose(res.BoHandle)
	a.closeFD(fdA)
	if got := len(opsOn(fake, r, "UnrefResource")); got != 1 {
		t.Fatalf("RES_UNREF count = %d, want 1", got)
	}
	if node.dev.BlobBytes() != 0 {
		t.Fatalf("BlobBytes = %#x, want 0", node.dev.BlobBytes())
	}
}

func TestPrimeImportInTheCreatorsOwnFile(t *testing.T) {
	requireBlobHost(t)
	fake := newFakeSharingRenderer()
	node := newTestNode(t, fake)
	a := newPrimeProc(t, node, fake)
	res := a.create(primeBackingSize)
	r := res.ResHandle
	fdA := a.mustExport(res.BoHandle)

	// A still holds the handle, so the import gives it back and sends nothing.
	if h := a.mustImport(fdA); h != res.BoHandle {
		t.Fatalf("import in the creating file gave handle %d, want %d", h, res.BoHandle)
	}
	wantOps(t, opsOn(fake, r, shareOps...))

	// After a close of its handle, A must attach the resource again.
	a.mustGemClose(res.BoHandle)
	h := a.mustImport(fdA)
	wantOps(t, opsOn(fake, r, shareOps...),
		primeOp("DetachResource", a.ctxID, r),
		primeOp("AttachResource", a.ctxID, r))
	a.mustGemClose(h)
	a.closeFD(fdA)
	if got := len(opsOn(fake, r, "UnrefResource")); got != 1 {
		t.Fatalf("RES_UNREF count = %d, want 1", got)
	}
}

func TestPrimeRefusals(t *testing.T) {
	requireBlobHost(t)
	fake := newFakeSharingRenderer()
	node := newTestNode(t, fake)
	a := newPrimeProc(t, node, fake)
	b := newPrimeProc(t, node, fake)
	res := a.create(primeBackingSize)
	fdA := a.mustExport(res.BoHandle)

	// A second device, with its own DMA buffer file.
	otherFake := newFakeSharingRenderer()
	otherNode := newTestNode(t, otherFake)
	other := newPrimeProc(t, otherNode, otherFake)
	otherRes := other.create(primeBackingSize)
	otherFD := other.mustExport(otherRes.BoHandle)
	foreignDMA := other.give(b, otherFD)

	// Files of other kinds.
	syncFile, err := newSyncFile(b.tc, node.vfs, nil, "", []*fence{{}})
	if err != nil {
		t.Fatalf("newSyncFile: %v", err)
	}
	defer syncFile.DecRef(node.ctx)
	syncFD, err := b.tc.fdt.NewFD(b.tc, 0, syncFile, kernel.FDFlags{})
	if err != nil {
		t.Fatalf("NewFD(sync_file): %v", err)
	}
	renderFD, err := b.tc.fdt.NewFD(b.tc, 0, b.fd, kernel.FDFlags{})
	if err != nil {
		t.Fatalf("NewFD(render node): %v", err)
	}

	// A descriptor that was open and is closed now.
	closedFD := a.give(b, fdA)
	b.closeFD(closedFD)

	attaches := len(fake.attachCalls())
	for _, tc := range []struct {
		name string
		fd   int32
		want *gverrors.Error
	}{
		{"a DMA buffer file of another device", foreignDMA, linuxerr.EINVAL},
		{"a sync file", syncFD, linuxerr.EINVAL},
		{"the render node itself", renderFD, linuxerr.EINVAL},
		{"a closed descriptor", closedFD, linuxerr.EBADF},
		{"a descriptor that never existed", 4000, linuxerr.EBADF},
		{"a negative descriptor", -1, linuxerr.EBADF},
	} {
		t.Run("import of "+tc.name, func(t *testing.T) {
			h, err := b.importFD(tc.fd)
			if !linuxerr.Equals(tc.want, err) {
				t.Fatalf("PRIME_FD_TO_HANDLE(%d) = %v, want %v", tc.fd, err, tc.want)
			}
			if h != 0xdead {
				t.Errorf("a refused import wrote handle %#x into the argument", h)
			}
		})
	}
	if got := len(fake.attachCalls()); got != attaches {
		t.Errorf("the refusals sent %d attach requests, want none", got-attaches)
	}

	for _, tc := range []struct {
		name   string
		handle uint32
	}{
		{"handle 0", 0},
		{"an unknown handle", 4242},
	} {
		t.Run("export of "+tc.name, func(t *testing.T) {
			before := node.vfs.NumFiles()
			fd, err := b.export(tc.handle, drmCloexec)
			if !linuxerr.Equals(linuxerr.ENOENT, err) {
				t.Fatalf("PRIME_HANDLE_TO_FD(%d) = %v, want ENOENT", tc.handle, err)
			}
			if fd != -7 || node.vfs.NumFiles() != before {
				t.Errorf("a refused export wrote descriptor %d and left %d new files", fd, node.vfs.NumFiles()-before)
			}
		})
	}

	// A context that is not a task has no descriptor table.
	t.Run("a context without a descriptor table", func(t *testing.T) {
		mem := newGuestMem()
		mem.put(t, 0x1000, drmPrimeHandle{Handle: res.BoHandle, Flags: drmCloexec})
		if err := node.ioctl(a.fd, cmdPrimeHandleToFD, mem, 0x1000); !linuxerr.Equals(linuxerr.EINVAL, err) {
			t.Errorf("PRIME_HANDLE_TO_FD without a table = %v, want EINVAL", err)
		}
		mem.put(t, 0x1000, drmPrimeHandle{FD: fdA})
		if err := node.ioctl(a.fd, cmdPrimeFDToHandle, mem, 0x1000); !linuxerr.Equals(linuxerr.EINVAL, err) {
			t.Errorf("PRIME_FD_TO_HANDLE without a table = %v, want EINVAL", err)
		}
	})

	t.Run("a bad argument address", func(t *testing.T) {
		mem := newGuestMem()
		if err := a.ioctl(cmdPrimeHandleToFD, mem, badGuestAddr); !linuxerr.Equals(linuxerr.EFAULT, err) {
			t.Errorf("PRIME_HANDLE_TO_FD(bad address) = %v, want EFAULT", err)
		}
		if err := a.ioctl(cmdPrimeFDToHandle, mem, badGuestAddr); !linuxerr.Equals(linuxerr.EFAULT, err) {
			t.Errorf("PRIME_FD_TO_HANDLE(bad address) = %v, want EFAULT", err)
		}
	})

	// The refusals changed no reference: one close of each side ends the resource.
	a.mustGemClose(res.BoHandle)
	a.closeFD(fdA)
	if got := len(opsOn(fake, res.ResHandle, "UnrefResource")); got != 1 {
		t.Fatalf("RES_UNREF count = %d, want 1", got)
	}
}

func TestPrimeImportRefusedByTheRenderer(t *testing.T) {
	requireBlobHost(t)
	for _, tc := range []struct {
		name string
		err  error
		want *gverrors.Error
	}{
		{"the renderer refuses the resource", &gpuproto.StatusError{Op: gpuproto.OpResAttach, Status: gpuproto.StatusInvalid}, linuxerr.EINVAL},
		{"the renderer is lost", fmt.Errorf("test: %w", gpuproto.ErrRendererLost), linuxerr.EIO},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fake := newFakeSharingRenderer()
			node := newTestNode(t, fake)
			a := newPrimeProc(t, node, fake)
			b := newPrimeProc(t, node, fake)
			res := a.create(primeBackingSize)
			fdA := a.mustExport(res.BoHandle)
			fdB := a.give(b, fdA)
			fake.setAttachErr(tc.err)
			if h, err := b.importFD(fdB); !linuxerr.Equals(tc.want, err) || h != 0xdead {
				t.Fatalf("PRIME_FD_TO_HANDLE = %#x, %v, want %v and no handle", h, err, tc.want)
			}
			fake.setAttachErr(nil)
			// A refused import made no handle, so the file of B holds nothing.
			rfd := b.fd.Impl().(*renderFD)
			rfd.gemMu.Lock()
			n := len(rfd.gem.objects)
			rfd.gemMu.Unlock()
			if n != 0 {
				t.Fatalf("B has %d handles after a refused import, want 0", n)
			}
			// No reference leaked: the closes of A and of the descriptors end the resource.
			a.mustGemClose(res.BoHandle)
			a.closeFD(fdA)
			b.closeFD(fdB)
			if got := len(opsOn(fake, res.ResHandle, "UnrefResource")); got != 1 {
				t.Fatalf("RES_UNREF count = %d, want 1", got)
			}
			if node.dev.BlobBytes() != 0 {
				t.Fatalf("BlobBytes = %#x, want 0", node.dev.BlobBytes())
			}
		})
	}
}

func TestPrimeImportWithAFullHandleTable(t *testing.T) {
	requireBlobHost(t)
	fake := newFakeSharingRenderer()
	node := newTestNode(t, fake)
	a := newPrimeProc(t, node, fake)
	b := newPrimeProc(t, node, fake)
	res := a.create(primeBackingSize)
	r := res.ResHandle
	fdA := a.mustExport(res.BoHandle)
	fdB := a.give(b, fdA)

	rfd := b.fd.Impl().(*renderFD)
	rfd.gemMu.Lock()
	for i := range maxHandlesPerFile {
		rfd.gem.insert(&gemObject{resID: uint32(1000000 + i)})
	}
	rfd.gemMu.Unlock()

	if _, err := b.importFD(fdB); !linuxerr.Equals(linuxerr.ENOMEM, err) {
		t.Fatalf("PRIME_FD_TO_HANDLE with a full table = %v, want ENOMEM", err)
	}
	// The attach request that went out is undone, so no context keeps the resource.
	wantOps(t, opsOn(fake, r, shareOps...),
		primeOp("AttachResource", b.ctxID, r),
		primeOp("DetachResource", b.ctxID, r))

	// Clear the synthetic handles before the release of the file.
	rfd.gemMu.Lock()
	_ = rfd.gem.takeAll()
	rfd.gemMu.Unlock()
	b.mustImport(fdB)
	a.mustGemClose(res.BoHandle)
	a.closeFD(fdA)
	b.closeFD(fdB)
	b.closeDRM()
	if got := len(opsOn(fake, r, "UnrefResource")); got != 1 {
		t.Fatalf("RES_UNREF count = %d, want 1", got)
	}
}

func TestPrimeInterruptedImportUndoesTheAttachment(t *testing.T) {
	requireBlobHost(t)
	fake := newFakeSharingRenderer()
	node := newTestNode(t, fake)
	a := newPrimeProc(t, node, fake)
	b := newPrimeProc(t, node, fake)
	res := a.create(primeBackingSize)
	r := res.ResHandle
	fdA := a.mustExport(res.BoHandle)
	fdB := a.give(b, fdA)

	entered := make(chan struct{}, 1)
	fake.mu.Lock()
	fake.attachGate = make(chan struct{})
	fake.attachEntered = entered
	fake.mu.Unlock()

	done := make(chan error, 1)
	go func() {
		_, err := b.importFD(fdB)
		done <- err
	}()
	<-entered
	b.tc.Interrupt()
	if err := <-done; !linuxerr.Equals(linuxerr.ERESTARTSYS, err) {
		t.Fatalf("interrupted PRIME_FD_TO_HANDLE = %v, want ERESTARTSYS", err)
	}
	// The renderer may have attached the resource. The device sends a detach
	// request after the attach request, so the renderer ends in the state of the device.
	wantOps(t, opsOn(fake, r, shareOps...),
		primeOp("AttachResource", b.ctxID, r),
		primeOp("DetachResource", b.ctxID, r))

	a.mustGemClose(res.BoHandle)
	a.closeFD(fdA)
	b.closeFD(fdB)
	if got := len(opsOn(fake, r, "UnrefResource")); got != 1 {
		t.Fatalf("RES_UNREF count = %d, want 1", got)
	}
}

func TestPrimeDMABufferMapping(t *testing.T) {
	requireBlobHost(t)
	fake := newFakeSharingRenderer()
	node := newTestNode(t, fake)
	a := newPrimeProc(t, node, fake)
	res := a.create(2 * primeBackingSize)
	fdA := a.mustExport(res.BoHandle)
	dmabuf, _ := a.tc.fdt.Get(fdA)

	t.Run("refusals", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			opts memmap.MMapOpts
		}{
			{"private mapping", memmap.MMapOpts{Length: primeBackingSize, Private: true}},
			{"past the end", memmap.MMapOpts{Length: 3 * primeBackingSize}},
			{"offset past the end", memmap.MMapOpts{Offset: 2 * primeBackingSize, Length: uint64(hostarch.PageSize)}},
			{"overflowing range", memmap.MMapOpts{Offset: 1 << 63, Length: 1 << 63}},
		} {
			opts := tc.opts
			if err := dmabuf.ConfigureMMap(node.ctx, &opts); !linuxerr.Equals(linuxerr.EINVAL, err) {
				t.Errorf("mmap of a DMA buffer (%s) = %v, want EINVAL", tc.name, err)
			}
			if opts.MappingIdentity != nil {
				t.Errorf("a refused mmap (%s) left a mapping identity", tc.name)
			}
		}
	})

	t.Run("an offset inside the buffer", func(t *testing.T) {
		mapA := a.mapHandle(res.BoHandle, 2*primeBackingSize)
		defer mapA.MappingIdentity.DecRef(node.ctx)
		bs := make([]byte, 16)
		for i := range bs {
			bs[i] = byte(0xa0 + i)
		}
		// Write at the second page of the mapping.
		page := memmap.MMapOpts{Mappable: mapA.Mappable, Offset: primeBackingSize, Length: uint64(hostarch.PageSize)}
		writeMapping(t, node.ctx, &page, bs)
		opts := memmap.MMapOpts{Offset: primeBackingSize, Length: uint64(hostarch.PageSize)}
		if err := dmabuf.ConfigureMMap(node.ctx, &opts); err != nil {
			t.Fatalf("mmap at an offset: %v", err)
		}
		defer opts.MappingIdentity.DecRef(node.ctx)
		if got := readMapping(t, node.ctx, &opts, len(bs)); !bytes.Equal(got, bs) {
			t.Fatalf("the mapping at the offset reads % x, want % x", got, bs)
		}
	})

	t.Run("a mapping holds the resource", func(t *testing.T) {
		opts := memmap.MMapOpts{Length: primeBackingSize}
		if err := dmabuf.ConfigureMMap(node.ctx, &opts); err != nil {
			t.Fatalf("mmap: %v", err)
		}
		a.mustGemClose(res.BoHandle)
		a.closeFD(fdA)
		dmabuf.DecRef(a.tc)
		// The mapping holds the DMA buffer file, and the file holds the resource.
		if got := len(fake.unrefCalls()); got != 0 {
			t.Fatalf("UnrefResource calls = %d while a mapping holds the file, want 0", got)
		}
		if got := node.dev.BlobBytes(); got == 0 {
			t.Fatal("BlobBytes = 0 while a mapping holds the file")
		}
		opts.MappingIdentity.DecRef(node.ctx)
		if got := len(fake.unrefCalls()); got != 1 {
			t.Fatalf("UnrefResource calls = %d after the last mapping, want 1", got)
		}
		if got := node.dev.BlobBytes(); got != 0 {
			t.Fatalf("BlobBytes = %#x after the last mapping, want 0", got)
		}
	})
}

func TestPrimeDMABufferIoctls(t *testing.T) {
	requireBlobHost(t)
	fake := newFakeSharingRenderer()
	node := newTestNode(t, fake)
	a := newPrimeProc(t, node, fake)
	res := a.create(primeBackingSize)
	fdA := a.mustExport(res.BoHandle)
	dmabuf := a.tc.file(fdA)
	mem := newGuestMem()

	call := func(cmd uint32, addr hostarch.Addr) error {
		var args arch.SyscallArguments
		args[1] = arch.SyscallArgument{Value: uintptr(cmd)}
		args[2] = arch.SyscallArgument{Value: uintptr(addr)}
		_, err := dmabuf.Ioctl(node.ctx, &mem.BytesIO, 0, args)
		return err
	}
	// DMA_BUF_IOCTL_SYNC is type 'b', number 0, and it writes the 8 bytes of
	// struct dma_buf_sync. The backing is one shared memory, so the call has
	// nothing to flush. It reads the argument and validates no flag bit.
	syncCmd := linux.IOW('b', 0, 8)
	if err := call(syncCmd, 0x1000); err != nil {
		t.Errorf("DMA_BUF_IOCTL_SYNC = %v, want nil", err)
	}
	if err := call(syncCmd, badGuestAddr); !linuxerr.Equals(linuxerr.EFAULT, err) {
		t.Errorf("DMA_BUF_IOCTL_SYNC(bad address) = %v, want EFAULT", err)
	}
	for _, tc := range []struct {
		name string
		cmd  uint32
	}{
		{"another DMA buffer request", linux.IOW('b', 1, 8)},
		{"a DMA buffer request of a high number", linux.IOW('b', 0x7f, 8)},
		{"request 0 that reads", linux.IOR('b', 0, 8)},
		{"request 0 that reads and writes", linux.IOWR('b', 0, 8)},
		{"request 0 without a direction", linux.IO('b', 0)},
		{"request 0 with a 4 byte argument", linux.IOW('b', 0, 4)},
		{"request 0 with a 16 byte argument", linux.IOW('b', 0, 16)},
		{"request 0 of another type", linux.IOW('c', 0, 8)},
		{"a DRM request", cmdGetCap},
		{"a DRM request of the render node", cmdPrimeHandleToFD},
		{"TCGETS", linux.TCGETS},
		{"request 0", 0},
	} {
		if err := call(tc.cmd, 0x1000); !linuxerr.Equals(linuxerr.ENOTTY, err) {
			t.Errorf("ioctl %s (%#x) on a DMA buffer = %v, want ENOTTY", tc.name, tc.cmd, err)
		}
	}
	a.mustGemClose(res.BoHandle)
	a.closeFD(fdA)
}

func TestPrimeDMABufferHasASize(t *testing.T) {
	requireBlobHost(t)
	fake := newFakeSharingRenderer()
	node := newTestNode(t, fake)
	a := newPrimeProc(t, node, fake)
	res := a.create(2 * primeBackingSize)
	fdA := a.mustExport(res.BoHandle)
	dmabuf := a.tc.file(fdA)
	const size = 2 * primeBackingSize

	t.Run("stat", func(t *testing.T) {
		st, err := dmabuf.Stat(node.ctx, vfs.StatOptions{Mask: linux.STATX_SIZE})
		if err != nil {
			t.Fatalf("Stat: %v", err)
		}
		if st.Mask&linux.STATX_SIZE == 0 || st.Size != size {
			t.Errorf("Stat size = %d (mask %#x), want %d", st.Size, st.Mask, uint64(size))
		}
	})

	// fstatfs succeeds on a Linux DMA buffer, so it must succeed here too.
	t.Run("statfs", func(t *testing.T) {
		st, err := dmabuf.StatFS(node.ctx)
		if err != nil {
			t.Fatalf("StatFS: %v", err)
		}
		if st.Type != linux.ANON_INODE_FS_MAGIC {
			t.Errorf("StatFS type = %#x, want %#x", st.Type, uint64(linux.ANON_INODE_FS_MAGIC))
		}
	})

	for _, tc := range []struct {
		name   string
		offset int64
		whence int32
		want   int64
		errno  *gverrors.Error
	}{
		{"SEEK_SET to 0", 0, linux.SEEK_SET, 0, nil},
		{"SEEK_END to 0", 0, linux.SEEK_END, size, nil},
		{"SEEK_SET to an offset", 4096, linux.SEEK_SET, 0, linuxerr.EINVAL},
		{"SEEK_END below the end", -4096, linux.SEEK_END, 0, linuxerr.EINVAL},
		{"SEEK_END above the end", 4096, linux.SEEK_END, 0, linuxerr.EINVAL},
		{"SEEK_CUR", 0, linux.SEEK_CUR, 0, linuxerr.EINVAL},
		{"SEEK_DATA", 0, linux.SEEK_DATA, 0, linuxerr.EINVAL},
		{"an unknown whence", 0, 99, 0, linuxerr.EINVAL},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := dmabuf.Seek(node.ctx, tc.offset, tc.whence)
			if tc.errno != nil {
				if !linuxerr.Equals(tc.errno, err) {
					t.Fatalf("Seek(%d, %d) = %d, %v, want %v", tc.offset, tc.whence, got, err, tc.errno)
				}
				return
			}
			if err != nil || got != tc.want {
				t.Fatalf("Seek(%d, %d) = %d, %v, want %d", tc.offset, tc.whence, got, err, tc.want)
			}
		})
	}

	// The size is fixed, so a request to change it fails. A change of another
	// field has no effect and succeeds, as it does on an anonymous file.
	t.Run("resize", func(t *testing.T) {
		err := dmabuf.SetStat(node.ctx, vfs.SetStatOptions{Stat: linux.Statx{Mask: linux.STATX_SIZE, Size: 4096}})
		if !linuxerr.Equals(linuxerr.EINVAL, err) {
			t.Errorf("SetStat(size) = %v, want EINVAL", err)
		}
		st, err := dmabuf.Stat(node.ctx, vfs.StatOptions{Mask: linux.STATX_SIZE})
		if err != nil || st.Size != size {
			t.Errorf("Stat after a refused resize = %d, %v, want %d", st.Size, err, uint64(size))
		}
		if err := dmabuf.SetStat(node.ctx, vfs.SetStatOptions{Stat: linux.Statx{Mask: linux.STATX_MODE, Mode: 0o600}}); err != nil {
			t.Errorf("SetStat(mode) = %v, want nil", err)
		}
	})

	a.mustGemClose(res.BoHandle)
	a.closeFD(fdA)
}

func TestPrimeDMABufferCountsAsAReferenceNotAResource(t *testing.T) {
	requireBlobHost(t)
	fake := newFakeSharingRenderer()
	node := newTestNode(t, fake)
	a := newPrimeProc(t, node, fake)
	res := a.create(primeBackingSize)
	bytesOne := node.dev.BlobBytes()
	liveOne := node.dev.budget.live.Load()

	const exports = 200
	fds := make([]int32, exports)
	for i := range fds {
		fds[i] = a.mustExport(res.BoHandle)
	}
	if got := node.dev.BlobBytes(); got != bytesOne {
		t.Fatalf("BlobBytes = %#x after %d exports, want %#x", got, exports, bytesOne)
	}
	if got := node.dev.budget.live.Load(); got != liveOne {
		t.Fatalf("live blobs = %d after %d exports, want %d", got, exports, liveOne)
	}
	if got := len(fake.resCreateCalls()); got != 1 {
		t.Fatalf("CreateResource calls = %d, want 1", got)
	}
	a.mustGemClose(res.BoHandle)
	for _, fd := range fds[:exports-1] {
		a.closeFD(fd)
	}
	if got := len(fake.unrefCalls()); got != 0 {
		t.Fatalf("UnrefResource calls = %d while one DMA buffer remains, want 0", got)
	}
	a.closeFD(fds[exports-1])
	if got := len(fake.unrefCalls()); got != 1 {
		t.Fatalf("UnrefResource calls = %d after the last DMA buffer, want 1", got)
	}
	if node.dev.BlobBytes() != 0 || node.dev.budget.live.Load() != 0 {
		t.Fatalf("BlobBytes = %#x, live blobs = %d, want 0 and 0", node.dev.BlobBytes(), node.dev.budget.live.Load())
	}
}

func TestPrimeLeavesNoFilesAndNoBlobsBehind(t *testing.T) {
	requireBlobHost(t)
	fake := newFakeSharingRenderer()
	node := newTestNode(t, fake)
	a := newPrimeProc(t, node, fake)
	b := newPrimeProc(t, node, fake)
	base := node.vfs.NumFiles()

	res := a.create(primeBackingSize)
	fdA := a.mustExport(res.BoHandle)
	fdB := a.give(b, fdA)
	h := b.mustImport(fdB)
	mapB := b.mapHandle(h, primeBackingSize)
	mapB.MappingIdentity.DecRef(node.ctx)
	a.mustGemClose(res.BoHandle)
	b.mustGemClose(h)
	a.closeFD(fdA)
	b.closeFD(fdB)

	if got := node.vfs.NumFiles(); got != base {
		t.Fatalf("live files = %d, want %d", got, base)
	}
	if node.dev.BlobBytes() != 0 || node.dev.budget.live.Load() != 0 {
		t.Fatalf("BlobBytes = %#x, live blobs = %d, want 0 and 0", node.dev.BlobBytes(), node.dev.budget.live.Load())
	}
	node.dev.blobsMu.Lock()
	n := len(node.dev.blobs)
	node.dev.blobsMu.Unlock()
	if n != 0 {
		t.Fatalf("%d blobs are still mapped, want 0", n)
	}
}

// primeRaceRounds is the number of rounds of each goroutine of
// TestPrimeRacesKeepTheCounts.
const primeRaceRounds = 40

// raceImports imports fd, exports the handle, imports that file too, and closes
// the handle, in each round. It sends the error of each failed call to errs.
func (p *primeProc) raceImports(fd int32, errs chan<- error) {
	for range primeRaceRounds {
		h, err := p.importFD(fd)
		if err != nil {
			errs <- err
			return
		}
		// Export what was imported, and import that file too.
		fd2, err := p.export(h, drmCloexec|drmRdwr)
		if err != nil {
			errs <- err
			return
		}
		if h2, err := p.importFD(fd2); err != nil || h2 != h {
			errs <- errors.Join(err, errors.New("import of the second DMA buffer gave another handle"))
		}
		if err := p.gemClose(h); err != nil {
			errs <- err
		}
		if f := p.tc.fdt.Remove(p.tc, fd2); f != nil {
			f.DecRef(p.tc)
		}
	}
}

// raceExports exports handle in each round, and then it drops the handle. It
// sends the error of each failed call to errs.
func (p *primeProc) raceExports(handle uint32, errs chan<- error) {
	for range primeRaceRounds {
		fd, err := p.export(handle, drmCloexec)
		if err != nil {
			errs <- err
			return
		}
		if f := p.tc.fdt.Remove(p.tc, fd); f != nil {
			f.DecRef(p.tc)
		}
	}
	if err := p.gemClose(handle); err != nil {
		errs <- err
	}
}

// requireAlternatingShares verifies that the attach and detach requests of each
// context alternate in ops, and that no context holds the resource at the end.
// The context creator holds the resource at the start. The last operation of
// ops is RES_UNREF.
func requireAlternatingShares(t *testing.T, ops []fakeOp, creator uint32) {
	t.Helper()
	attached := map[uint32]bool{creator: true}
	for _, op := range ops[:len(ops)-1] {
		switch op.kind {
		case "AttachResource":
			if attached[op.ctxID] {
				t.Fatalf("attach of context %d, which holds the resource already (%+v)", op.ctxID, ops)
			}
			attached[op.ctxID] = true
		case "DetachResource":
			if !attached[op.ctxID] {
				t.Fatalf("detach of context %d, which does not hold the resource (%+v)", op.ctxID, ops)
			}
			attached[op.ctxID] = false
		}
	}
	for ctxID, held := range attached {
		if held {
			t.Fatalf("context %d still holds the resource at the end", ctxID)
		}
	}
}

// TestPrimeRacesKeepTheCounts runs export, import, close, and the end of the
// creator in many goroutines at once. The counts must end at zero. The renderer
// must see one RES_UNREF. The attach and detach requests of each context must
// alternate, as the state of the device does.
func TestPrimeRacesKeepTheCounts(t *testing.T) {
	requireBlobHost(t)
	const importers = 6
	fake := newFakeSharingRenderer()
	node := newTestNode(t, fake)
	a := newPrimeProc(t, node, fake)
	res := a.create(primeBackingSize)
	r := res.ResHandle
	fdA := a.mustExport(res.BoHandle)

	procs := make([]*primeProc, importers)
	fds := make([]int32, importers)
	for i := range procs {
		procs[i] = newPrimeProc(t, node, fake)
		fds[i] = a.give(procs[i], fdA)
	}

	var wg sync.WaitGroup
	errs := make(chan error, importers*primeRaceRounds*4+primeRaceRounds+4)
	for i, p := range procs {
		wg.Go(func() { p.raceImports(fds[i], errs) })
	}
	// The creator exports more while the others work, and then drops its handle.
	wg.Go(func() { a.raceExports(res.BoHandle, errs) })
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Errorf("a racing call failed: %v", err)
	}

	// Every context that took part ended with no handle. The descriptors hold the resource.
	if got := len(fake.unrefCalls()); got != 0 {
		t.Fatalf("UnrefResource calls = %d while descriptors hold the resource, want 0", got)
	}
	for i, p := range procs {
		p.closeFD(fds[i])
	}
	a.closeFD(fdA)

	if got := len(opsOn(fake, r, "UnrefResource")); got != 1 {
		t.Fatalf("RES_UNREF count = %d, want 1", got)
	}
	ops := opsOn(fake, r, shareOps...)
	if last := ops[len(ops)-1]; last.kind != "UnrefResource" || last.ctxID != a.ctxID {
		t.Fatalf("last operation = %+v, want RES_UNREF of the creating context %d", last, a.ctxID)
	}
	requireAlternatingShares(t, ops, a.ctxID)
	if node.dev.BlobBytes() != 0 || node.dev.budget.live.Load() != 0 {
		t.Fatalf("BlobBytes = %#x, live blobs = %d, want 0 and 0", node.dev.BlobBytes(), node.dev.budget.live.Load())
	}
}

// TestPrimeImportDuringAClosingHandleKeepsTheAttachment stops a GEM_CLOSE in the
// middle: the handle is out of the table, and its count is not dropped yet. An
// import in the same file then finds the renderer attached already. When the
// close ends, the new handle must still hold the attachment.
func TestPrimeImportDuringAClosingHandleKeepsTheAttachment(t *testing.T) {
	requireBlobHost(t)
	fake := newFakeSharingRenderer()
	node := newTestNode(t, fake)
	a := newPrimeProc(t, node, fake)
	b := newPrimeProc(t, node, fake)
	res := a.create(primeBackingSize)
	r := res.ResHandle
	fdA := a.mustExport(res.BoHandle)
	fdB := a.give(b, fdA)
	h := b.mustImport(fdB)

	rfd := b.fd.Impl().(*renderFD)
	rfd.gemMu.Lock()
	closing, ok := rfd.gem.remove(h)
	rfd.gemMu.Unlock()
	if !ok {
		t.Fatalf("handle %d is not in the table", h)
	}

	h2 := b.mustImport(fdB)
	wantOps(t, opsOn(fake, r, shareOps...), primeOp("AttachResource", b.ctxID, r))

	// The close ends. B still has the handle h2, so no detach request goes out.
	rfd.dev.releaseHandle(rfd.ctx.Load(), closing)
	closing.blob.decOwner()
	wantOps(t, opsOn(fake, r, shareOps...), primeOp("AttachResource", b.ctxID, r))

	b.mustGemClose(h2)
	wantOps(t, opsOn(fake, r, shareOps...),
		primeOp("AttachResource", b.ctxID, r),
		primeOp("DetachResource", b.ctxID, r))
	a.mustGemClose(res.BoHandle)
	a.closeFD(fdA)
	b.closeFD(fdB)
	if got := len(opsOn(fake, r, "UnrefResource")); got != 1 {
		t.Fatalf("RES_UNREF count = %d, want 1", got)
	}
	if node.dev.BlobBytes() != 0 {
		t.Fatalf("BlobBytes = %#x, want 0", node.dev.BlobBytes())
	}
}

// execWith submits an empty command buffer that lists handle as a buffer object.
func (p *primeProc) execWith(handle uint32) error {
	mem := newGuestMem()
	const (
		structAddr = hostarch.Addr(0x1000)
		boAddr     = hostarch.Addr(0x2000)
	)
	var bo [4]byte
	binary.LittleEndian.PutUint32(bo[:], handle)
	mem.writeBytes(boAddr, bo[:])
	mem.put(p.t, structAddr, virtgpuExecbuffer{BoHandles: uint64(boAddr), NumBoHandles: 1})
	return p.ioctl(cmdVirtgpuExecbuffer, mem, structAddr)
}

// wait calls VIRTGPU_WAIT on handle with flags.
func (p *primeProc) wait(handle, flags uint32) error {
	mem := newGuestMem()
	mem.put(p.t, 0x1000, virtgpu3DWait{Handle: handle, Flags: flags})
	return p.ioctl(cmdVirtgpuWait, mem, 0x1000)
}

func TestPrimeWaitSeesTheFenceOfAnotherFile(t *testing.T) {
	requireBlobHost(t)
	fake := newFakeSharingRenderer()
	node := newTestNode(t, fake)
	a := newPrimeProc(t, node, fake)
	b := newPrimeProc(t, node, fake)
	res := a.create(primeBackingSize)
	fdA := a.mustExport(res.BoHandle)
	hB := b.mustImport(a.give(b, fdA))
	a.closeFD(fdA)

	if err := a.wait(res.BoHandle, virtgpuWaitNoWait); err != nil {
		t.Fatalf("WAIT before any submit = %v, want nil", err)
	}
	if err := b.execWith(hB); err != nil {
		t.Fatalf("EXECBUFFER of the importer: %v", err)
	}
	calls := fake.submitCalls()
	if len(calls) != 1 || calls[0].fence == nil || calls[0].ctxID != b.ctxID {
		t.Fatalf("submitCalls = %+v, want 1 call of context %d with a fence", calls, b.ctxID)
	}

	// The creator and the importer both wait for the fence of the importer.
	waiters := []struct {
		name   string
		proc   *primeProc
		handle uint32
	}{{"creator", a, res.BoHandle}, {"importer", b, hB}}
	for _, w := range waiters {
		if err := w.proc.wait(w.handle, virtgpuWaitNoWait); !linuxerr.Equals(linuxerr.EBUSY, err) {
			t.Errorf("WAIT(NOWAIT) of the %s before FenceDone = %v, want EBUSY", w.name, err)
		}
	}
	fake.emitFenceDone(b.ctxID, 0, calls[0].fence.ID)
	for _, w := range waiters {
		if err := w.proc.wait(w.handle, 0); err != nil {
			t.Errorf("WAIT of the %s after FenceDone = %v, want nil", w.name, err)
		}
	}
}

// Two contexts can signal their fences in any order. A newer fence of another
// context that signals first does not end a WAIT while an older fence of the
// creator is still pending.
func TestPrimeWaitKeepsThePendingFenceOfEachContext(t *testing.T) {
	requireBlobHost(t)
	cases := []struct {
		name   string
		signal func(fake *fakeRenderer, b *primeProc, id uint64)
	}{
		{"FenceDone of the importer", func(fake *fakeRenderer, b *primeProc, id uint64) {
			fake.emitFenceDone(b.ctxID, 0, id)
		}},
		{"close of the file of the importer", func(_ *fakeRenderer, b *primeProc, _ uint64) {
			b.closeDRM()
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fake := newFakeSharingRenderer()
			node := newTestNode(t, fake)
			a := newPrimeProc(t, node, fake)
			b := newPrimeProc(t, node, fake)
			res := a.create(primeBackingSize)
			fdA := a.mustExport(res.BoHandle)
			hB := b.mustImport(a.give(b, fdA))
			a.closeFD(fdA)

			if err := a.execWith(res.BoHandle); err != nil {
				t.Fatalf("EXECBUFFER of the creator: %v", err)
			}
			if err := b.execWith(hB); err != nil {
				t.Fatalf("EXECBUFFER of the importer: %v", err)
			}
			calls := fake.submitCalls()
			if len(calls) != 2 || calls[0].fence == nil || calls[1].fence == nil ||
				calls[0].ctxID != a.ctxID || calls[1].ctxID != b.ctxID {
				t.Fatalf("submitCalls = %+v, want a fence of context %d, then a fence of context %d", calls, a.ctxID, b.ctxID)
			}
			if calls[0].fence.ID >= calls[1].fence.ID {
				t.Fatalf("fence IDs %d and %d, want the fence of the importer to be newer", calls[0].fence.ID, calls[1].fence.ID)
			}

			tc.signal(fake, b, calls[1].fence.ID)
			if err := a.wait(res.BoHandle, virtgpuWaitNoWait); !linuxerr.Equals(linuxerr.EBUSY, err) {
				t.Fatalf("WAIT(NOWAIT) of the creator while its own fence is pending = %v, want EBUSY", err)
			}
			fake.emitFenceDone(a.ctxID, 0, calls[0].fence.ID)
			if err := a.wait(res.BoHandle, virtgpuWaitNoWait); err != nil {
				t.Fatalf("WAIT(NOWAIT) of the creator after both fences signaled = %v, want nil", err)
			}
		})
	}
}

// A close of the resource in another file waits while an import sends its
// attach request. The requests reach the renderer in the order of the counts.
func TestPrimeCloseWaitsForARunningAttach(t *testing.T) {
	requireBlobHost(t)
	fake := newFakeSharingRenderer()
	node := newTestNode(t, fake)
	a := newPrimeProc(t, node, fake)
	b := newPrimeProc(t, node, fake)
	res := a.create(primeBackingSize)
	r := res.ResHandle
	fdA := a.mustExport(res.BoHandle)
	fdB := a.give(b, fdA)

	entered := make(chan struct{}, 1)
	gate := make(chan struct{})
	fake.mu.Lock()
	fake.attachGate = gate
	fake.attachEntered = entered
	fake.mu.Unlock()

	imported := make(chan uint32, 1)
	go func() {
		h, err := b.importFD(fdB)
		if err != nil {
			t.Errorf("PRIME_FD_TO_HANDLE: %v", err)
		}
		imported <- h
	}()
	<-entered

	closed := make(chan error, 1)
	go func() { closed <- a.gemClose(res.BoHandle) }()
	select {
	case err := <-closed:
		t.Fatalf("GEM_CLOSE ended (%v) while the attach request was running, want it to wait", err)
	case <-time.After(100 * time.Millisecond):
	}
	if got := opsOn(fake, r, shareOps...); len(got) != 0 {
		t.Fatalf("requests before the attach ended = %v, want none", got)
	}

	close(gate)
	h := <-imported
	if err := <-closed; err != nil {
		t.Fatalf("GEM_CLOSE: %v", err)
	}
	wantOps(t, opsOn(fake, r, shareOps...),
		primeOp("AttachResource", b.ctxID, r),
		primeOp("DetachResource", a.ctxID, r))

	b.mustGemClose(h)
	a.closeFD(fdA)
	b.closeFD(fdB)
	if got := len(opsOn(fake, r, "UnrefResource")); got != 1 {
		t.Fatalf("RES_UNREF count = %d, want 1", got)
	}
	if node.dev.BlobBytes() != 0 {
		t.Fatalf("BlobBytes = %#x, want 0", node.dev.BlobBytes())
	}
}
