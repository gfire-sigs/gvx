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

//go:build linux && !android

package virtgpu

import (
	"runtime"
	"sync"
	"testing"

	"golang.org/x/sys/unix"
	"z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/cpuid"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/sentry/arch"
	"z.gfire.dev/gvx/pkg/sentry/memmap"
	"z.gfire.dev/gvx/pkg/sentry/platform"
	"z.gfire.dev/gvx/pkg/sentry/platform/systrap"
)

const (
	blobStubCodeVA  = hostarch.Addr(0x10000000)
	blobStubStackVA = hostarch.Addr(0x10002000)
	blobStubDataVA  = hostarch.Addr(0x20000000)
)

// blobStubReadCode reads one byte from blobStubDataVA and passes it to exit.
func blobStubReadCode() (arch.Arch, uintptr, []byte) {
	switch runtime.GOARCH {
	case "arm64":
		return arch.ARM64, 93, []byte{
			0x01, 0x00, 0xa4, 0xd2, // mov x1, #0x20000000
			0x20, 0x00, 0x40, 0x39, // ldrb w0, [x1]
			0xa8, 0x0b, 0x80, 0xd2, // movz x8, #93
			0x01, 0x00, 0x00, 0xd4, // svc #0
		}
	case "amd64":
		return arch.AMD64, 60, []byte{
			0x48, 0xc7, 0xc7, 0x00, 0x00, 0x00, 0x20, // mov rdi, 0x20000000
			0x0f, 0xb6, 0x3f, // movzx edi, byte ptr [rdi]
			0xb8, 0x3c, 0x00, 0x00, 0x00, // mov eax, 60
			0x0f, 0x05, // syscall
		}
	default:
		return 0, 0, nil
	}
}

// Direct systrap MapFile only calls DataFD on the code and stack files.
type blobStubTestFile struct {
	memmap.File
	fd int
}

func (f blobStubTestFile) DataFD(memmap.FileRange) (int, error) { return f.fd, nil }

func mapBlobStubPage(t *testing.T, as platform.AddressSpace, va hostarch.Addr, perms hostarch.AccessType, content []byte) {
	t.Helper()
	fd, err := unix.MemfdCreate("virtgpu-guest-page", unix.MFD_CLOEXEC)
	if err != nil {
		t.Fatalf("MemfdCreate for guest page at %#x: %v", va, err)
	}
	defer unix.Close(fd)
	if err := unix.Ftruncate(fd, int64(hostarch.PageSize)); err != nil {
		t.Fatalf("Ftruncate for guest page at %#x: %v", va, err)
	}
	if len(content) > 0 {
		if n, err := unix.Pwrite(fd, content, 0); err != nil || n != len(content) {
			t.Fatalf("Pwrite for guest page at %#x: wrote %d of %d bytes: %v", va, n, len(content), err)
		}
	}
	if err := as.MapFile(va, blobStubTestFile{fd: fd}, memmap.FileRange{End: uint64(hostarch.PageSize)}, perms, false); err != nil {
		t.Fatalf("MapFile for guest page at %#x: %v", va, err)
	}
}

type blobStubGuestMM struct {
	platform.MemoryManager
	as platform.AddressSpace
}

func (m blobStubGuestMM) AddressSpace() platform.AddressSpace { return m.as }

// blobSystrapPlatform keeps one systrap platform for the test process. Each
// New call allocates a host memory file and stub state that Release does not
// free, so repeated test runs must reuse the platform.
var blobSystrapPlatform = sync.OnceValues(func() (*systrap.Systrap, error) {
	return systrap.New(platform.Options{})
})

// mapBlobStubImportedPage maps one imported renderer blob page into as and
// returns the byte the fake renderer wrote.
func mapBlobStubImportedPage(t *testing.T, as platform.AddressSpace, pageSize uint64) byte {
	t.Helper()
	const wantByte = 0x11
	fake := newFakeVirglRenderer()
	node := newTestNode(t, fake)
	fd := node.openVirgl(t)
	t.Cleanup(func() { fd.DecRef(node.ctx) })
	res := mustCreateResource(t, node, fd, virtgpuResourceCreate{Size: uint32(pageSize)})
	view := fake.blobMemory(res.ResHandle)
	if len(view) == 0 {
		t.Fatal("renderer did not allocate blob memory")
	}
	view[0] = wantByte

	opts := memmap.MMapOpts{
		Offset:   mustMapOffset(t, node, fd, res.BoHandle),
		Length:   pageSize,
		Perms:    hostarch.ReadWrite,
		MaxPerms: hostarch.ReadWrite,
	}
	if err := fd.ConfigureMMap(node.ctx, &opts); err != nil {
		t.Fatalf("ConfigureMMap: %v", err)
	}
	t.Cleanup(func() { opts.MappingIdentity.DecRef(node.ctx) })

	req := memmap.MappableRange{End: pageSize}
	ts, err := opts.Mappable.Translate(node.ctx, req, req, hostarch.ReadWrite)
	if err != nil || len(ts) != 1 || ts[0].File == nil {
		t.Fatalf("Translate = (%+v, %v), want one file translation", ts, err)
	}
	file, fr := ts[0].File, ts[0].FileRange()
	file.IncRef(fr, 0)
	t.Cleanup(func() { file.DecRef(fr) })
	if err := as.MapFile(blobStubDataVA, file, fr, ts[0].Perms, false); err != nil {
		t.Fatalf("MapFile imported blob: %v", err)
	}
	t.Cleanup(func() { as.Unmap(blobStubDataVA, fr.Length()) })
	return wantByte
}

// runBlobStubGuest executes the guest read probe and verifies its exit syscall
// carries the byte mapped from the renderer blob.
func runBlobStubGuest(t *testing.T, p *systrap.Systrap, as platform.AddressSpace, guestArch arch.Arch, exitSyscall uintptr, wantByte byte) {
	t.Helper()
	ac := arch.New(guestArch)
	ac.SetIP(uintptr(blobStubCodeVA))
	ac.SetStack(uintptr(blobStubStackVA) + uintptr(hostarch.PageSize) - 0x100)
	ctx := p.NewContext(context.Background())
	defer ctx.Release()
	si, _, err := ctx.Switch(context.Background(), blobStubGuestMM{as: as}, ac, -1)
	if err != nil || si != nil {
		t.Fatalf("guest Switch = (signal %v, err %v), want exit syscall stop", si, err)
	}
	ac.SyscallSaveOrig()
	if got := ac.SyscallNo(); got != exitSyscall {
		t.Fatalf("guest syscall = %d, want exit (%d)", got, exitSyscall)
	}
	if got := ac.SyscallArgs()[0].Value; got != uintptr(wantByte) {
		t.Errorf("guest read = %#x, want %#x", got, wantByte)
	}
}

func TestBlobSystrapStubReadsImportedMapping(t *testing.T) {
	guestArch, exitSyscall, code := blobStubReadCode()
	if code == nil {
		t.Skipf("no guest code for %s", runtime.GOARCH)
	}
	if pageSize := unix.Getpagesize(); pageSize != int(hostarch.PageSize) {
		t.Skipf("direct systrap mapping needs matching host and guest pages; host page size is %d", pageSize)
	}

	cpuid.Initialize()
	p, err := blobSystrapPlatform()
	if err != nil {
		t.Skipf("systrap unavailable: %v", err)
	}
	if blockSize := p.HostBlockSize(); blockSize != 0 {
		t.Skipf("direct systrap mapping needs no host block layer; block size is %d", blockSize)
	}
	as, err := p.NewAddressSpace(platform.AddressSpaceOptions{DisableSyscallPatching: true})
	if err != nil {
		t.Fatalf("NewAddressSpace: %v", err)
	}
	t.Cleanup(as.Release)
	mapBlobStubPage(t, as, blobStubCodeVA, hostarch.AccessType{Read: true, Execute: true}, code)
	mapBlobStubPage(t, as, blobStubStackVA, hostarch.ReadWrite, nil)
	wantByte := mapBlobStubImportedPage(t, as, uint64(hostarch.PageSize))
	runBlobStubGuest(t, p, as, guestArch, exitSyscall, wantByte)
}
