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

//go:build linux && amd64

package usertrap

import (
	"bytes"
	"encoding/binary"
	"errors"
	"testing"

	"z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/safemem"
	"z.gfire.dev/gvx/pkg/sentry/memmap"
	"z.gfire.dev/gvx/pkg/usermem"
)

type pinnedSiteMM struct {
	usermem.IO
	blocks []safemem.Block
	pinErr error
	pins   int
	addr   hostarch.Addr
	length int
}

func (*pinnedSiteMM) MMap(context.Context, memmap.MMapOpts) (hostarch.Addr, error) {
	return 0, nil
}

func (*pinnedSiteMM) FindVMAByName(hostarch.AddrRange, string) (hostarch.Addr, uint64, error) {
	return 0, 0, nil
}

func (m *pinnedSiteMM) WithPinnedMappings(_ context.Context, addr hostarch.Addr, length int, f func(safemem.BlockSeq) error) error {
	m.pins++
	m.addr = addr
	m.length = length
	if m.pinErr != nil {
		return m.pinErr
	}
	return f(safemem.BlockSeqFromSlice(m.blocks))
}

func jumpTargetCode(trapAddr uint32) [jmpInstLen]uint8 {
	var code [jmpInstLen]uint8
	copy(code[:jmpInstOpcodeLen], jmpInst[:jmpInstOpcodeLen])
	binary.LittleEndian.PutUint32(code[jmpInstOpcodeLen:], trapAddr)
	return code
}

func TestPatchSyscallSiteWritesJumpAcrossSplitBlocksInOnePin(t *testing.T) {
	const (
		sysno     = 39 // getpid
		siteAddr  = uintptr(0x401ffd)
		trapEntry = uint32(0x60050)
	)
	orig := origSyscallCode(sysno)
	frameA := bytes.Clone(orig[:3])
	frameB := bytes.Clone(orig[3:])
	mm := &pinnedSiteMM{
		blocks: []safemem.Block{
			safemem.BlockFromSafeSlice(frameA),
			safemem.BlockFromSafeSlice(frameB),
		},
	}
	want := jumpTargetCode(trapEntry)

	applied, err := patchSyscallSite(context.Background(), mm, siteAddr, sysno, want)
	if err != nil {
		t.Fatalf("patchSyscallSite: %v", err)
	}
	if !applied {
		t.Fatal("patchSyscallSite = false, want true")
	}
	if mm.pins != 1 || mm.addr != hostarch.Addr(siteAddr) || mm.length != jmpInstLen {
		t.Fatalf("pin call = (count=%d, addr=%#x, len=%d), want (1, %#x, %d)", mm.pins, mm.addr, mm.length, siteAddr, jmpInstLen)
	}
	got := append(bytes.Clone(frameA), frameB...)
	if !bytes.Equal(got, want[:]) {
		t.Fatalf("patched bytes = % x, want % x", got, want)
	}
	if !isPatchedWith(got, hostarch.Addr(trapEntry)) {
		t.Fatalf("isPatchedWith(% x, %#x) = false, want true", got, trapEntry)
	}
}

func TestPatchSyscallSiteSkipsModifiedSiteWithoutWriting(t *testing.T) {
	const (
		expectedSysno = 39
		otherSysno    = 60
		siteAddr      = uintptr(0x402000)
	)
	modified := origSyscallCode(otherSysno)
	backing := bytes.Clone(modified[:])
	mm := &pinnedSiteMM{
		blocks: []safemem.Block{safemem.BlockFromSafeSlice(backing)},
	}

	applied, err := patchSyscallSite(context.Background(), mm, siteAddr, expectedSysno, jumpTargetCode(0x60050))
	if err != nil {
		t.Fatalf("patchSyscallSite: %v", err)
	}
	if applied {
		t.Fatal("patchSyscallSite = true on mismatched syscall site, want false")
	}
	if !bytes.Equal(backing, modified[:]) {
		t.Fatalf("backing bytes changed to % x, want untouched % x", backing, modified)
	}
}

func TestUnpatchSyscallSiteRestoresOriginalCodeAndPropagatesPinError(t *testing.T) {
	const (
		sysno     = 1
		siteAddr  = hostarch.Addr(0x403ffc)
		trapEntry = hostarch.Addr(0x600a0)
	)
	patched := jumpTargetCode(uint32(trapEntry))
	frameA := bytes.Clone(patched[:4])
	frameB := bytes.Clone(patched[4:])
	mm := &pinnedSiteMM{
		blocks: []safemem.Block{
			safemem.BlockFromSafeSlice(frameA),
			safemem.BlockFromSafeSlice(frameB),
		},
	}
	want := origSyscallCode(sysno)

	if err := unpatchSyscallSite(context.Background(), mm, siteAddr, trapEntry, want); err != nil {
		t.Fatalf("unpatchSyscallSite: %v", err)
	}
	if mm.pins != 1 {
		t.Fatalf("WithPinnedMappings count = %d, want 1", mm.pins)
	}
	got := append(bytes.Clone(frameA), frameB...)
	if !bytes.Equal(got, want[:]) {
		t.Fatalf("unpatched bytes = % x, want % x", got, want)
	}

	reused := jumpTargetCode(0x60140)
	reusedBacking := bytes.Clone(reused[:])
	reusedMM := &pinnedSiteMM{
		blocks: []safemem.Block{safemem.BlockFromSafeSlice(reusedBacking)},
	}
	if err := unpatchSyscallSite(context.Background(), reusedMM, siteAddr, trapEntry, want); err != nil {
		t.Fatalf("unpatchSyscallSite on reused site: %v", err)
	}
	if !bytes.Equal(reusedBacking, reused[:]) {
		t.Fatalf("reused site mutated to % x, want untouched % x", reusedBacking, reused)
	}

	errPin := errors.New("unmapped page")
	failMM := &pinnedSiteMM{pinErr: errPin}
	if err := unpatchSyscallSite(context.Background(), failMM, siteAddr, trapEntry, want); !errors.Is(err, errPin) {
		t.Fatalf("unpatchSyscallSite error = %v, want %v", err, errPin)
	}
}

type failClosedMMapMM struct {
	usermem.IO
	lastOpts memmap.MMapOpts
	mmapErr  error
	mmaps    int
}

func (m *failClosedMMapMM) MMap(_ context.Context, opts memmap.MMapOpts) (hostarch.Addr, error) {
	m.mmaps++
	m.lastOpts = opts
	return 0, m.mmapErr
}

func (*failClosedMMapMM) FindVMAByName(hostarch.AddrRange, string) (hostarch.Addr, uint64, error) {
	return 0, 0, errors.New("not found")
}

func (*failClosedMMapMM) WithPinnedMappings(context.Context, hostarch.Addr, int, func(safemem.BlockSeq) error) error {
	return errors.New("unexpected pin")
}

func TestLoadUsertrapRequiresPlatformEffectPopulate(t *testing.T) {
	errPerm := errors.New("operation not permitted")
	mm := &failClosedMMapMM{mmapErr: errPerm}
	err := loadUsertrap(context.Background(), mm, 0x62000)
	if !errors.Is(err, errPerm) {
		t.Fatalf("loadUsertrap error = %v, want %v", err, errPerm)
	}
	if mm.mmaps != 1 {
		t.Fatalf("MMap calls = %d, want 1", mm.mmaps)
	}
	if mm.lastOpts.PlatformEffect != memmap.PlatformEffectPopulate {
		t.Fatalf("PlatformEffect = %v, want PlatformEffectPopulate", mm.lastOpts.PlatformEffect)
	}
	if !mm.lastOpts.RequirePlatformEffect {
		t.Fatal("RequirePlatformEffect = false, want true")
	}
}

type restoredUsertrapMM struct {
	usermem.IO
	tableAddr hostarch.Addr
	table     []byte
	siteAddr  hostarch.Addr
	site      []byte
	mmaps     int
}

func (m *restoredUsertrapMM) CopyIn(_ context.Context, addr hostarch.Addr, dst []byte, _ usermem.IOOpts) (int, error) {
	switch {
	case addr >= m.tableAddr && addr+hostarch.Addr(len(dst)) <= m.tableAddr+hostarch.Addr(len(m.table)):
		off := int(addr - m.tableAddr)
		return copy(dst, m.table[off:off+len(dst)]), nil
	case addr == m.siteAddr && len(dst) == len(m.site):
		return copy(dst, m.site), nil
	default:
		return 0, errors.New("unmapped address")
	}
}

func (m *restoredUsertrapMM) MMap(context.Context, memmap.MMapOpts) (hostarch.Addr, error) {
	m.mmaps++
	return 0, errors.New("operation not permitted")
}

func (m *restoredUsertrapMM) FindVMAByName(ar hostarch.AddrRange, name string) (hostarch.Addr, uint64, error) {
	if name == tableVMAName && ar.Contains(m.tableAddr) {
		return m.tableAddr, 0, nil
	}
	return 0, 0, errors.New("not found")
}

func (m *restoredUsertrapMM) WithPinnedMappings(_ context.Context, addr hostarch.Addr, length int, f func(safemem.BlockSeq) error) error {
	if addr != m.siteAddr || length != len(m.site) {
		return errors.New("unexpected pin range")
	}
	return f(safemem.BlockSeqOf(safemem.BlockFromSafeSlice(m.site)))
}

func TestUnpatchSyscallsRevertsRestoredTableWithoutMMap(t *testing.T) {
	const (
		tableAddr = hostarch.Addr(0x63000)
		siteAddr  = hostarch.Addr(0x401000)
		sysno     = uint32(39) // SYS_getpid
	)
	trapEntry := tableAddr + trapSize
	table := make([]byte, trapTableSize)
	// Header: nextTrap = 2 (slot 0 is header, slot 1 is the restored trap).
	binary.LittleEndian.PutUint32(table[0:4], 2)
	slot := table[trapSize : 2*trapSize]
	binary.LittleEndian.PutUint64(slot[0:8], uint64(trapEntry)+8)
	binary.LittleEndian.PutUint64(slot[trapRetAddrOffset:trapRetAddrOffset+8], uint64(siteAddr)+uint64(jmpInstLen))
	binary.LittleEndian.PutUint32(slot[trapSysnoOffset:trapSysnoOffset+4], sysno)

	patched := jumpTargetCode(uint32(trapEntry))
	mm := &restoredUsertrapMM{
		tableAddr: tableAddr,
		table:     table,
		siteAddr:  siteAddr,
		site:      bytes.Clone(patched[:]),
	}

	s := New(false)
	if err := s.UnpatchSyscalls(context.Background(), mm); err != nil {
		t.Fatalf("UnpatchSyscalls: %v", err)
	}
	if !s.Disabled() {
		t.Fatal("State.Disabled() = false after UnpatchSyscalls, want true")
	}
	if mm.mmaps != 0 {
		t.Fatalf("MMap called %d times during UnpatchSyscalls, want 0", mm.mmaps)
	}
	want := origSyscallCode(sysno)
	if !bytes.Equal(mm.site, want[:]) {
		t.Fatalf("restored site bytes = % x, want % x", mm.site, want)
	}
	// Second call is an idempotent no-op.
	if err := s.UnpatchSyscalls(context.Background(), mm); err != nil {
		t.Fatalf("second UnpatchSyscalls: %v", err)
	}
}
