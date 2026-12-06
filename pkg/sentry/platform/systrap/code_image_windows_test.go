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

//go:build windows

package systrap

import (
	"bytes"
	"debug/elf"
	"encoding/binary"
	"runtime"
	"testing"

	"z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/sentry/platform"
)

type testELFProg struct {
	flags  elf.ProgFlag
	off    uint64
	vaddr  uint64
	filesz uint64
}

type testELFSection struct {
	typ   elf.SectionType
	flags elf.SectionFlag
	addr  uint64
	off   uint64
	size  uint64
}

// buildTestELF64 assembles a valid 64-bit little-endian ELF image for the
// active architecture with the given PT_LOAD program headers and sections.
func buildTestELF64(progs []testELFProg, secs []testELFSection) []byte {
	const (
		ehdrSize = 64
		phdrSize = 56
		shdrSize = 64
	)
	machine := elf.EM_X86_64
	if runtime.GOARCH == "arm64" {
		machine = elf.EM_AARCH64
	}
	phoff := uint64(ehdrSize)
	shoff := phoff + uint64(len(progs)*phdrSize)
	// Include section 0 (SHT_NULL) before caller sections.
	totalSecs := len(secs) + 1
	totalSize := shoff + uint64(totalSecs*shdrSize)
	for _, p := range progs {
		if end := p.off + p.filesz; end > totalSize {
			totalSize = end
		}
	}
	buf := make([]byte, totalSize)

	// ELF64 header.
	copy(buf[0:4], "\x7fELF")
	buf[4] = byte(elf.ELFCLASS64)
	buf[5] = byte(elf.ELFDATA2LSB)
	buf[6] = byte(elf.EV_CURRENT)
	binary.LittleEndian.PutUint16(buf[16:18], uint16(elf.ET_DYN))
	binary.LittleEndian.PutUint16(buf[18:20], uint16(machine))
	binary.LittleEndian.PutUint32(buf[20:24], uint32(elf.EV_CURRENT))
	binary.LittleEndian.PutUint64(buf[32:40], phoff)
	binary.LittleEndian.PutUint64(buf[40:48], shoff)
	binary.LittleEndian.PutUint16(buf[52:54], ehdrSize)
	binary.LittleEndian.PutUint16(buf[54:56], phdrSize)
	binary.LittleEndian.PutUint16(buf[56:58], uint16(len(progs)))
	binary.LittleEndian.PutUint16(buf[58:60], shdrSize)
	binary.LittleEndian.PutUint16(buf[60:62], uint16(totalSecs))

	for i, p := range progs {
		o := int(phoff) + i*phdrSize
		binary.LittleEndian.PutUint32(buf[o+0:o+4], uint32(elf.PT_LOAD))
		binary.LittleEndian.PutUint32(buf[o+4:o+8], uint32(p.flags))
		binary.LittleEndian.PutUint64(buf[o+8:o+16], p.off)
		binary.LittleEndian.PutUint64(buf[o+16:o+24], p.vaddr)
		binary.LittleEndian.PutUint64(buf[o+24:o+32], p.vaddr)
		binary.LittleEndian.PutUint64(buf[o+32:o+40], p.filesz)
		binary.LittleEndian.PutUint64(buf[o+40:o+48], p.filesz)
		binary.LittleEndian.PutUint64(buf[o+48:o+56], blockSize)
	}

	for i, s := range secs {
		o := int(shoff) + (i+1)*shdrSize
		binary.LittleEndian.PutUint32(buf[o+4:o+8], uint32(s.typ))
		binary.LittleEndian.PutUint64(buf[o+8:o+16], uint64(s.flags))
		binary.LittleEndian.PutUint64(buf[o+16:o+24], s.addr)
		binary.LittleEndian.PutUint64(buf[o+24:o+32], s.off)
		binary.LittleEndian.PutUint64(buf[o+32:o+40], s.size)
	}
	return buf
}

type stubFileExecProvider struct {
	img     []byte
	mapBase uint64
	mapOff  uint64
}

func (s stubFileExecProvider) ExecImageAt(_ context.Context, addr hostarch.Addr) platform.ExecImage {
	a := uint64(addr)
	if a < s.mapBase || a >= s.mapBase+blockSize {
		return platform.ExecImage{Kind: platform.MappingAnonymous}
	}
	return platform.ExecImage{
		Kind:    platform.MappingFile,
		Device:  1,
		Inode:   42,
		Offset:  s.mapOff + (a - s.mapBase),
		File:    bytes.NewReader(s.img),
		Release: func() {},
	}
}

func TestCodeImageScopeSeparatesExecAndDataOnSamePage(t *testing.T) {
	// Executable PT_LOAD at file offset 0x1000, vaddr 0x1000:
	// .text covers [0x1000, 0x1400) and .rodata covers [0x1400, 0x1800).
	img := buildTestELF64(
		[]testELFProg{
			{flags: elf.PF_R | elf.PF_X, off: 0x1000, vaddr: 0x1000, filesz: 0x800},
		},
		[]testELFSection{
			{typ: elf.SHT_PROGBITS, flags: elf.SHF_ALLOC | elf.SHF_EXECINSTR, addr: 0x1000, off: 0x1000, size: 0x400},
			{typ: elf.SHT_PROGBITS, flags: elf.SHF_ALLOC, addr: 0x1400, off: 0x1400, size: 0x400},
		},
	)
	const guestBase = uint64(0x400000)
	p := &Platform{}
	sc := p.scopeOf(context.Background(), stubFileExecProvider{img: img, mapBase: guestBase, mapOff: 0x1000}, guestBase)
	if !sc.proven() {
		t.Fatalf("scopeOf returned unproven scope %+v", sc)
	}
	if !sc.containsRange(guestBase+0x100, 4) {
		t.Errorf("code word at %#x should be inside codeScope", guestBase+0x100)
	}
	if sc.containsRange(guestBase+0x400, 4) {
		t.Errorf("rodata word at %#x should be outside codeScope", guestBase+0x400)
	}
	if sc.containsRange(guestBase+0x3fe, 4) {
		t.Errorf("word crossing end of .text at %#x should be outside codeScope", guestBase+0x3fe)
	}
}

func TestCodeImageBiasIgnoresNonExecPTLoadSharingPageZero(t *testing.T) {
	// Linkers such as lld place an RO PT_LOAD at file offset 0 (vaddr 0) and an
	// RX PT_LOAD at file offset 0x500 (vaddr 0x10500) sharing file page 0.
	// bias for the executable page must use the PF_X segment, not the RO one.
	img := buildTestELF64(
		[]testELFProg{
			{flags: elf.PF_R, off: 0, vaddr: 0, filesz: 0x500},
			{flags: elf.PF_R | elf.PF_X, off: 0x500, vaddr: 0x10500, filesz: 0x600},
		},
		[]testELFSection{
			{typ: elf.SHT_PROGBITS, flags: elf.SHF_ALLOC | elf.SHF_EXECINSTR, addr: 0x10500, off: 0x500, size: 0x600},
		},
	)
	const guestBase = uint64(0x510000)
	p := &Platform{}
	sc := p.scopeOf(context.Background(), stubFileExecProvider{img: img, mapBase: guestBase, mapOff: 0}, guestBase)
	if !sc.proven() {
		t.Fatalf("scopeOf returned unproven scope %+v", sc)
	}
	if sc.containsRange(guestBase+0x100, 4) {
		t.Errorf("RO header bytes at %#x should be outside codeScope", guestBase+0x100)
	}
	if !sc.containsRange(guestBase+0x500, 4) {
		t.Errorf("first .text word at %#x should be inside codeScope", guestBase+0x500)
	}
}
