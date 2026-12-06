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
	"debug/elf"
	"debug/pe"
	"fmt"
	"io"
	"runtime"
	"sync"

	"z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/sentry/platform"
)

// The amd64 SYSCALL scan and the arm64 non-zero SVC scan change byte runs that
// decode as those instructions. A segment that holds code also holds data in
// the usual linker layout: symbol tables, relocations, and read-only constants
// share the executable segment with .text, and JIT compilers store metadata
// beside code in anonymous RWX pages. A change to a data word corrupts data
// that the guest reads, so those scans touch only the executable sections of
// the file that backs the page (sections 6.5 and 9 of docs/systrap-windows.md).

// span is a half-open range of addresses.
type span struct{ lo, hi uint64 }

// loadSegment is one PT_LOAD entry.
type loadSegment struct {
	vaddr, off, filesz uint64
}

// codeImage holds what the patcher needs from the headers of one ELF file.
type codeImage struct {
	loads []loadSegment
	// exec lists the sections that hold instructions, as file virtual addresses.
	exec []span
}

// parseCodeImage reads the program and section headers of an ELF or PE32+ file
// of the guest architecture. It returns an error for anything else, so the
// caller leaves the page alone.
func parseCodeImage(r io.ReaderAt) (*codeImage, error) {
	f, err := elf.NewFile(r)
	if err != nil {
		if peCI, peErr := parsePECodeImage(r); peErr == nil {
			return peCI, nil
		}
		return nil, err
	}
	want := elf.EM_X86_64
	if runtime.GOARCH == "arm64" {
		want = elf.EM_AARCH64
	}
	if f.Class != elf.ELFCLASS64 || f.Machine != want {
		return nil, fmt.Errorf("the file is not a 64-bit %s ELF file (class %v, machine %v)", runtime.GOARCH, f.Class, f.Machine)
	}
	ci := &codeImage{}
	for _, p := range f.Progs {
		if p.Type == elf.PT_LOAD && p.Flags&elf.PF_X != 0 {
			ci.loads = append(ci.loads, loadSegment{vaddr: p.Vaddr, off: p.Off, filesz: p.Filesz})
		}
	}
	for _, s := range f.Sections {
		if s.Flags&elf.SHF_EXECINSTR != 0 && s.Type != elf.SHT_NOBITS && s.Size > 0 {
			ci.exec = append(ci.exec, span{s.Addr, s.Addr + s.Size})
		}
	}
	if len(ci.loads) == 0 {
		return nil, fmt.Errorf("the file has no loadable segment")
	}
	if len(ci.exec) == 0 && len(f.Sections) == 0 {
		// A stripped ELF has no section headers. Fall back to PT_LOAD segments
		// with PF_X while excluding the ELF header and program header table.
		hdrEnd := uint64((64 + len(f.Progs)*56 + 3) &^ 3)
		for _, p := range f.Progs {
			if p.Type != elf.PT_LOAD || p.Flags&elf.PF_X == 0 || p.Filesz == 0 {
				continue
			}
			lo := p.Vaddr
			hi := p.Vaddr + p.Filesz
			if p.Off < hdrEnd {
				skip := hdrEnd - p.Off
				if skip >= p.Filesz {
					continue
				}
				lo += skip
			}
			if lo < hi {
				ci.exec = append(ci.exec, span{lo: lo, hi: hi})
			}
		}
	}
	if len(ci.exec) == 0 {
		return nil, fmt.Errorf("the file has no executable section")
	}
	return ci, nil
}

// parsePECodeImage reads the section headers of a 64-bit PE32+ image for
// Wine64 guests.
func parsePECodeImage(r io.ReaderAt) (*codeImage, error) {
	f, err := pe.NewFile(r)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	want := uint16(pe.IMAGE_FILE_MACHINE_AMD64)
	if runtime.GOARCH == "arm64" {
		want = pe.IMAGE_FILE_MACHINE_ARM64
	}
	if f.Machine != want {
		return nil, fmt.Errorf("the file is not a %s PE32+ file (machine %#x)", runtime.GOARCH, f.Machine)
	}
	if _, ok := f.OptionalHeader.(*pe.OptionalHeader64); !ok {
		return nil, fmt.Errorf("the PE file has no 64-bit optional header")
	}
	const (
		imageScnCntCode    = 0x00000020
		imageScnMemExecute = 0x20000000
	)
	ci := &codeImage{}
	for _, s := range f.Sections {
		if s.Size == 0 || s.Characteristics&(imageScnCntCode|imageScnMemExecute) == 0 {
			continue
		}
		ci.loads = append(ci.loads, loadSegment{
			vaddr:  uint64(s.VirtualAddress),
			off:    uint64(s.Offset),
			filesz: uint64(s.Size),
		})
		execSize := uint64(s.VirtualSize)
		if execSize == 0 || execSize > uint64(s.Size) {
			execSize = uint64(s.Size)
		}
		ci.exec = append(ci.exec, span{
			lo: uint64(s.VirtualAddress),
			hi: uint64(s.VirtualAddress) + execSize,
		})
	}
	if len(ci.loads) == 0 || len(ci.exec) == 0 {
		return nil, fmt.Errorf("the PE32+ file has no executable section")
	}
	return ci, nil
}

// bias returns the difference between a guest address and a file virtual
// address for the page at guest address base that maps file offset off.
func (ci *codeImage) bias(base, off uint64) (uint64, bool) {
	for _, l := range ci.loads {
		start := l.off &^ (blockSize - 1)
		end := (l.off + l.filesz + blockSize - 1) &^ (blockSize - 1)
		if off < start || off >= end {
			continue
		}
		vaddr := l.vaddr - l.off + off
		return base - vaddr, true
	}
	return 0, false
}

// codeInRange returns the parts of [base, base+size) that lie in executable
// sections. bias is the value that bias returned for the range.
func (ci *codeImage) codeInRange(base, size, bias uint64) []span {
	var out []span
	for _, s := range ci.exec {
		lo, hi := s.lo+bias, s.hi+bias
		lo = max(lo, base)
		hi = min(hi, base+size)
		if lo < hi {
			out = append(out, span{lo, hi})
		}
	}
	return out
}

// imageKey identifies a file by device and inode.
type imageKey struct{ dev, ino uint64 }

// imageCache remembers the parsed headers of every file that a guest maps as
// code. A nil entry means that the file gave no usable headers.
type imageCache struct {
	mu     sync.Mutex
	images map[imageKey]*codeImage
}

// maxCachedImages bounds the cache of a platform.
const maxCachedImages = 4096

func (c *imageCache) lookup(k imageKey) (*codeImage, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	ci, ok := c.images[k]
	return ci, ok
}

func (c *imageCache) store(k imageKey, ci *codeImage) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.images == nil || len(c.images) >= maxCachedImages {
		c.images = make(map[imageKey]*codeImage)
	}
	c.images[k] = ci
}

// codeScope says which words of a block may hold instructions that the amd64
// scan rewrites, or the non-zero `svc` words that the arm64 scan rewrites.
type codeScope struct {
	// all is true when the memory manager cannot describe mappings, so the
	// patcher treats the whole block as code.
	all bool
	// none is true for a block that holds no provable code section: memory that
	// the Sentry provides, anonymous memory, a file that is not a usable ELF/PE
	// image, or a file block outside SHF_EXECINSTR sections.
	none bool
	// unbacked is true only when the block is not backed by a loadable segment
	// of a parsed ELF or PE image (such as anonymous JIT memory).
	unbacked bool
	// spans lists the code ranges when neither flag is set.
	spans []span
}

// proven reports whether the section headers of a file describe the block.
func (s codeScope) proven() bool { return !s.all && !s.none }

// containsRange reports whether the n bytes at guest address a all belong to
// code.
func (s codeScope) containsRange(a, n uint64) bool {
	switch {
	case s.all:
		return true
	case s.none:
		return false
	}
	for _, r := range s.spans {
		if a >= r.lo && a+n <= r.hi {
			return true
		}
	}
	return false
}

// scopeOf decides which bytes of the block at base the amd64 scan, and the
// arm64 scan of non-zero `svc` words, may rewrite.
//
// WHY: the scan recognises instructions by their byte pattern, so it also
// changes data that decodes as an instruction. Only bytes that provably hold
// code are safe. A file image proves it with the section headers. Anonymous
// memory has no headers, and the code that a JIT engine writes there shares
// pages with constants and tables. A rewrite of such a page changed V8 object
// pointers and killed one run in six with SIGSEGV.
func (p *Platform) scopeOf(ctx context.Context, m interface{}, base uint64) codeScope {
	im, ok := m.(platform.ExecImageProvider)
	if !ok {
		return codeScope{all: true}
	}
	info := im.ExecImageAt(ctx, hostarch.Addr(base))
	if info.Kind != platform.MappingFile {
		return codeScope{none: true, unbacked: true}
	}
	key := imageKey{info.Device, info.Inode}
	ci, cached := p.images.lookup(key)
	if !cached {
		parsed, err := parseCodeImage(info.File)
		if err != nil {
			parsed = nil
		}
		ci = parsed
		p.images.store(key, ci)
	}
	info.Release()
	if ci == nil {
		return codeScope{none: true, unbacked: true}
	}
	bias, ok := ci.bias(base, info.Offset)
	if !ok {
		return codeScope{none: true, unbacked: true}
	}
	spans := ci.codeInRange(base, blockSize, bias)
	if len(spans) == 0 {
		return codeScope{none: true}
	}
	return codeScope{spans: spans}
}
