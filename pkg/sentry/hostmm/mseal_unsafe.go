//go:build linux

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

package hostmm

import (
	"errors"
	"fmt"
	"runtime"
	"unsafe"

	"z.gfire.dev/gvx/internal/xsys/unix"
	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/hostarch"
)

// SealReadOnlyBinaryMappings seals the mappings without write permission of
// the binary of this process, i.e. its code and its read-only data pages.
// Fails with `unix.ENOSYS` on old Linux kernels.
func SealReadOnlyBinaryMappings() error {
	auxv, err := unix.Auxv()
	if err != nil {
		return fmt.Errorf("cannot read auxiliary vector: %w", err)
	}
	var phdr, phnum uintptr
	for _, entry := range auxv {
		switch entry[0] {
		case linux.AT_PHDR:
			phdr = entry[1]
		case linux.AT_PHNUM:
			phnum = entry[1]
		}
	}
	if phdr == 0 {
		return errors.New("no program headers in auxiliary vector")
	}
	progs := unsafe.Slice((*linux.ElfProg64)(unsafe.Add(unsafe.Pointer(nil), phdr)), phnum)
	// Nonzero in a position-independent binary.
	var loadBias uintptr
	for _, prog := range progs {
		if prog.Type == linux.PT_PHDR {
			loadBias = phdr - uintptr(prog.Vaddr)
		}
	}
	pc, _, _, _ := runtime.Caller(0)
	sealedCode := false
	for _, prog := range progs {
		if prog.Type != linux.PT_LOAD || prog.Flags&linux.PF_W != 0 {
			continue
		}
		start := hostarch.PageRoundDown(loadBias + uintptr(prog.Vaddr))
		end := loadBias + uintptr(prog.Vaddr+prog.Memsz)
		if _, _, errno := unix.Syscall(unix.SYS_MSEAL, start, end-start, 0 /* flags */); errno != 0 {
			return fmt.Errorf("cannot seal memory mapping %#x-%#x: %w", start, end, errno)
		}
		if start <= pc && pc < end {
			sealedCode = true
		}
	}
	if !sealedCode {
		return fmt.Errorf("no read-only program segment contains the code address %#x", pc)
	}
	return nil
}
