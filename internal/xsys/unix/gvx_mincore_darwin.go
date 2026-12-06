//go:build darwin

package unix

import (
	"runtime"
	"sync"
	"unsafe"
)

const mincorePoolPages = 1024

// mincoreBufPool reuses heap-backed residency buffers for darwinMincore so
// syscall_syscall (which lacks //go:uintptrescapes) never receives a stack
// pointer that could become stale across a goroutine stack move.
var mincoreBufPool = sync.Pool{
	New: func() any { return new([mincorePoolPages]byte) },
}

//go:cgo_import_dynamic libc_mincore mincore "/usr/lib/libSystem.B.dylib"

// libc_mincore_trampoline_addr is the address of the mincore trampoline in gvx_mincore_darwin_{arm64,amd64}.s.
var libc_mincore_trampoline_addr uintptr

// darwinMincore implements the Linux mincore(2) contract on top of Darwin mincore(2).
// The contract uses MincorePageSize: one result byte per page, and the start
// address must be page-aligned. Callers size the result vector with the same
// page size, so writing more entries than that overflows the caller buffer.
// Darwin reports one byte per host page, which is 16KB on Apple silicon, and
// needs a host-page-aligned address. The function queries the enclosing host
// pages and copies each host-page result to the pages that start inside it, so
// every byte comes from the kernel.
func darwinMincore(addr, length, vecAddr uintptr) Errno {
	if addr&(MincorePageSize-1) != 0 {
		return EINVAL
	}
	if length == 0 {
		return 0
	}
	hostPage := uintptr(Getpagesize())
	base := addr &^ (hostPage - 1)
	end := addr + length
	if end < addr {
		return ENOMEM
	}
	rawSpan := end - base
	span := (rawSpan + hostPage - 1) &^ (hostPage - 1)
	if span < rawSpan || span == 0 {
		return ENOMEM
	}
	hostPages := span / hostPage
	var resident []byte
	if hostPages <= mincorePoolPages {
		pooled := mincoreBufPool.Get().(*[mincorePoolPages]byte)
		defer mincoreBufPool.Put(pooled)
		resident = pooled[:hostPages]
	} else {
		resident = make([]byte, hostPages)
	}
	_, _, errno := syscall_syscall(libc_mincore_trampoline_addr, base, span, uintptr(unsafe.Pointer(&resident[0])))
	runtime.KeepAlive(resident)
	if errno != 0 {
		return errno
	}
	pages := (length + MincorePageSize - 1) / MincorePageSize
	vec := unsafe.Slice((*byte)(*(*unsafe.Pointer)(unsafe.Pointer(&vecAddr))), pages)
	for i := range vec {
		vec[i] = resident[(addr-base+uintptr(i)*MincorePageSize)/hostPage]
	}
	return 0
}
