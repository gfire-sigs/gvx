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

//go:build linux

package systrap

import (
	"fmt"
	"os"
	"runtime"
	"testing"
	"unsafe"

	"z.gfire.dev/gvx/internal/xsys/unix"
	"z.gfire.dev/gvx/pkg/cpuid"
	"z.gfire.dev/gvx/pkg/sentry/platform"
	"z.gfire.dev/gvx/pkg/sentry/platform/systrap/rseqarea"
)

// TestCreateStubWithoutRseqDropsUnreportedArea checks that a stub doesn't
// inherit an rseq area that the C library doesn't report, such as the area
// that glibc's dynamic loader registers for the main thread of a position
// independent executable without cgo.
func TestCreateStubWithoutRseqDropsUnreportedArea(t *testing.T) {
	if runtime.GOOS == "android" {
		t.Skip("bionic registers no rseq area for a stub to inherit, and the app seccomp policy may not allow rseq")
	}
	cpuid.Initialize()
	if _, err := New(platform.Options{}); err != nil {
		t.Skipf("systrap engine unavailable: %v", err)
	}

	// The area stays registered if the test fails, so the goroutine never
	// unlocks its thread and the Go runtime retires the thread.
	type result struct{ skip, fatal string }
	done := make(chan result)
	go func() {
		runtime.LockOSThread()
		skip, fatal := createStubWithUnreportedRseqArea(t)
		done <- result{skip, fatal}
	}()
	switch r := <-done; {
	case r.skip != "":
		t.Skip(r.skip)
	case r.fatal != "":
		t.Fatal(r.fatal)
	}
}

// createStubWithUnreportedRseqArea runs the test on a locked thread. It
// returns the reason to skip or to stop the test, because only the test
// goroutine can do either.
func createStubWithUnreportedRseqArea(t *testing.T) (skip, fatal string) {
	if _, size := rseqarea.Thread(); size != 0 {
		return "the C library reports the rseq area of the thread", ""
	}
	// The page stays mapped while the area is registered: the kernel writes
	// to a registered area.
	page, err := unix.Mmap(-1, 0, os.Getpagesize(), unix.PROT_READ|unix.PROT_WRITE, unix.MAP_PRIVATE|unix.MAP_ANONYMOUS)
	if err != nil {
		return "", fmt.Sprintf("mmap: %v", err)
	}
	area := uintptr(unsafe.Pointer(&page[0]))
	const size, sig = 32, 0x53053053
	if _, _, errno := unix.RawSyscall6(unix.SYS_RSEQ, area, size, 0, sig, 0, 0); errno != 0 {
		return fmt.Sprintf("register an rseq area: %v", errno), ""
	}

	stub, err := createStubWithoutRseq()
	if err != nil {
		return "", fmt.Sprintf("createStubWithoutRseq: %v", err)
	}
	var cfg ptraceRseqConfiguration
	_, _, errno := unix.RawSyscall6(unix.SYS_PTRACE, unix.PTRACE_GET_RSEQ_CONFIGURATION, uintptr(stub.tid), unsafe.Sizeof(cfg), uintptr(unsafe.Pointer(&cfg)), 0, 0)
	stub.destroy()
	if errno == unix.EIO {
		return "the kernel can't report an rseq area before Linux 5.13", ""
	}
	if errno != 0 {
		return "", fmt.Sprintf("PTRACE_GET_RSEQ_CONFIGURATION: %v", errno)
	}
	if cfg.rseqABIPointer != 0 {
		t.Errorf("the stub inherited the rseq area %#x", cfg.rseqABIPointer)
	}

	// The thread has its area again, so the kernel refuses a second
	// registration of it.
	if _, _, errno := unix.RawSyscall6(unix.SYS_RSEQ, area, size, 0, sig, 0, 0); errno != unix.EBUSY {
		t.Errorf("register the rseq area again: got %v, want EBUSY", errno)
	}
	if _, _, errno := unix.RawSyscall6(unix.SYS_RSEQ, area, size, rseqFlagUnregister, sig, 0, 0); errno != 0 {
		return "", fmt.Sprintf("unregister the rseq area: %v", errno)
	}
	unix.Munmap(page)
	return "", ""
}
