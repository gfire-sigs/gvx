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

//go:build darwin

package hvf

import (
	"sync"
	"time"
	"unsafe"

	"z.gfire.dev/gvx/internal/xsys/unix"
)

const (
	// rtldDefault is RTLD_DEFAULT of dlfcn.h, (void *)-2.
	rtldDefault = ^uintptr(1)
	// threadBasicInfo and threadBasicInfoCount are THREAD_BASIC_INFO and
	// THREAD_BASIC_INFO_COUNT of mach/thread_info.h.
	threadBasicInfo      = 3
	threadBasicInfoCount = 10
)

// threadTimes is struct thread_basic_info of mach/thread_info.h. The times are
// in seconds and microseconds.
type threadTimes struct {
	userSec, userUsec, systemSec, systemUsec int32
	_                                        [threadBasicInfoCount - 4]int32
}

type threadSymbols struct {
	pthreadSelf, pthreadMachThread, threadInfo, clockGettime, vcpuGetExecTime uintptr
	numer, denom                                                              uint32
}

// loadThreadSymbols returns nil if the host lacks one of the functions. The
// Context then reports no wait, and the caller bills wall time.
var loadThreadSymbols = sync.OnceValue(func() *threadSymbols {
	if !FrameworkSymbolsLoaded() {
		return nil
	}
	var s threadSymbols
	var timebaseInfo uintptr
	for _, entry := range []struct {
		name string
		dst  *uintptr
	}{
		{"pthread_self", &s.pthreadSelf},
		{"pthread_mach_thread_np", &s.pthreadMachThread},
		{"thread_info", &s.threadInfo},
		{"clock_gettime_nsec_np", &s.clockGettime},
		{"mach_timebase_info", &timebaseInfo},
		{"hv_vcpu_get_exec_time", &s.vcpuGetExecTime},
	} {
		name, err := unix.BytePtrFromString(entry.name)
		if err != nil {
			return nil
		}
		*entry.dst, _, _ = darwinSyscall6(addrOfDlsym(), rtldDefault, uintptr(unsafe.Pointer(name)), 0, 0, 0, 0)
		if *entry.dst == 0 {
			return nil
		}
	}
	var tb [2]uint32
	if r1, _, _ := darwinSyscall6(timebaseInfo, uintptr(unsafe.Pointer(&tb)), 0, 0, 0, 0, 0); uint32(r1) != 0 || tb[0] == 0 || tb[1] == 0 {
		return nil
	}
	s.numer, s.denom = tb[0], tb[1]
	return &s
})

// currentThreadPort returns the Mach port of the calling thread, or 0. The port
// needs no release: pthread_mach_thread_np adds no reference.
func currentThreadPort() uint32 {
	s := loadThreadSymbols()
	if s == nil {
		return 0
	}
	self, _, _ := darwinRawSyscall6(s.pthreadSelf, 0, 0, 0, 0, 0, 0)
	port, _, _ := darwinRawSyscall6(s.pthreadMachThread, self, 0, 0, 0, 0, 0)
	return uint32(port)
}

// threadCPUTime returns the CPU time of a thread of this process in nanoseconds.
func threadCPUTime(port uint32) (int64, bool) {
	s := loadThreadSymbols()
	if s == nil || port == 0 {
		return 0, false
	}
	var info threadTimes
	count := uint32(threadBasicInfoCount)
	r1, _, _ := darwinRawSyscall6(s.threadInfo, uintptr(port), threadBasicInfo, uintptr(unsafe.Pointer(&info)), uintptr(unsafe.Pointer(&count)), 0, 0)
	if uint32(r1) != 0 {
		return 0, false
	}
	return (int64(info.userSec)+int64(info.systemSec))*int64(time.Second) +
		(int64(info.userUsec)+int64(info.systemUsec))*int64(time.Microsecond), true
}

// vcpuExecTime returns the time in which the host ran a vCPU, in nanoseconds,
// or false if the host does not tell. Only the thread that created the vCPU may
// call it.
func vcpuExecTime(id uint64) (int64, bool) {
	s := loadThreadSymbols()
	if s == nil {
		return 0, false
	}
	var ticks uint64
	r1, _, _ := darwinRawSyscall6(s.vcpuGetExecTime, uintptr(id), uintptr(unsafe.Pointer(&ticks)), 0, 0, 0, 0)
	return int64(ticks * uint64(s.numer) / uint64(s.denom)), uint32(r1) == hvSuccess
}

// ownCPUTime returns the CPU time of the calling thread in nanoseconds.
func ownCPUTime() (int64, bool) {
	s := loadThreadSymbols()
	if s == nil {
		return 0, false
	}
	ns, _, _ := darwinRawSyscall6(s.clockGettime, unix.CLOCK_THREAD_CPUTIME_ID, 0, 0, 0, 0, 0)
	return int64(ns), ns != 0
}

// runMeasured runs the vCPU until the next exit, and adds to w.waited the time
// in which the host did not run the thread. Work of the thread between two runs
// is not part of that time. A run that the host cannot measure has no wait.
func (w *vcpuWorker) runMeasured() error {
	exec0, ok0 := vcpuExecTime(w.id)
	start := monotonic()
	if ok0 && (!w.mark.ok || start-w.mark.at > int64(cpuMarkAge)) {
		w.mark.at, w.mark.exec = start, exec0
		w.mark.cpu, w.mark.ok = ownCPUTime()
	}
	err := hvVCPURun(w.id)
	wall := monotonic() - start
	exec1, ok1 := vcpuExecTime(w.id)
	if !ok0 || !ok1 || !w.mark.ok {
		w.mark.ok = false
		return err
	}
	if wall-(exec1-exec0) >= int64(minRunWait) {
		cpu, ok := ownCPUTime()
		if ok {
			w.waited += w.mark.runWait(wall, exec0, exec1, cpu)
		}
		w.mark = cpuMark{at: start + wall, cpu: cpu, exec: exec1, ok: ok}
	}
	return err
}

// monotonic returns the time of the Go runtime clock in nanoseconds. It stops
// while the host sleeps, like the clock that measures the run time of a task.
func monotonic() int64 { return int64(time.Since(monotonicBase)) }

var monotonicBase = time.Now()

// HostWait implements platform.HostWaiter.HostWait.
func (c *Context) HostWait() time.Duration {
	return time.Duration(c.hw.wait.total(monotonic(), func() (uint32, bool) {
		if w := c.hw.worker.Load(); w != nil {
			return w.thread, true
		}
		return 0, false
	}, threadCPUTime))
}
