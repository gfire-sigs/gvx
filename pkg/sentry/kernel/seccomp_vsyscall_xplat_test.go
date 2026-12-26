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

//go:build amd64

package kernel

import (
	stdcontext "context"
	"os"
	"testing"

	"z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/memutil"
	"z.gfire.dev/gvx/pkg/sentry/arch"
	"z.gfire.dev/gvx/pkg/sentry/limits"
	"z.gfire.dev/gvx/pkg/sentry/memmap"
	"z.gfire.dev/gvx/pkg/sentry/mm"
	"z.gfire.dev/gvx/pkg/sentry/pgalloc"
	"z.gfire.dev/gvx/pkg/sentry/platform"
	"z.gfire.dev/gvx/pkg/usermem"
)

// vsyscallTestStack is the stack of the vsyscall tests. Its top word
// holds the return address of the caller.
const vsyscallTestStack = hostarch.Addr(0x20_0000)

// vsyscallTestENOSYS is the number of ENOSYS.
const vsyscallTestENOSYS = 38

// vsyscallTestPlatform is a platform without host address spaces. The memory
// manager of the test reads and writes the stack through internal mappings.
type vsyscallTestPlatform struct{ platform.Platform }

func (vsyscallTestPlatform) SupportsAddressSpaceIO() bool  { return false }
func (vsyscallTestPlatform) MinUserAddress() hostarch.Addr { return hostarch.Addr(hostarch.PageSize) }
func (vsyscallTestPlatform) MaxUserAddress() hostarch.Addr { return 0x0000_7fff_ffff_f000 }
func (vsyscallTestPlatform) MapUnit() uint64               { return 0 }
func (vsyscallTestPlatform) NewAddressSpace(platform.AddressSpaceOptions) (platform.AddressSpace, error) {
	return vsyscallTestAddressSpace{}, nil
}

// vsyscallTestAddressSpace is the address space of vsyscallTestPlatform.
type vsyscallTestAddressSpace struct{ platform.AddressSpace }

func (vsyscallTestAddressSpace) Release()                    {}
func (vsyscallTestAddressSpace) Unmap(hostarch.Addr, uint64) {}
func (vsyscallTestAddressSpace) MapFile(hostarch.Addr, memmap.File, memmap.FileRange, hostarch.AccessType, bool) error {
	return nil
}

// newVsyscallTask returns a task with filter that calls the gettimeofday
// vsyscall with the first argument arg. Its registers are those of the fault on
// the vsyscall page: orig_rax holds the number of an earlier system call. The
// stack holds the return address seccompRecheckReturnAddr. The task has a memory
// manager, so the Sentry can read the return address. traced has the meaning
// that it has in seccompOrderTaskWithFilter.
func newVsyscallTask(t *testing.T, traced bool, filter SyscallFilter, arg uint64) (*Task, *seccompOrderCalls) {
	t.Helper()
	task, calls := seccompOrderTaskWithFilter(t, traced, filter)
	fd, err := memutil.CreateMemFD("vsyscall-test", 0)
	if err != nil {
		t.Fatalf("CreateMemFD: %v", err)
	}
	mf, err := pgalloc.NewMemoryFile(os.NewFile(uintptr(fd), "vsyscall-test"), pgalloc.MemoryFileOpts{})
	if err != nil {
		t.Fatalf("NewMemoryFile: %v", err)
	}
	t.Cleanup(mf.Destroy)
	ls, err := limits.NewLinuxLimitSet()
	if err != nil {
		t.Fatalf("NewLinuxLimitSet: %v", err)
	}
	ctx := context.WithValues(context.Background(), map[any]any{
		pgalloc.CtxMemoryFile: mf,
		limits.CtxLimits:      ls,
	})
	m, err := mm.NewMemoryManager(vsyscallTestPlatform{}, mf)
	if err != nil {
		t.Fatalf("NewMemoryManager: %v", err)
	}
	t.Cleanup(func() { m.DecUsers(ctx) })
	if _, err := m.SetMmapLayout(arch.New(arch.Host), ls); err != nil {
		t.Fatalf("SetMmapLayout: %v", err)
	}
	if _, err := m.MMap(ctx, memmap.MMapOpts{
		Addr:     vsyscallTestStack,
		Fixed:    true,
		Unmap:    true,
		Length:   uint64(hostarch.PageSize),
		Private:  true,
		Perms:    hostarch.ReadWrite,
		MaxPerms: hostarch.AnyAccess,
	}); err != nil {
		t.Fatalf("MMap: %v", err)
	}
	ret := make([]byte, 8)
	hostarch.ByteOrder.PutUint64(ret, seccompRecheckReturnAddr)
	if _, err := m.CopyOut(ctx, vsyscallTestStack, ret, usermem.IOOpts{}); err != nil {
		t.Fatalf("CopyOut of the return address: %v", err)
	}
	task.image.MemoryManager = m
	task.Arch().SetIP(seccompRecheckVsyscallAddr)
	task.Arch().SetStack(uintptr(vsyscallTestStack))
	task.Arch().Regs.Rdi = arg
	seccompOrderSetNr(task, seccompOrderGetppid)
	return task, calls
}

// TestVsyscallEventStopShowsTheVsyscall verifies the registers that a tracer
// reads at the PTRACE_EVENT_SECCOMP stop of a vsyscall. orig_rax must hold the
// number of the vsyscall, not of the earlier system call, and the instruction
// pointer must hold the vsyscall address. The result register holds -ENOSYS, as
// at the event stop of a system call.
func TestVsyscallEventStopShowsTheVsyscall(t *testing.T) {
	task, calls := newVsyscallTask(t, true /* traced */, seccompRecheckVsyscallFilter(t), seccompRecheckGoodArg)
	next := task.emulateVsyscall(seccompRecheckVsyscallAddr, seccompOrderGettimeofday)
	if _, ok := next.(*runVsyscallAfterEventStop); !ok {
		t.Fatalf("state = %T, want *runVsyscallAfterEventStop", next)
	}
	if got := task.Arch().SyscallNo(); got != seccompOrderGettimeofday {
		t.Errorf("orig_rax at the event stop = %d, want %d", got, seccompOrderGettimeofday)
	}
	if got := task.Arch().IP(); got != seccompRecheckVsyscallAddr {
		t.Errorf("IP at the event stop = %#x, want %#x", got, uint64(seccompRecheckVsyscallAddr))
	}
	seccompOrderExpectReturn(t, task, vsyscallTestENOSYS)
	if got := calls.count(seccompOrderGettimeofday); got != 0 {
		t.Errorf("gettimeofday entry ran %d times before the stop ended, want 0", got)
	}
}

// expectVsyscallReturn requires that task returned from its vsyscall: the
// instruction pointer holds the return address, and the return address is no
// longer on the stack.
func expectVsyscallReturn(t *testing.T, task *Task) {
	t.Helper()
	if got, want := task.Arch().IP(), uintptr(seccompRecheckReturnAddr); got != want {
		t.Errorf("IP = %#x, want the return address %#x", got, want)
	}
	if got, want := task.Arch().Stack(), uintptr(vsyscallTestStack)+uintptr(task.Arch().Width()); got != want {
		t.Errorf("SP = %#x, want %#x after the return address is popped", got, want)
	}
}

// TestVsyscallDenialReturnsToCaller verifies that a vsyscall that seccomp denies
// before it runs returns to its caller. Without the return, the thread faults on
// the vsyscall page again.
//
// The TRAP action takes the same return. Its SIGSYS delivery needs a full
// kernel, which this fixture does not build, so the test covers ERRNO only.
func TestVsyscallDenialReturnsToCaller(t *testing.T) {
	task, calls := newVsyscallTask(t, false /* traced */, seccompRecheckVsyscallFilter(t), seccompRecheckEvilArg)
	next := task.emulateVsyscall(seccompRecheckVsyscallAddr, seccompOrderGettimeofday)
	if _, ok := next.(*runApp); !ok {
		t.Fatalf("state = %T, want *runApp", next)
	}
	expectVsyscallReturn(t, task)
	seccompOrderExpectReturn(t, task, seccompOrderEPERM)
	if got := calls.count(seccompOrderGettimeofday); got != 0 {
		t.Errorf("gettimeofday entry ran %d times, want 0", got)
	}
}

// TestVsyscallSkipReturnsToCaller verifies that a vsyscall returns to its caller
// when the tracer skips it. The tracer skips a call with orig_rax -1 at the
// PTRACE_EVENT_SECCOMP stop, and the value that it writes to rax is the result.
// A system call number has 32 bits, so a -1 without its upper bits also skips.
func TestVsyscallSkipReturnsToCaller(t *testing.T) {
	const result = 0x77
	for _, tc := range []struct {
		name string
		nr   uintptr
	}{
		{"64-bit", ^uintptr(0)},
		{"32-bit", 0xffff_ffff},
	} {
		t.Run(tc.name, func(t *testing.T) {
			task, calls, ev := seccompRecheckVsyscallEvent(t)
			seccompOrderResume(task)
			seccompOrderSetNr(task, tc.nr)
			task.Arch().SetReturn(result)
			next := ev.execute(task)
			if _, ok := next.(*runApp); !ok {
				t.Fatalf("state = %T, want *runApp", next)
			}
			expectVsyscallReturn(t, task)
			if got := task.Arch().Return(); got != result {
				t.Errorf("return value = %#x, want %#x", got, uint64(result))
			}
			if got := calls.count(seccompOrderGettimeofday); got != 0 {
				t.Errorf("gettimeofday entry ran %d times, want 0", got)
			}
		})
	}
}

// TestVsyscallEventStateSurvivesCheckpoint saves and restores the state of a
// vsyscall at its PTRACE_EVENT_SECCOMP stop, as a checkpoint does. The restored
// state must run the call and return to the caller.
func TestVsyscallEventStateSurvivesCheckpoint(t *testing.T) {
	task, calls, ev := seccompRecheckVsyscallEvent(t)
	restored := roundTripState(t, stdcontext.Background(), ev)
	seccompOrderResume(task)
	next := restored.execute(task)
	if _, ok := next.(*runApp); !ok {
		t.Fatalf("state = %T, want *runApp", next)
	}
	expectVsyscallReturn(t, task)
	if got := calls.count(seccompOrderGettimeofday); got != 1 {
		t.Errorf("gettimeofday entry ran %d times, want 1", got)
	}
}
