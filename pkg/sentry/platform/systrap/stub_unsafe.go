//go:build linux

// Copyright 2018 The gVisor Authors.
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

package systrap

import (
	"fmt"
	"os"
	"strconv"
	"strings"
	"unsafe"

	"z.gfire.dev/gvx/internal/xsys/unix"
	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/bpf"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/hostsyscall"
	"z.gfire.dev/gvx/pkg/log"
	"z.gfire.dev/gvx/pkg/rand"
	"z.gfire.dev/gvx/pkg/safecopy"
	"z.gfire.dev/gvx/pkg/seccomp/precompiledseccomp"
	"z.gfire.dev/gvx/pkg/sentry/platform/systrap/stubfilter"
	"z.gfire.dev/gvx/pkg/sentry/platform/systrap/sysmsg"
)

// initStubProcess is defined in arch-specific assembly.
func initStubProcess()

// addrOfInitStubProcess returns the start address of initStubProcess.
//
// In Go 1.17+, Go references to assembly functions resolve to an ABIInternal
// wrapper function rather than the function itself. We must reference from
// assembly to get the ABI0 (i.e., primary) address.
func addrOfInitStubProcess() uintptr

// stubCall calls the stub at the given address with the given pid.
func stubCall(addr, pid uintptr)

// prepareSeccompRules renders stub process seccomp filters and fill
// the sock_fprog structure. So the stub process will only need to call
// seccomp system call to apply these filters.
//
//go:nosplit
func prepareSeccompRules(stubSysmsgStart,
	stubSysmsgRules, stubSysmsgRulesLen,
	stubSyscallRules, stubSyscallRulesLen uintptr) {
	vars := stubfilter.SysmsgThreadVars(uint64(stubStart), uint64(stubSysmsgStart))
	instrs := renderStubFilter(stubfilter.SysmsgThreadName, vars)
	copySeccompRulesToStub(instrs, stubSysmsgRules, stubSysmsgRulesLen)

	instrs = renderStubFilter(stubfilter.SyscallThreadName, nil)
	copySeccompRulesToStub(instrs, stubSyscallRules, stubSyscallRulesLen)
}

// stubLayout returns the layout of the stub mapping.
func stubLayout() stubfilter.StubLayout {
	return stubfilter.StubLayout{
		MaxUserAddress: uint64(maxStubUserAddress),
		Start:          uint64(stubStart),
		SysmsgStart:    uint64(stubSysmsgStart),
		SigreturnIP:    uint64(stubSysmsgStart) + uint64(sysmsg.Sighandler_blob_offset____export_restore_rt_end),
		ExecMapEnd:     uint64(stubSysmsgRules),
		SyscallRules:   uint64(stubSyscallRules),
		ROMapEnd:       uint64(stubROMapEnd),
	}
}

// renderStubFilter renders the precompiled stubfilter program with the given
// name.
func renderStubFilter(name string, vars precompiledseccomp.Values) []bpf.Instruction {
	program, ok := lookupStubFilter(name)
	if !ok {
		panic(fmt.Sprintf("precompiled seccomp program %q not found", name))
	}
	instrs, err := program.RenderInstructions(vars)
	if err != nil {
		panic(fmt.Sprintf("cannot render precompiled seccomp program %q: %v", name, err))
	}
	return instrs
}

func copySeccompRulesToStub(instrs []bpf.Instruction, stubAddr, size uintptr) {
	progLen := len(instrs) * int(unsafe.Sizeof(bpf.Instruction{}))
	progPtr := stubAddr + unsafe.Sizeof(linux.SockFprog{})

	if progLen+int(unsafe.Sizeof(linux.SockFprog{})) > int(size) {
		panic("not enough space for sysmsg seccomp rules")
	}

	targetSlice := unsafe.Slice((*bpf.Instruction)(unsafe.Pointer(progPtr)), len(instrs))

	copy(targetSlice, instrs)

	// stubSysmsgRules and progPtr are addresses from a stub mapping which
	// is mapped once and never moved, so it is safe to use unsafe.Pointer
	// this way for them.
	sockProg := (*linux.SockFprog)(unsafe.Pointer(stubAddr))
	sockProg.Len = uint16(len(instrs))
	sockProg.Filter = (*linux.BPFInstruction)(unsafe.Pointer(progPtr))
	// Make the seccomp rules stub read-only.
	if errno := hostsyscall.RawSyscallErrno(
		unix.SYS_MPROTECT,
		stubAddr,
		size,
		unix.PROT_READ); errno != 0 {
		panic("mprotect failed: " + errno.Error())
	}
}

type mapsRegion struct {
	start, end uintptr
}

// stubGlobal returns a pointer to the 64-bit global variable of the stub code
// at the given offset in sysmsg.SighandlerBlob, which has been copied to
// stubSysmsg (see stubInit).
func stubGlobal(stubSysmsg []byte, offset int) *uint64 {
	return (*uint64)(unsafe.Pointer(&stubSysmsg[offset]))
}

// parseMaps parses the /proc/self/maps file and returns regions where the stub
// region can be mapped.
func parseMaps(stubAreaStart, stubAreaEnd, minLen uintptr) ([]mapsRegion, error) {
	data, err := os.ReadFile("/proc/self/maps")
	if err != nil {
		return nil, err
	}

	regions := []mapsRegion{}
	rstart := stubAreaStart
	for _, line := range strings.Split(string(data), "\n") {
		if line == "" {
			continue
		}

		fields := strings.Fields(line)
		if len(fields) < 1 {
			continue
		}

		addrRange := strings.Split(fields[0], "-")
		if len(addrRange) != 2 {
			continue
		}

		start, err := strconv.ParseUint(addrRange[0], 16, 64)
		if err != nil {
			return nil, err
		}

		end, err := strconv.ParseUint(addrRange[1], 16, 64)
		if err != nil {
			return nil, err
		}

		if uintptr(end) < rstart {
			continue
		}
		if uintptr(start) > stubAreaEnd {
			break
		}
		if rstart+minLen < uintptr(start) {
			regions = append(regions, mapsRegion{
				start: uintptr(rstart),
				end:   uintptr(start),
			})
		}
		rstart = uintptr(end)
	}
	if rstart+minLen <= stubAreaEnd {
		regions = append(regions, mapsRegion{
			start: uintptr(rstart),
			end:   uintptr(stubAreaEnd),
		})
	}
	log.Debugf("Stub regions:")
	for _, r := range regions {
		log.Debugf("%16x-%016x", r.start, r.end)
	}

	return regions, nil
}

// alignStubStart returns the lowest address (>= start) such that all
// addresses in `[addr, addr+length]` have the same upper 32 bits.
//
// Precondition: `length` < 4 GiB.
func alignStubStart(start, length uintptr) uintptr {
	if start>>32 == (start+length)>>32 {
		return start
	}
	return (start + length) &^ 0xffffffff
}

// stubInit allocates and  initializes the stub memory region which includes:
//   - the stub code to do initial initialization of a stub process.
//   - the sysmsg signal handler code to notify sentry about new events such as
//     system calls, memory faults, etc.
//   - precompiled seccomp rules to trap application system calls.
//   - reserved space for stub-thread stack regions.
//
// Precondition: `archState` is initialized.
func stubInit() {
	// *--------stubStart-------------------*
	// |--------stubInitProcess-------------|
	// | stub code to init stub processes   |
	// |--------stubSysmsgStart-------------|
	// | sysmsg code                        |
	// |--------stubSysmsgRuleStart---------|
	// | precompiled sysmsg seccomp rules   |
	// |--------guard page------------------|
	// |--------random gap------------------|
	// |                                    |
	// |--------stubSysmsgStack-------------|
	// | Reserved space for per-thread      |
	// | sysmsg stacks.                     |
	// |----------stubContextQueue----------|
	// | Shared ringbuffer queue for stubs  |
	// | to select the next context.        |
	// |--------stubThreadContextRegion-----|
	// | Reserved space for thread contexts |
	// *------------------------------------*

	// Grab the existing stub.
	procStubBegin := addrOfInitStubProcess()
	procStubLen := int(safecopy.FindEndAddress(procStubBegin) - procStubBegin)
	procStubSlice := unsafe.Slice((*byte)(unsafe.Pointer(procStubBegin)), procStubLen)
	// Every region boundary is a host page boundary (hostpage_xplat.go).
	mapLen := hostPageRoundUp(uintptr(procStubLen))

	stubSysmsgStart = mapLen
	stubSysmsgLen := len(sysmsg.SighandlerBlob)
	mapLen = hostPageRoundUp(mapLen + uintptr(stubSysmsgLen))
	stubExecMapEnd := mapLen

	stubSysmsgRules = mapLen
	stubSysmsgRulesLen = hostPageRoundUp(hostarch.PageSize * 2)
	mapLen += stubSysmsgRulesLen
	stubSyscallRules = mapLen
	stubSyscallRulesLen = hostPageRoundUp(hostarch.PageSize)
	mapLen += stubSyscallRulesLen

	stubROMapEnd = mapLen
	// Add a guard page.
	mapLen += hostPageSize
	stubSysmsgStack = mapLen

	// Allocate maxGuestThreads plus ONE because each per-thread stack
	// has to be aligned to sysmsg.PerThreadMemSize.
	// Look at sysmsg/sighandler.c:sysmsg_addr() for more details.
	mapLen = hostPageRoundUp(mapLen + sysmsg.PerThreadMemSize*(uintptr(maxChildThreads+1)))

	// Allocate context queue region
	stubContextQueueRegion = mapLen
	stubContextQueueRegionLen = hostPageRoundUp(unsafe.Sizeof(contextQueue{}))
	mapLen += stubContextQueueRegionLen

	stubSpinningThreadQueueAddr = mapLen
	mapLen += hostPageRoundUp(sysmsg.SpinningQueueMemSize)

	// Allocate thread context region
	stubContextRegion = mapLen
	stubContextRegionLen = hostPageRoundUp(sysmsg.AllocatedSizeofThreadContextStruct * (maxGuestContexts + 1))
	mapLen = hostPageRoundUp(mapLen + stubContextRegionLen)

	// Try a few times to avoid cases when new mappings are created.
	for i := 0; i < 32; i++ {
		if i == 0 { // fast path
			// Randomize stubStart address.
			randomOffset := uintptr(rand.Uint64()) * hostarch.PageSize
			maxRandomOffset := maxRandomOffsetOfStubAddress - mapLen
			stubStart = hostPageRoundDown(maxStubUserAddress + randomOffset%maxRandomOffset)
		} else {
			regions, err := parseMaps(maxStubUserAddress, maximumUserAddress-mapLen+stubROMapEnd, stubROMapEnd)
			if err != nil {
				panic(fmt.Sprintf("failed to parse /proc/self/maps: %s", err))
			}
			n := len(regions)
			if n == 0 {
				panic("failed to map stub code")
			}
			r := regions[rand.Uint64()%uint64(n)]
			stubStart = hostPageRoundUp(r.start)
			if r.end > stubStart+stubROMapEnd {
				stubStart += hostPageRoundDown(uintptr(rand.Uint64()) * hostPageSize % (r.end - stubStart - stubROMapEnd))
			}
		}
		// The StubProcess seccomp program requires all addresses in
		// [stubStart, stubStart+stubROMapEnd] to have the same upper 32 bits.
		stubStart = alignStubStart(stubStart, stubROMapEnd)
		// Map the target address for the stub.
		addr, _ := hostsyscall.RawSyscall6(
			unix.SYS_MMAP,
			stubStart,
			stubROMapEnd,
			unix.PROT_WRITE|unix.PROT_READ,
			unix.MAP_PRIVATE|unix.MAP_ANONYMOUS|unix.MAP_FIXED_NOREPLACE,
			0 /* fd */, 0 /* offset */)
		if addr == stubStart {
			break
		}
		stubStart = uintptr(0)
	}

	if stubStart == 0 {
		// This will happen only if we exhaust the entire address
		// space, and it will take a long, long time.
		panic("failed to map stub")
	}
	// Randomize stubSysmsgStack address.
	var gap uintptr
	if stubStart+mapLen < maximumUserAddress {
		avail := maximumUserAddress - stubStart - mapLen
		gap = hostPageRoundDown(uintptr(rand.Uint64()) * hostPageSize % avail)
	}
	stubSysmsgStack += uintptr(gap)
	stubContextQueueRegion += uintptr(gap)
	stubSpinningThreadQueueAddr += uintptr(gap)
	stubContextRegion += uintptr(gap)

	// Copy the stub to the address.
	targetSlice := unsafe.Slice((*byte)(unsafe.Pointer(stubStart)), procStubLen)
	copy(targetSlice, procStubSlice)
	stubInitProcess = stubStart

	stubSysmsgStart += stubStart
	stubSysmsgStack += stubStart
	stubROMapEnd += stubStart
	stubExecMapEnd += stubStart
	stubContextQueueRegion += stubStart
	stubSpinningThreadQueueAddr += stubStart
	stubContextRegion += stubStart

	// Align stubSysmsgStack to the per-thread stack size.
	// Look at sysmsg/sighandler.c:sysmsg_addr() for more details.
	if offset := stubSysmsgStack % sysmsg.PerThreadMemSize; offset != 0 {
		stubSysmsgStack += sysmsg.PerThreadMemSize - offset
	}
	stubSysmsgRules += stubStart
	stubSyscallRules += stubStart
	targetSlice = unsafe.Slice((*byte)(unsafe.Pointer(stubSysmsgStart)), stubSysmsgLen)
	copy(targetSlice, sysmsg.SighandlerBlob)

	// Initialize stub globals
	*stubGlobal(targetSlice, sysmsg.Sighandler_blob_offset____export_deep_sleep_timeout) = deepSleepTimeout
	*stubGlobal(targetSlice, sysmsg.Sighandler_blob_offset____export_context_region) = uint64(stubContextRegion)
	*stubGlobal(targetSlice, sysmsg.Sighandler_blob_offset____export_stub_start) = uint64(stubStart)
	*(*sysmsg.ArchState)(unsafe.Pointer(&targetSlice[sysmsg.Sighandler_blob_offset____export_arch_state])) = archState
	initStubArchGlobals(targetSlice)
	*stubGlobal(targetSlice, sysmsg.Sighandler_blob_offset____export_context_queue_addr) = uint64(stubContextQueueRegion)
	*stubGlobal(targetSlice, sysmsg.Sighandler_blob_offset____export_spinning_queue_addr) = uint64(stubSpinningThreadQueueAddr)
	if disableSyscallPatching {
		*stubGlobal(targetSlice, sysmsg.Sighandler_blob_offset____export_disable_syscall_patching) = 1
	}

	prepareSeccompRules(stubSysmsgStart,
		stubSysmsgRules, stubSysmsgRulesLen,
		stubSyscallRules, stubSyscallRulesLen)

	// Make the stub executable.
	if errno := hostsyscall.RawSyscallErrno(
		unix.SYS_MPROTECT,
		stubStart,
		stubExecMapEnd-stubStart,
		unix.PROT_EXEC|unix.PROT_READ); errno != 0 {
		panic("mprotect failed: " + errno.Error())
	}
	if errno := hostsyscall.RawSyscallErrno(
		unix.SYS_MPROTECT,
		stubExecMapEnd,
		stubROMapEnd-stubExecMapEnd,
		unix.PROT_READ); errno != 0 {
		panic("mprotect failed: " + errno.Error())
	}
	if !msealTrapped() {
		if errno := hostsyscall.RawSyscallErrno(
			unix.SYS_MSEAL,
			stubStart,
			stubROMapEnd-stubStart,
			0); errno != 0 && errno != unix.ENOSYS && errno != unix.EPERM {
			panic("mseal failed: " + errno.Error())
		}
	}

	// Set the end.
	stubEnd = stubStart + mapLen + uintptr(gap)
	log.Debugf("stubStart %x stubSysmsgStart %x stubSysmsgStack %x, stubContextQueue %x, stubThreadContextRegion %x, mapLen %x", stubStart, stubSysmsgStart, stubSysmsgStack, stubContextQueueRegion, stubContextRegion, mapLen)
	log.Debugf("%s", archState.String())
}
