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

package whpx

import (
	"errors"
	"fmt"
	"runtime"
	"strings"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

var (
	modWinHvPlatform = windows.NewLazySystemDLL("WinHvPlatform.dll")

	procGetCapability            = modWinHvPlatform.NewProc("WHvGetCapability")
	procCreatePartition          = modWinHvPlatform.NewProc("WHvCreatePartition")
	procSetupPartition           = modWinHvPlatform.NewProc("WHvSetupPartition")
	procDeletePartition          = modWinHvPlatform.NewProc("WHvDeletePartition")
	procGetPartitionProperty     = modWinHvPlatform.NewProc("WHvGetPartitionProperty")
	procSetPartitionProperty     = modWinHvPlatform.NewProc("WHvSetPartitionProperty")
	procMapGpaRange              = modWinHvPlatform.NewProc("WHvMapGpaRange")
	procUnmapGpaRange            = modWinHvPlatform.NewProc("WHvUnmapGpaRange")
	procCreateVirtualProcessor   = modWinHvPlatform.NewProc("WHvCreateVirtualProcessor")
	procDeleteVirtualProcessor   = modWinHvPlatform.NewProc("WHvDeleteVirtualProcessor")
	procRunVirtualProcessor      = modWinHvPlatform.NewProc("WHvRunVirtualProcessor")
	procCancelRunVP              = modWinHvPlatform.NewProc("WHvCancelRunVirtualProcessor")
	procGetVPCounters            = modWinHvPlatform.NewProc("WHvGetVirtualProcessorCounters")
	procFlushProcessWriteBuffers = windows.NewLazySystemDLL("kernel32.dll").NewProc("FlushProcessWriteBuffers")
	procGetVPRegisters           = modWinHvPlatform.NewProc("WHvGetVirtualProcessorRegisters")
	procSetVPRegisters           = modWinHvPlatform.NewProc("WHvSetVirtualProcessorRegisters")

	// The state calls replace the XSAVE calls on newer builds. Windows 10
	// version 1809 and later export the XSAVE calls.
	procGetVPState      = modWinHvPlatform.NewProc("WHvGetVirtualProcessorState")
	procSetVPState      = modWinHvPlatform.NewProc("WHvSetVirtualProcessorState")
	procGetVPXsaveState = modWinHvPlatform.NewProc("WHvGetVirtualProcessorXsaveState")
	procSetVPXsaveState = modWinHvPlatform.NewProc("WHvSetVirtualProcessorXsaveState")
)

// hresultError is a failed WinHvPlatform call.
type hresultError struct {
	op string
	hr uint32
}

func (e *hresultError) Error() string {
	return fmt.Sprintf("%s failed with HRESULT %#08x", e.op, e.hr)
}

// call invokes a WinHvPlatform function that returns an HRESULT. The
// directive keeps the objects alive that callers pass as converted pointers.
//
//go:uintptrescapes
func call(proc *windows.LazyProc, op string, args ...uintptr) error {
	if err := proc.Find(); err != nil {
		return fmt.Errorf("%s: %w", op, err)
	}
	hr, _, _ := proc.Call(args...)
	if hresultFailed(hr) {
		return &hresultError{op: op, hr: uint32(hr)}
	}
	return nil
}

// ptrFromUintptr converts an address that Windows returned into a pointer.
// The memory is outside the Go heap, so the conversion is safe.
func ptrFromUintptr(addr uintptr) unsafe.Pointer {
	return *(*unsafe.Pointer)(unsafe.Pointer(&addr))
}

// whvRegInternalActivityState is WHvRegisterInternalActivityState. The stub
// writes zero to it after every HLT exit, so that the processor leaves the
// halted state.
const whvRegInternalActivityState = 0x80000005

// hvStatusAccessDenied is HV_STATUS_ACCESS_DENIED as WinHvPlatform returns it.
const hvStatusAccessDenied = 0xc0350006

// winBackend implements backend with WinHvPlatform.dll.
type winBackend struct {
	partition uintptr

	// Pre-resolved WinHvPlatform.dll and kernel32.dll entry points for the
	// hot Switch path so every call avoids LazyProc.Find overhead.
	runAddr     uintptr
	cancelAddr  uintptr
	getRegsAddr uintptr
	setRegsAddr uintptr
	flushAddr   uintptr

	// activityDenied is set after the hypervisor refused a write to
	// WHvRegisterInternalActivityState. A hosted Windows runner (nested
	// virtualization) refuses it, and then WHP resumes the processor after an
	// HLT intercept without the write. The backend omits the register from every
	// later call.
	activityDenied atomic.Bool
}

func isAccessDenied(err error) bool {
	var he *hresultError
	return errors.As(err, &he) && he.hr == hvStatusAccessDenied
}

// newBackend loads WinHvPlatform.dll and resolves hot-path entry points.
func newBackend() (backend, error) {
	if err := modWinHvPlatform.Load(); err != nil {
		return nil, fmt.Errorf("%w: load WinHvPlatform.dll: %v", ErrUnsupported, err)
	}
	b := &winBackend{}
	if err := procRunVirtualProcessor.Find(); err == nil {
		b.runAddr = procRunVirtualProcessor.Addr()
	}
	if err := procCancelRunVP.Find(); err == nil {
		b.cancelAddr = procCancelRunVP.Addr()
	}
	if err := procGetVPRegisters.Find(); err == nil {
		b.getRegsAddr = procGetVPRegisters.Addr()
	}
	if err := procSetVPRegisters.Find(); err == nil {
		b.setRegsAddr = procSetVPRegisters.Addr()
	}
	if err := procFlushProcessWriteBuffers.Find(); err == nil {
		b.flushAddr = procFlushProcessWriteBuffers.Addr()
	}
	return b, nil
}

// getCapability reads a capability into buf.
func getCapability(code uint32, buf unsafe.Pointer, size uint32) error {
	var written uint32
	return call(procGetCapability, "WHvGetCapability",
		uintptr(code), uintptr(buf), uintptr(size), uintptr(unsafe.Pointer(&written)))
}

func (b *winBackend) features() (hostFeatures, error) {
	var f hostFeatures
	var present uint32
	if err := getCapability(capCodeHypervisorPresent, unsafe.Pointer(&present), 4); err != nil {
		return f, err
	}
	f.hypervisorPresent = present != 0
	if !f.hypervisorPresent {
		return f, nil
	}
	var feats uint64
	if err := getCapability(capCodeFeatures, unsafe.Pointer(&feats), 8); err != nil {
		return f, err
	}
	f.arm64Support = feats&featArm64Support != 0
	var paBits uint32
	if err := getCapability(capCodePhysicalAddressWidth, unsafe.Pointer(&paBits), 4); err == nil {
		f.physicalAddressBits = paBits
	}
	if runtime.GOARCH == "arm64" {
		build, ubr, err := windowsVersion()
		if err != nil {
			return f, err
		}
		f.windowsBuild, f.windowsUBR = build, ubr
		return f, nil
	}
	if err := getCapability(capCodeXsaveFeatures, unsafe.Pointer(&f.xsaveFeatures), 8); err != nil {
		return f, err
	}
	var procFeats uint64
	if err := getCapability(capCodeProcessorFeatures, unsafe.Pointer(&procFeats), 8); err == nil {
		f.fsgsbaseSupport = procFeats&procFeatRdWrFsGs != 0
	}
	return f, nil
}

// windowsVersion returns the build number and the update build revision.
func windowsVersion() (build, ubr uint32, err error) {
	build = windows.RtlGetVersion().BuildNumber
	key, err := registry.OpenKey(registry.LOCAL_MACHINE, `SOFTWARE\Microsoft\Windows NT\CurrentVersion`, registry.QUERY_VALUE)
	if err != nil {
		return 0, 0, fmt.Errorf("open CurrentVersion registry key: %w", err)
	}
	defer key.Close()
	v, _, err := key.GetIntegerValue("UBR")
	if err != nil {
		return 0, 0, fmt.Errorf("read UBR: %w", err)
	}
	return build, uint32(v), nil
}

func (b *winBackend) createPartition(cfg partitionConfig) (info partitionInfo, err error) {
	var h uintptr
	if err := call(procCreatePartition, "WHvCreatePartition", uintptr(unsafe.Pointer(&h))); err != nil {
		return info, err
	}
	b.partition = h
	defer func() {
		if err != nil {
			err = errors.Join(err, b.closePartition())
		}
	}()
	vpCount := cfg.vpCount
	if err := call(procSetPartitionProperty, "WHvSetPartitionProperty(ProcessorCount)",
		h, uintptr(propCodeProcessorCount), uintptr(unsafe.Pointer(&vpCount)), 4); err != nil {
		return info, err
	}
	if runtime.GOARCH == "amd64" {
		if err := setVectorProperties(h, cfg); err != nil {
			return info, err
		}
	}
	if runtime.GOARCH == "arm64" {
		if cfg.physicalAddressBits > minGPABits {
			paWidth := cfg.physicalAddressBits
			if err := call(procSetPartitionProperty, "WHvSetPartitionProperty(PhysicalAddressWidth)",
				h, uintptr(propCodePhysicalAddressWidth), uintptr(unsafe.Pointer(&paWidth)), 4); err == nil {
				info.physicalAddressBits = paWidth
			} else {
				info.physicalAddressBits = minGPABits
			}
		} else {
			info.physicalAddressBits = minGPABits
		}
		var lpiBits uint32
		if err := getCapability(capCodeGicLpiIntIdBits, unsafe.Pointer(&lpiBits), 4); err != nil {
			return info, err
		}
		ic := a64ICParameters{
			EmulationMode: 1,
			Distributor:   a64GicDistributor,
			Translator:    a64GicTranslator,
			LPIBits:       lpiBits,
			TimerPPI:      27,
			PMUPPI:        23,
		}
		if err := call(procSetPartitionProperty, "WHvSetPartitionProperty(Arm64IcParameters)",
			h, uintptr(propCodeArm64IcParameters), uintptr(unsafe.Pointer(&ic)), unsafe.Sizeof(ic)); err != nil {
			return info, err
		}
	} else {
		info.physicalAddressBits = cfg.physicalAddressBits
	}
	if err := call(procSetupPartition, "WHvSetupPartition", h); err != nil {
		return info, err
	}
	info.vpCount = vpCount
	if runtime.GOARCH == "amd64" {
		var written uint32
		if err := call(procGetPartitionProperty, "WHvGetPartitionProperty(ProcessorXsaveFeatures)",
			h, uintptr(propCodeXsaveFeatures), uintptr(unsafe.Pointer(&info.xsaveFeatures)), 8, uintptr(unsafe.Pointer(&written))); err != nil {
			return info, err
		}
	}
	return info, nil
}

// setVectorProperties sets the CPUID features of the vector state. The
// properties accept writes only before WHvSetupPartition.
func setVectorProperties(h uintptr, cfg partitionConfig) error {
	xs := cfg.xsaveFeatures
	if err := call(procSetPartitionProperty, "WHvSetPartitionProperty(ProcessorXsaveFeatures)",
		h, uintptr(propCodeXsaveFeatures), uintptr(unsafe.Pointer(&xs)), 8); err != nil {
		return err
	}
	if cfg.clearProcFeatures == 0 {
		return nil
	}
	var pf uint64
	if err := getCapability(capCodeProcessorFeatures, unsafe.Pointer(&pf), 8); err != nil {
		return err
	}
	if pf&cfg.clearProcFeatures == 0 {
		return nil
	}
	pf &^= cfg.clearProcFeatures
	return call(procSetPartitionProperty, "WHvSetPartitionProperty(ProcessorFeatures)",
		h, uintptr(propCodeProcessorFeatures), uintptr(unsafe.Pointer(&pf)), 8)
}

func (b *winBackend) closePartition() error {
	if b.partition == 0 {
		return nil
	}
	h := b.partition
	b.partition = 0
	return call(procDeletePartition, "WHvDeletePartition", h)
}

func (b *winBackend) allocHost(size uintptr) ([]byte, error) {
	addr, err := windows.VirtualAlloc(0, size, windows.MEM_COMMIT|windows.MEM_RESERVE, windows.PAGE_READWRITE)
	if err != nil {
		return nil, fmt.Errorf("VirtualAlloc(%d): %w", size, err)
	}
	return unsafe.Slice((*byte)(ptrFromUintptr(addr)), int(size)), nil
}

func (b *winBackend) freeHost(mem []byte) error {
	if len(mem) == 0 {
		return nil
	}
	if err := windows.VirtualFree(uintptr(unsafe.Pointer(&mem[0])), 0, windows.MEM_RELEASE); err != nil {
		return fmt.Errorf("VirtualFree: %w", err)
	}
	return nil
}

func (b *winBackend) mapGPA(host uintptr, gpa, size uint64, flags uint32) error {
	return call(procMapGpaRange, "WHvMapGpaRange",
		b.partition, host, uintptr(gpa), uintptr(size), uintptr(flags))
}

func (b *winBackend) unmapGPA(gpa, size uint64) error {
	return call(procUnmapGpaRange, "WHvUnmapGpaRange", b.partition, uintptr(gpa), uintptr(size))
}

func (b *winBackend) createVP(index uint32) error {
	return call(procCreateVirtualProcessor, "WHvCreateVirtualProcessor", b.partition, uintptr(index), 0)
}

func (b *winBackend) deleteVP(index uint32) error {
	return call(procDeleteVirtualProcessor, "WHvDeleteVirtualProcessor", b.partition, uintptr(index))
}

func (b *winBackend) run(index uint32, exit []byte) error {
	size := exitCtxSizeX64
	if runtime.GOARCH == "arm64" {
		size = exitCtxSizeA64
	}
	if b.runAddr != 0 {
		hr, _, _ := syscall.SyscallN(b.runAddr, b.partition, uintptr(index), uintptr(unsafe.Pointer(&exit[0])), uintptr(size))
		runtime.KeepAlive(exit)
		if hresultFailed(hr) {
			return &hresultError{op: "WHvRunVirtualProcessor", hr: uint32(hr)}
		}
		return nil
	}
	return call(procRunVirtualProcessor, "WHvRunVirtualProcessor",
		b.partition, uintptr(index), uintptr(unsafe.Pointer(&exit[0])), uintptr(size))
}

func (b *winBackend) runtime(index uint32) (time.Duration, error) {
	// WHV_PROCESSOR_RUNTIME_COUNTERS holds the total time and the time in the
	// hypervisor, in units of 100 ns.
	var counters [2]uint64
	var written uint32
	if err := call(procGetVPCounters, "WHvGetVirtualProcessorCounters",
		b.partition, uintptr(index), counterSetRuntime, uintptr(unsafe.Pointer(&counters)),
		unsafe.Sizeof(counters), uintptr(unsafe.Pointer(&written))); err != nil {
		return 0, err
	}
	return time.Duration(counters[0]) * 100, nil
}

func (b *winBackend) cancel(index uint32) error {
	if b.cancelAddr != 0 {
		hr, _, _ := syscall.SyscallN(b.cancelAddr, b.partition, uintptr(index), 0)
		if hresultFailed(hr) {
			return &hresultError{op: "WHvCancelRunVirtualProcessor", hr: uint32(hr)}
		}
		return nil
	}
	return call(procCancelRunVP, "WHvCancelRunVirtualProcessor", b.partition, uintptr(index), 0)
}

func (b *winBackend) flushProcessWriteBuffers() {
	if b.flushAddr != 0 {
		syscall.SyscallN(b.flushAddr)
		return
	}
	procFlushProcessWriteBuffers.Call()
}

func (b *winBackend) getRegs(index uint32, rb *regBatch) error {
	names, vals := rb.view()
	if len(names) == 0 {
		return nil
	}
	if b.getRegsAddr != 0 {
		hr, _, _ := syscall.SyscallN(b.getRegsAddr,
			b.partition, uintptr(index), uintptr(unsafe.Pointer(&names[0])), uintptr(len(names)), uintptr(unsafe.Pointer(&vals[0])))
		runtime.KeepAlive(rb)
		if hresultFailed(hr) {
			return &hresultError{op: "WHvGetVirtualProcessorRegisters", hr: uint32(hr)}
		}
		return nil
	}
	return call(procGetVPRegisters, "WHvGetVirtualProcessorRegisters",
		b.partition, uintptr(index), uintptr(unsafe.Pointer(&names[0])), uintptr(len(names)), uintptr(unsafe.Pointer(&vals[0])))
}

func (b *winBackend) getXsave(index uint32, buf []byte) (int, error) {
	var written uint32
	var p uintptr
	if len(buf) > 0 {
		p = uintptr(unsafe.Pointer(&buf[0]))
	}
	var err error
	if procGetVPState.Find() == nil {
		err = call(procGetVPState, "WHvGetVirtualProcessorState(XsaveState)",
			b.partition, uintptr(index), uintptr(vpStateTypeXsave), p, uintptr(len(buf)), uintptr(unsafe.Pointer(&written)))
	} else {
		err = call(procGetVPXsaveState, "WHvGetVirtualProcessorXsaveState",
			b.partition, uintptr(index), p, uintptr(len(buf)), uintptr(unsafe.Pointer(&written)))
	}
	var he *hresultError
	if errors.As(err, &he) && he.hr == hrInsufficientBuffer {
		return int(written), fmt.Errorf("%w: %d bytes needed", errXsaveBufferSmall, written)
	}
	return int(written), err
}

func (b *winBackend) setXsave(index uint32, buf []byte) error {
	if procSetVPState.Find() == nil {
		return call(procSetVPState, "WHvSetVirtualProcessorState(XsaveState)",
			b.partition, uintptr(index), uintptr(vpStateTypeXsave), uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)))
	}
	return call(procSetVPXsaveState, "WHvSetVirtualProcessorXsaveState",
		b.partition, uintptr(index), uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)))
}

func (b *winBackend) setRegsCall(index uint32, names []uint32, vals []byte, rb *regBatch) error {
	if b.setRegsAddr != 0 {
		hr, _, _ := syscall.SyscallN(b.setRegsAddr,
			b.partition, uintptr(index), uintptr(unsafe.Pointer(&names[0])), uintptr(len(names)), uintptr(unsafe.Pointer(&vals[0])))
		runtime.KeepAlive(rb)
		if hresultFailed(hr) {
			return &hresultError{op: "WHvSetVirtualProcessorRegisters", hr: uint32(hr)}
		}
		return nil
	}
	return call(procSetVPRegisters, "WHvSetVirtualProcessorRegisters",
		b.partition, uintptr(index), uintptr(unsafe.Pointer(&names[0])), uintptr(len(names)), uintptr(unsafe.Pointer(&vals[0])))
}

func (b *winBackend) setRegs(index uint32, rb *regBatch) error {
	if b.activityDenied.Load() {
		rb.remove(whvRegInternalActivityState)
	}
	names, vals := rb.view()
	if len(names) == 0 {
		return nil
	}
	err := b.setRegsCall(index, names, vals, rb)
	if err != nil && isAccessDenied(err) && rb.remove(whvRegInternalActivityState) {
		b.activityDenied.Store(true)
		names, vals = rb.view()
		if len(names) == 0 {
			return nil
		}
		err = b.setRegsCall(index, names, vals, rb)
	}
	if err == nil || len(names) == 1 {
		return err
	}
	// The batch call reports one status for all registers. Setting them one by
	// one names every register that the hypervisor refuses. The processor is
	// already in an unknown state, so the extra calls cost nothing.
	var refused []string
	for i := range names {
		if one := b.setRegsCall(index, names[i:i+1], vals[i*regValueSize:(i+1)*regValueSize], rb); one != nil {
			refused = append(refused, fmt.Sprintf("%#x", names[i]))
		}
	}
	if len(refused) > 0 {
		return fmt.Errorf("%w (registers refused one by one: %s)", err, strings.Join(refused, " "))
	}
	return err
}
