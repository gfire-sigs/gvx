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

//go:build linux && amd64 && !cgo

package kvm

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"runtime"
	"strconv"
	gosync "sync"
	"weak"

	"z.gfire.dev/gvx/internal/xsys/unix"
	"z.gfire.dev/gvx/pkg/fd"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/ring0/pagetables"
	"z.gfire.dev/gvx/pkg/seccomp"
	"z.gfire.dev/gvx/pkg/sentry/platform/kvm/mmapfilter"
	"z.gfire.dev/gvx/pkg/sighandling"
)

type kvmMmapMode uint8

const (
	kvmMmapFullMapped kvmMmapMode = iota
	kvmMmapDeferred
	kvmMmapSealed
	kvmMmapSealFailed
)

type deferredMmapEntry struct {
	mode    kvmMmapMode
	sealErr error
}

const deferredFaultBlockSize = uintptr(8 << 30)

var (
	deferredMmapMu      gosync.Mutex
	deferredMmapEntries = make(map[weak.Pointer[KVM]]*deferredMmapEntry)

	sigsysHandlerOnce gosync.Once
	sigsysHandlerErr  error
)

func lookupDeferredEntryLocked(k *KVM) *deferredMmapEntry {
	if k == nil {
		return nil
	}
	return deferredMmapEntries[weak.Make(k)]
}

// NewDeferredMmap opens KVM on linux/amd64 (!cgo) without mapping the entire
// address space or installing a SYS_MMAP seccomp trap yet. Startup VMAs map in
// 8 GiB blocks so pre-lockdown helpers execute without inheriting a trap.
// Call SealWithMmapTrap during host lockdown, or EnsureFullAddressSpaceMapped
// before running without lockdown. Direct kvm.New calls must not interleave in
// the same process while a deferred VM is active. If an earlier New call
// already widened faultBlockSize to 4 TiB, NewDeferredMmap delegates to New.
func NewDeferredMmap(deviceFile *fd.FD, config Config) (*KVM, error) {
	deferredMmapMu.Lock()
	defer deferredMmapMu.Unlock()

	// If an earlier direct New call widened faultBlockSize to 4 TiB, fall back
	// to full mapping so faultBlockSize stays immutable across every VM.
	if faultBlockSize != deferredFaultBlockSize {
		return New(deviceFile, config)
	}

	// Suppress upstream seccompMmapRules's immediate SIGSYS and seccomp filter
	// installation while keeping machinePool registration active for sealing.
	seccompMmapRulesOnce.Do(func() {})
	prevForce := forceMappingEntireAddressSpace
	forceMappingEntireAddressSpace = false
	defer func() { forceMappingEntireAddressSpace = prevForce }()

	k, err := New(deviceFile, config)
	if err != nil {
		return nil, err
	}
	wp := weak.Make(k)
	deferredMmapEntries[wp] = &deferredMmapEntry{mode: kvmMmapDeferred}
	runtime.AddCleanup(k, func(key weak.Pointer[KVM]) {
		deferredMmapMu.Lock()
		delete(deferredMmapEntries, key)
		deferredMmapMu.Unlock()
	}, wp)
	return k, nil
}

// NeedsDeferredMmapTrap reports whether k awaits SealWithMmapTrap or
// EnsureFullAddressSpaceMapped before guest execution.
func (k *KVM) NeedsDeferredMmapTrap() bool {
	if k == nil {
		return false
	}
	deferredMmapMu.Lock()
	defer deferredMmapMu.Unlock()
	entry := lookupDeferredEntryLocked(k)
	return entry != nil && entry.mode == kvmMmapDeferred
}

// SealError returns the terminal sealing error when SealWithMmapTrap installed
// the seccomp filter but failed to map pre-lockdown VMAs.
func (k *KVM) SealError() error {
	if k == nil {
		return nil
	}
	deferredMmapMu.Lock()
	defer deferredMmapMu.Unlock()
	entry := lookupDeferredEntryLocked(k)
	if entry == nil || entry.mode != kvmMmapSealFailed {
		return nil
	}
	return entry.sealErr
}

// EnsureFullAddressSpaceMapped maps every remaining non-MMIO physical region
// into k using the 8 GiB faultBlockSize when k is still deferred. It is a
// no-op when k is already sealed or fully mapped, and fails closed if a prior
// sealing attempt failed or faultBlockSize changed.
func (k *KVM) EnsureFullAddressSpaceMapped() error {
	if k == nil || k.machine == nil {
		return nil
	}
	deferredMmapMu.Lock()
	defer deferredMmapMu.Unlock()
	entry := lookupDeferredEntryLocked(k)
	if entry == nil {
		return nil
	}
	switch entry.mode {
	case kvmMmapSealFailed:
		return entry.sealErr
	case kvmMmapDeferred:
	default:
		return nil
	}
	if faultBlockSize != deferredFaultBlockSize {
		return fmt.Errorf("kvm: faultBlockSize changed from %#x to %#x while deferred VM is active", deferredFaultBlockSize, faultBlockSize)
	}
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	disableAsyncPreemption()
	defer enableAsyncPreemption()
	for _, r := range physicalRegions {
		if !r.mmio {
			k.machine.mapPhysical(r.physical, r.length)
		}
	}
	entry.mode = kvmMmapFullMapped
	return nil
}

// SealWithMmapTrap installs the SIGSYS handler and passes the mmap trap rule
// to installFilter for atomic seccomp installation. It then maps any VMAs
// created since NewDeferredMmap by reading the pre-opened /proc/self/maps
// descriptor mapsFD. When k is nil, already sealed, or fully mapped, it calls
// installFilter with an empty rule set.
func (k *KVM) SealWithMmapTrap(mapsFD int, installFilter func(seccomp.RuleSet) error) error {
	if k == nil || k.machine == nil {
		return installFilter(seccomp.RuleSet{})
	}
	deferredMmapMu.Lock()
	defer deferredMmapMu.Unlock()
	entry := lookupDeferredEntryLocked(k)
	if entry == nil {
		return installFilter(seccomp.RuleSet{})
	}
	switch entry.mode {
	case kvmMmapSealFailed:
		return entry.sealErr
	case kvmMmapDeferred:
	default:
		return installFilter(seccomp.RuleSet{})
	}
	if faultBlockSize != deferredFaultBlockSize {
		return fmt.Errorf("kvm: faultBlockSize changed from %#x to %#x before sealing", deferredFaultBlockSize, faultBlockSize)
	}
	if mapsFD < 0 {
		return errors.New("kvm: missing /proc/self/maps descriptor for deferred mmap sealing")
	}
	// Pre-validate /proc/self/maps before installing the irreversible seccomp
	// filter so deterministic read, parse, or W+X errors fail cleanly first.
	if _, err := k.machine.readAndValidateMappedRegions(mapsFD); err != nil {
		return fmt.Errorf("kvm: validate /proc/self/maps before sealing: %w", err)
	}

	sigsysHandlerOnce.Do(func() {
		sigsysHandlerErr = sighandling.ReplaceSignalHandler(unix.SIGSYS, addrOfSigsysHandler(), &savedSigsysHandler)
	})
	if sigsysHandlerErr != nil {
		return fmt.Errorf("kvm: replace SIGSYS handler: %w", sigsysHandlerErr)
	}

	trapRule := mmapfilter.Program(nil).RuleSets[0]
	if err := installFilter(trapRule); err != nil {
		return err
	}
	if err := k.machine.syncMappedRegionsFromFD(mapsFD); err != nil {
		// The seccomp filter is active on all threads, but pre-lockdown VMAs
		// did not finish mapping. Poison k so later callers fail closed.
		entry.mode = kvmMmapSealFailed
		entry.sealErr = fmt.Errorf("kvm: map pre-lockdown regions after sealing: %w", err)
		return entry.sealErr
	}
	entry.mode = kvmMmapSealed
	return nil
}

// MmapTrapCalls returns the number of trapped host mmap calls that
// seccompMmapHandler intercepted in this process.
func MmapTrapCalls() uint64 {
	return mmapCallCounter.Value()
}

type physicalSpan struct {
	virtual  uintptr
	physical uintptr
	length   uintptr
}

type validatedRegion struct {
	accessType hostarch.AccessType
	spans      []physicalSpan
}

// physicalIntersections returns every sub-range of vr that overlaps a non-MMIO
// entry in regions. Intersecting across all regions avoids skipping the valid
// tail of a VMA that the kernel merged with an adjacent excluded PROT_NONE hole.
func physicalIntersections(vr region, regions []physicalRegion) []physicalSpan {
	if vr.length == 0 {
		return nil
	}
	vrStart := vr.virtual
	vrEnd := vr.virtual + vr.length
	if vrEnd < vrStart {
		vrEnd = ^uintptr(0)
	}
	var out []physicalSpan
	for _, pr := range regions {
		if pr.mmio || pr.length == 0 {
			continue
		}
		prStart := pr.virtual
		prEnd := pr.virtual + pr.length
		lo := max(vrStart, prStart)
		hi := min(vrEnd, prEnd)
		if lo < hi {
			out = append(out, physicalSpan{
				virtual:  lo,
				physical: pr.physical + (lo - prStart),
				length:   hi - lo,
			})
		}
	}
	return out
}

func parseVirtualRegions(data []byte) ([]virtualRegion, error) {
	var regions []virtualRegion
	for len(data) > 0 {
		var line []byte
		if idx := bytes.IndexByte(data, '\n'); idx >= 0 {
			line = data[:idx+1]
			data = data[idx+1:]
		} else {
			line = data
			data = nil
		}
		if len(line) == 0 {
			continue
		}
		m := mapsLine.FindSubmatch(line)
		if m == nil {
			return nil, fmt.Errorf("badly formed /proc/self/maps line: %q", string(line))
		}
		start, err := strconv.ParseUint(string(m[1]), 16, 64)
		if err != nil {
			return nil, fmt.Errorf("bad start address in %q: %w", string(line), err)
		}
		end, err := strconv.ParseUint(string(m[2]), 16, 64)
		if err != nil {
			return nil, fmt.Errorf("bad end address in %q: %w", string(line), err)
		}
		if end < start {
			return nil, fmt.Errorf("inverted range in %q", string(line))
		}
		offset, err := strconv.ParseUint(string(m[4]), 16, 64)
		if err != nil {
			return nil, fmt.Errorf("bad offset in %q: %w", string(line), err)
		}
		regions = append(regions, virtualRegion{
			region: region{
				virtual: uintptr(start),
				length:  uintptr(end - start),
			},
			accessType: hostarch.AccessType{
				Read:    m[3][0] == 'r',
				Write:   m[3][1] == 'w',
				Execute: m[3][2] == 'x',
			},
			shared:   m[3][3] == 's',
			offset:   uintptr(offset),
			filename: string(m[5]),
		})
	}
	return regions, nil
}

func readAllFromProcMapsFD(mapsFD int) ([]byte, error) {
	if _, err := unix.Seek(mapsFD, 0, io.SeekStart); err != nil {
		return nil, err
	}
	var out []byte
	buf := make([]byte, 32*1024)
	for {
		n, err := unix.Read(mapsFD, buf)
		if n > 0 {
			out = append(out, buf[:n]...)
		}
		if err == unix.EINTR {
			continue
		}
		if err != nil {
			return nil, err
		}
		if n == 0 {
			return out, nil
		}
	}
}

func (m *machine) readAndValidateMappedRegions(mapsFD int) ([]validatedRegion, error) {
	raw, err := readAllFromProcMapsFD(mapsFD)
	if err != nil {
		return nil, err
	}
	vregions, err := parseVirtualRegions(raw)
	if err != nil {
		return nil, err
	}

	out := make([]validatedRegion, 0, len(vregions))
	for _, vr := range vregions {
		if excludeVirtualRegion(vr) || vr.filename == "[vsyscall]" {
			continue
		}
		// Keep the patched shadow [vdso] installed during newMachine intact.
		if vr.filename == "[vdso]" && len(m.shadowVDSO) > 0 {
			continue
		}
		if vr.filename == "[stack]" && vr.virtual >= 1<<20 {
			vr.virtual -= 1 << 20
			vr.length += 1 << 20
		}
		vrSpans := physicalIntersections(vr.region, physicalRegions)
		if len(vrSpans) == 0 {
			continue
		}
		if vr.accessType.Execute && vr.accessType.Write {
			return nil, fmt.Errorf("executable mapping cannot be writable: [%x,%x) %s", vr.virtual, vr.virtual+vr.length, vr.filename)
		}
		out = append(out, validatedRegion{
			accessType: vr.accessType,
			spans:      vrSpans,
		})
	}
	return out, nil
}

func (m *machine) syncMappedRegionsFromFD(mapsFD int) error {
	validated, err := m.readAndValidateMappedRegions(mapsFD)
	if err != nil {
		return err
	}

	var spans []physicalSpan
	for _, vr := range validated {
		if vr.accessType.Execute {
			for _, sp := range vr.spans {
				m.kernel.PageTables.Map(
					hostarch.Addr(sp.virtual),
					sp.length,
					pagetables.MapOpts{AccessType: vr.accessType},
					sp.physical)
			}
		}
		spans = append(spans, vr.spans...)
	}

	// Lock the OS thread and disable async preemption only around pure nosplit
	// mapPhysical calls so SIGURG stays balanced and no mmap reenters slot locks.
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	disableAsyncPreemption()
	defer enableAsyncPreemption()
	for _, sp := range spans {
		m.mapPhysical(sp.physical, sp.length)
	}
	return nil
}
