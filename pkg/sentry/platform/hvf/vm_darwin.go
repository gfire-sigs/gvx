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
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"unsafe"

	"z.gfire.dev/gvx/internal/xsys/unix"
	"z.gfire.dev/gvx/pkg/log"
	"z.gfire.dev/gvx/pkg/ring0/pagetables"
	"z.gfire.dev/gvx/pkg/sentry/platform/hvcommon"
)

const (
	hostPageMask     = hostPageSize - 1
	slabPagesPerHost = hostPageSize / pageSize4K

	// Guest physical layout. Slab blocks hold page tables, the vector page and
	// CommPages. Host blocks alias Sentry memory. Both ranges must fit in the
	// IPA size of the VM, which is 36 bits by default on Apple silicon.
	slabBaseIPA uint64 = 0x1_0000_0000
	hostBaseIPA uint64 = 0x2_0000_0000
)

type slabPage struct {
	page []byte
	ipa  uint64
}

// slabBlock is one 16KB anonymous host mapping that Stage-2 maps at ipa.
type slabBlock struct {
	mem []byte
	ipa uint64
}

// vmState owns one Hypervisor.framework VM from hv_vm_create to hv_vm_destroy.
type vmState struct {
	maxIPA uint64 // Exclusive upper bound of the guest physical address space.

	mu     sync.Mutex
	closed bool

	// Slab allocator for 4KB table pages.
	slabs       []slabBlock
	slabCur     []byte
	slabCurIPA  uint64
	slabUsed    int
	nextSlabIPA uint64
	freePages   []slabPage
	pagesInUse  int

	// Stage-2 regions of Sentry memory and private copies.
	stage2  stage2Backend
	regions *regionMap
	// epoch counts the uses of the VM. acquireVM starts a new one when it uses
	// an idle VM again. An address space runs only in its own epoch, because
	// its page tables name the guest physical memory of that epoch.
	epoch atomic.Uint64

	kernel kernelMap // Process-wide TTBR1 tables and vector page.
	pool   workerPool

	// featureIDs holds the ID registers of a vCPU with the default
	// configuration. newVMState sets it and no code changes it later.
	featureIDs hvcommon.IDRegisters

	// icGen increments whenever any AddressSpace maps executable pages in this
	// VM. icFlushed records the highest icGen for which IC IALLUIS + DSB ISH
	// has completed across the inner-shareable domain.
	icGen     atomic.Uint64
	icFlushed atomic.Uint64

	// counterState publishes the VM's calibrated guest CNTVCT_EL0 domain for
	// VDSO timekeeping. counterUpdateMu serializes calibration and drift updates.
	// counterCheckGen increments after each detected host-sleep shift so every
	// live worker checks its own vtimer_offset before entering EL0.
	counterState    atomic.Pointer[counterDomainState]
	counterUpdateMu sync.Mutex
	counterCheckGen atomic.Uint64
	// Test hooks for deterministic counter calibration and sleep-shift tests.
	machAbsFn     func() uint64
	hostCounterFn func() uint64
	calibWaitFn   func()

	// users counts address spaces that still use slab memory. The slab memory
	// stays mapped until the last user releases it, even after Close.
	users     int
	destroyed bool
}

var vmGlobal struct {
	sync.Mutex
	vm   *vmState
	refs int
	// deathErr is set when a previous VM could not be destroyed or emptied.
	deathErr error
	// idle is a VM without a Platform. A blocked thread owns one of its
	// vCPUs, so releaseVM could not destroy it. acquireVM uses it again.
	idle *vmState
}

// acquireVM returns the shared VM, creating it on first use.
func acquireVM() (*vmState, error) {
	vmGlobal.Lock()
	defer vmGlobal.Unlock()
	if vmGlobal.deathErr != nil {
		return nil, fmt.Errorf("hvf: previous VM could not be destroyed: %w", vmGlobal.deathErr)
	}
	if v := vmGlobal.idle; v != nil {
		v.reopen()
		vmGlobal.vm, vmGlobal.idle = v, nil
	}
	if vmGlobal.vm == nil {
		if err := createVMWithEntitlement(); err != nil {
			return nil, err
		}
		v, err := newVMState()
		if err != nil {
			return nil, errors.Join(err, hvVMDestroy())
		}
		vmGlobal.vm = v
	}
	vmGlobal.refs++
	return vmGlobal.vm, nil
}

// releaseVM drops one Platform reference and destroys the VM with the last.
// When another Platform keeps the shared VM open, releaseVM evicts idle
// unreferenced Stage-2 copies so closed sandboxes do not pin dead filesystems.
func releaseVM(v *vmState) error {
	vmGlobal.Lock()
	defer vmGlobal.Unlock()
	vmGlobal.refs--
	if vmGlobal.refs > 0 {
		v.regions.evictIdle()
		return nil
	}
	vmGlobal.vm = nil
	err := v.shutdown()
	if errors.Is(err, errThreadsKeepVCPUs) {
		log.Debugf("hvf: keep the VM for the next platform: %v", err)
		// After close, the caller can release its memory, as after
		// hv_vm_destroy. A VM that still maps memory must not run again.
		if err = v.regions.close(); err == nil {
			vmGlobal.idle = v
		}
	}
	if err != nil {
		vmGlobal.deathErr = err
		return err
	}
	return nil
}

func newVMState() (*vmState, error) {
	bits, err := hvDefaultIPABits()
	if err != nil {
		return nil, err
	}
	maxVCPUs, err := hvVMMaxVCPUs()
	if err != nil {
		return nil, err
	}
	ids, err := hvDefaultFeatureRegisters()
	if err != nil {
		return nil, err
	}
	v, err := newVMStateOn(hvBackend{}, bits, maxVCPUs)
	if err != nil {
		return nil, err
	}
	v.featureIDs = ids
	v.calibrateCounter()
	return v, nil
}

// newVMStateOn builds the VM state over a backend. Tests pass a backend that
// counts calls instead of calling the hypervisor.
func newVMStateOn(be stage2Backend, bits uint, maxVCPUs int) (*vmState, error) {
	v := &vmState{
		maxIPA:      1 << bits,
		nextSlabIPA: slabBaseIPA,
		stage2:      be,
	}
	if hostBaseIPA >= v.maxIPA {
		return nil, fmt.Errorf("hvf: guest physical address space of %d bits is too small", bits)
	}
	v.regions = newRegionMap(be, hostPageSize, hostBaseIPA, v.maxIPA)
	slots := min(maxVCPUs, kernelCommPages)
	if slots < 1 {
		return nil, fmt.Errorf("hvf: the VM allows %d vCPUs", maxVCPUs)
	}
	if err := v.initKernel(slots); err != nil {
		v.releaseSlabs()
		return nil, err
	}
	v.pool.init(v, slots)
	return v, nil
}

// shutdown stops every vCPU thread and destroys the VM. hv_vm_destroy removes
// every Stage-2 mapping, so no per-region unmap is needed. Address spaces that
// outlive the Platform keep their slab memory until they release it.
//
// shutdown returns errThreadsKeepVCPUs when a blocked thread owns a vCPU. No vCPU
// then enters the guest before reopen.
func (v *vmState) shutdown() error {
	v.mu.Lock()
	v.closed = true
	v.mu.Unlock()

	if err := v.pool.stop(); err != nil {
		return err
	}
	v.regions.markClosed()
	if err := hvVMDestroy(); err != nil {
		return err
	}
	v.regions.freeAfterDestroy()
	v.mu.Lock()
	v.destroyed = true
	if v.users == 0 {
		v.releaseSlabsLocked()
	}
	v.mu.Unlock()
	return nil
}

// reopen makes a VM usable again after shutdown returned errThreadsKeepVCPUs.
func (v *vmState) reopen() {
	v.mu.Lock()
	v.epoch.Add(1)
	v.regions = newRegionMap(v.stage2, hostPageSize, hostBaseIPA, v.maxIPA)
	v.mu.Unlock()
	// A Switch call that saw the old epoch published its table before. Its vCPU
	// still has the quit flag and returns soon.
	v.pool.awaitIdle()

	v.pool.restart()
	v.mu.Lock()
	v.closed = false
	v.mu.Unlock()
}

// kernelTables returns the read-only tree of the shared kernel mappings. Every
// user tree shares it.
func (v *vmState) kernelTables() *pagetables.PageTables {
	return v.kernel.pt
}

// retain registers an address space that uses slab memory. It returns the
// region map and the epoch of the address space.
func (v *vmState) retain() (*regionMap, uint64, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.closed {
		return nil, 0, errPlatformClosed
	}
	v.users++
	return v.regions, v.epoch.Load(), nil
}

// release unregisters an address space and frees the slab memory when the VM
// is already destroyed and no user remains.
func (v *vmState) release() {
	v.mu.Lock()
	defer v.mu.Unlock()
	v.users--
	if v.users == 0 && v.destroyed {
		v.releaseSlabsLocked()
	}
}

func (v *vmState) releaseSlabs() {
	v.mu.Lock()
	defer v.mu.Unlock()
	v.releaseSlabsLocked()
}

func (v *vmState) releaseSlabsLocked() {
	for _, s := range v.slabs {
		if err := unix.Munmap(s.mem); err != nil {
			panic(fmt.Sprintf("hvf: munmap slab: %v", err))
		}
	}
	v.slabs = nil
	v.slabCur = nil
	v.freePages = nil
}

// AllocPage implements pageAllocator.
func (v *vmState) AllocPage() ([]byte, uint64, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.closed {
		return nil, 0, errPlatformClosed
	}
	if n := len(v.freePages); n > 0 {
		p := v.freePages[n-1]
		v.freePages = v.freePages[:n-1]
		clear(p.page)
		v.pagesInUse++
		return p.page, p.ipa, nil
	}
	if v.slabCur == nil || v.slabUsed == slabPagesPerHost {
		if err := v.newSlabLocked(); err != nil {
			return nil, 0, err
		}
	}
	off := v.slabUsed * pageSize4K
	v.slabUsed++
	v.pagesInUse++
	return v.slabCur[off : off+pageSize4K : off+pageSize4K], v.slabCurIPA + uint64(off), nil
}

// newSlabLocked maps one more 16KB slab block into Stage-2.
func (v *vmState) newSlabLocked() error {
	if v.nextSlabIPA+hostPageSize > hostBaseIPA {
		return errors.New("hvf: slab guest physical range exhausted")
	}
	mem, err := unix.Mmap(-1, 0, hostPageSize, unix.PROT_READ|unix.PROT_WRITE, unix.MAP_ANON|unix.MAP_PRIVATE)
	if err != nil {
		return fmt.Errorf("hvf: allocate slab block: %w", err)
	}
	ipa := v.nextSlabIPA
	if err := v.stage2.mapHost(uintptr(unsafe.Pointer(unsafe.SliceData(mem))), ipa, hostPageSize, true); err != nil {
		return errors.Join(err, unix.Munmap(mem))
	}
	v.nextSlabIPA += hostPageSize
	v.slabs = append(v.slabs, slabBlock{mem: mem, ipa: ipa})
	v.slabCur = mem
	v.slabCurIPA = ipa
	v.slabUsed = 0
	return nil
}

// FreePage implements pageAllocator.
func (v *vmState) FreePage(page []byte, ipa uint64) {
	v.mu.Lock()
	defer v.mu.Unlock()
	v.pagesInUse--
	if v.destroyed {
		return
	}
	v.freePages = append(v.freePages, slabPage{page: page, ipa: ipa})
}

// slabStats reports slab usage for leak tests.
type slabStats struct {
	blocks     int // 16KB slab blocks ever mapped.
	pagesInUse int // 4KB pages handed out and not freed.
}

func (v *vmState) slabStats() slabStats {
	v.mu.Lock()
	defer v.mu.Unlock()
	return slabStats{blocks: len(v.slabs), pagesInUse: v.pagesInUse}
}

// icGenPtr returns the VM-wide executable-code generation counter.
func (v *vmState) icGenPtr() *atomic.Uint64 {
	return &v.icGen
}

// noteICFlushed records that an IC IALLUIS + DSB ISH covering gen completed.
func (v *vmState) noteICFlushed(gen uint64) {
	for {
		cur := v.icFlushed.Load()
		if gen <= cur {
			return
		}
		if v.icFlushed.CompareAndSwap(cur, gen) {
			return
		}
	}
}

// hvBackend is the stage2Backend of a real VM.
type hvBackend struct{}

func (hvBackend) mapHost(host uintptr, ipa uint64, size uintptr, writable bool) error {
	flags := uint64(hvMemoryRead | hvMemoryExec)
	if writable {
		flags |= hvMemoryWrite
	}
	return hvVMMap(host, ipa, size, flags)
}

func (hvBackend) unmapIPA(ipa uint64, size uintptr) error {
	return hvVMUnmap(ipa, size)
}

// refusedMemory reports the code that Hypervisor.framework returns for every
// MAP_SHARED mapping of a descriptor that was opened read-only. hv_vm_map
// returns HV_ERROR for RWX, RX and R requests alike (probe on macOS 26 and 27:
// anonymous memory, both kinds of mapping of a read-write descriptor, and a
// MAP_PRIVATE mapping of an O_RDONLY descriptor map). The EROFS layer images
// use MAP_PRIVATE for this reason. A missing entitlement returns the same code.
func (hvBackend) refusedMemory(err error) bool {
	code, ok := hvCode(err)
	return ok && code == hvErrGeneral
}

func (hvBackend) allocCopy(size uintptr) ([]byte, error) {
	return unix.Mmap(-1, 0, int(size), unix.PROT_READ|unix.PROT_WRITE, unix.MAP_ANON|unix.MAP_PRIVATE)
}

func (hvBackend) freeCopy(mem []byte) error {
	return unix.Munmap(mem)
}
