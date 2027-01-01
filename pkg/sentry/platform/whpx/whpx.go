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

// Package whpx implements a platform on the Windows Hypervisor Platform
// (WinHvPlatform.dll) for windows/amd64 and windows/arm64.
//
// The partition runs only application code. Each virtual processor starts in
// long mode on amd64 and at EL1 on arm64, with a small stub that this package
// generates (stubgen_x86.go and stubgen_a64.go). A system call or a fault
// enters the stub. The stub spills the registers into a per-processor
// CommPage and writes the exit reason. HLT on amd64 or an unbacked GPA read
// on arm64 returns to the host. The Sentry reads the CommPage, runs the system call and
// resumes the stub. Register calls to the hypervisor are rare. They happen at
// bring-up and on the cold path: floating-point state, clone, signal delivery
// and interrupts that stop the processor in user mode.
//
// The SPEC names bluepill_amd64.s and bluepill_arm64.s for this stub. The
// stub is guest code that runs inside the partition, so the package builds
// its bytes in Go and tests them by decoding. The stub has no host-side assembly.
//
// Each address space owns its own guest page tables, built with
// pkg/ring0/pagetables. All address spaces share the kernel region: stub
// code, descriptor tables, and the CommPages. Guest memory comes from the
// host ranges that MapFile receives. The partition maps persistent
// pgalloc.MemoryFile chunks once in Stage-2 GPA space, and reference-counted
// regions unmap transient files after their guest translations clear. An
// address space reaches only the pages that its own page tables name.
package whpx

import (
	"errors"
	"fmt"
	"runtime"
	"slices"
	"sync"
	"sync/atomic"

	pkgcontext "z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/ring0/pagetables"
	"z.gfire.dev/gvx/pkg/sentry/arch"
	"z.gfire.dev/gvx/pkg/sentry/platform"
)

// PlatformName is the registration key for the Windows Hypervisor Platform
// backend.
const PlatformName = "whpx"

// Options configures a Platform.
type Options struct {
	// ThreadInit runs on every Context.Switch after the goroutine locks its
	// OS thread. The caller uses it to bind a restricted token to the thread
	// that runs guest code. It runs once per Switch, so it must be cheap and
	// idempotent. A nil ThreadInit does nothing.
	ThreadInit func() error

	// processors overrides the processor count that the partition gets. Tests
	// set it so that they do not depend on the CPU count of the host.
	processors int

	// xsaveLayout and fpLimit override the XSAVE layout of the host CPU and
	// the size of the Sentry floating-point image on amd64. Tests set them so
	// that they do not depend on the CPU of the host.
	xsaveLayout *xsaveLayout
	fpLimit     int

	// skipHaltProbe disables the startup HLT auto-advance probe in fake-backend
	// tests that do not script onRun before newPlatform returns.
	skipHaltProbe bool

	// skipCounterCalib disables startup guest counter calibration in
	// fake-backend tests that do not emulate advancing TSC/CNTVCT registers.
	skipCounterCalib bool

	// hostCounter and counterCalibWait override the host counter reader and
	// calibration wait in unit tests.
	hostCounter      func() uint64
	counterCalibWait func()
}

// errClosed reports a Switch or an address space operation on a closed
// platform.
var errClosed = errors.New("whpx: platform is closed")

// Platform implements platform.Platform on the Windows Hypervisor Platform.
type Platform struct {
	platform.NoCPUPreemptionDetection
	platform.NoCPUNumbers

	be      backend
	opts    Options
	arm64   bool
	vpCount int
	info    partitionInfo

	// busyLimit is the result of busyShare.
	busyLimit int

	// fsgsbase reports that amd64 guests run with CR4.FSGSBASE enabled so the
	// stubs save and restore user FS_BASE and GS_BASE without hypervisor calls.
	fsgsbase bool

	// haltAutoResume reports that the startup HLT; HLT probe confirmed WHP
	// resumes past HLT without WHvSetVirtualProcessorRegisters on RIP or
	// InternalActivityState. haltExitAtInsn records whether WHP reports
	// VpContext.Rip at HLT rather than HLT+1 on halt exits.
	haltAutoResume bool
	haltExitAtInsn bool

	// vec is the vector state of amd64 guests.
	vec guestVector

	// fpSize is the size of the floating-point image that a Context saves
	// when another Context takes its processor.
	fpSize int

	gpaBits uint32
	gpaEnd  uint64
	gpa     *gpaAllocator
	mem     *memoryMap
	pool    *ptPool
	kernel  *kernelRegion

	// nextASID numbers address spaces. A virtual processor compares the
	// number, not a pointer, to find out whether the last address space it
	// ran is the current one.
	nextASID atomic.Uint64

	// icGen counts executable Stage-1 mappings across the partition on arm64.
	// icFlushed records the highest icGen already broadcast by IC IALLUIS.
	icGen     atomic.Uint64
	icFlushed atomic.Uint64

	// counterState publishes the per-partition guest counter domain
	// (guest_counter - host_counter) for VDSO calibration. counterUpdateMu
	// serializes startup calibration and 1 Hz drift updates; counterCheckDue
	// triggers a one-shot drift check on the next stub exit or user-mode cancel
	// when all VPs were busy during CheckCounterDrift.
	counterState    atomic.Pointer[counterDomainState]
	counterUpdateMu sync.Mutex
	counterCheckDue atomic.Bool

	// mu guards the fields below and the busy flag of every vcpu. cond wakes
	// Close when creating or busy clears. Goroutines blocked in acquireForAS
	// wait in queue for a processor, or in busyQueue for the share of the busy
	// threads. waiters is the length of both. busyTurn reports that the next
	// processor goes to busyQueue when both have waiters. busyRunning counts the
	// processors that busy threads hold.
	mu          sync.Mutex
	cond        *sync.Cond
	vps         []*vcpu
	freeIdx     []uint32
	creating    bool
	closed      bool
	queue       waitQueue
	busyQueue   waitQueue
	busyTurn    bool
	waiters     int
	busyRunning int

	// closing mirrors closed for readers that hold no lock.
	closing atomic.Bool

	// tablesMu keeps the page-table memory of the pool and of the kernel
	// region alive while an address space uses it. A user holds it for
	// reading and stops when tablesFreed is set. teardown sets tablesFreed
	// under the write lock before it frees that memory, so no page-table walk
	// of a late Release or Unmap reads or writes freed host memory.
	tablesMu sync.RWMutex
	// +checklocks:tablesMu
	tablesFreed bool
}

type constructor struct{}

func (*constructor) New(_ platform.Options) (platform.Platform, error) {
	return New()
}

func (*constructor) PrecompiledSeccompInfo() []platform.SeccompInfo {
	return []platform.SeccompInfo{platform.StaticSeccompInfo{PlatformName: PlatformName}}
}

func init() {
	platform.Register(PlatformName, &constructor{})
}

// New creates a Platform with default options.
func New() (*Platform, error) {
	return NewWithOptions(Options{})
}

// NewWithOptions creates a Platform. It fails closed: any host that cannot
// run the partition, including every non-Windows host, returns an error that
// wraps ErrUnsupported or the failing call.
func NewWithOptions(opts Options) (*Platform, error) {
	if err := checkPageSize(int(hostarch.PageSize)); err != nil {
		return nil, err
	}
	be, err := newBackend()
	if err != nil {
		return nil, err
	}
	return newPlatform(be, opts)
}

// checkPageSize verifies that the Sentry page size equals the page size of the
// partition. The shared page table package builds entries of the Sentry page
// size, so a build with a larger page tag would map larger entries over 4KB
// guest pages.
func checkPageSize(sentryPage int) error {
	if sentryPage != pageSize {
		return fmt.Errorf("%w: the Sentry page size is %d bytes and the partition maps %d-byte pages",
			ErrUnsupported, sentryPage, pageSize)
	}
	return nil
}

// checkHost verifies that the host can run the partition.
func checkHost(arm64 bool, f hostFeatures) error {
	if !f.hypervisorPresent {
		return fmt.Errorf("%w: the hypervisor is not present", ErrUnsupported)
	}
	if !arm64 {
		// The floating-point state moves through the XSAVE state calls.
		if f.xsaveFeatures&xsaveFeatXsave == 0 {
			return fmt.Errorf("%w: WHvCapabilityCodeProcessorXsaveFeatures does not report XsaveSupport", ErrUnsupported)
		}
		return nil
	}
	const minBuild, minUBR = 26100, 3915
	if f.windowsBuild < minBuild || (f.windowsBuild == minBuild && f.windowsUBR < minUBR) {
		return fmt.Errorf("%w: windows/arm64 needs build %d.%d or newer, found %d.%d",
			ErrUnsupported, minBuild, minUBR, f.windowsBuild, f.windowsUBR)
	}
	if !f.arm64Support {
		return fmt.Errorf("%w: WHvCapabilityCodeFeatures does not report Arm64Support", ErrUnsupported)
	}
	return nil
}

// defaultVPs returns the processor count of a partition on a host with cpus
// processors. The platform creates a processor only when all others run.
//
// Each system call and each fault of a thread gives its processor back. With one
// processor for each host processor, a few busy threads hold them all. Then
// another thread waits for a clock tick at each of its system calls. So the
// partition has more processors, and the host divides its time between them.
//
// The busy threads get only as many as the host has (acquireForAS). An unmap waits
// until each processor of the address space leaves the guest. A processor leaves
// it only while the host runs its thread, so many busy threads make an unmap slow.
func defaultVPs(cpus int) int {
	return min(4*max(cpus, 1), maxVPs)
}

// busyShare returns the number of processors that busy threads can use together.
// It is not above cpus, the processor count of the host.
func busyShare(cpus, processors int) int {
	return min(max(cpus, 1), processors)
}

// newPlatform builds a platform on a backend. It closes the backend partition
// on failure.
func newPlatform(be backend, opts Options) (p *Platform, err error) {
	arm64 := runtime.GOARCH == "arm64"
	feats, err := be.features()
	if err != nil {
		return nil, fmt.Errorf("whpx: query capabilities: %w", err)
	}
	if err := checkHost(arm64, feats); err != nil {
		return nil, err
	}

	vpCount := opts.processors
	if vpCount <= 0 {
		vpCount = defaultVPs(runtime.NumCPU())
	}
	cpuPABits := hostCPUPABits()
	cfg := partitionConfig{
		vpCount:             uint32(vpCount),
		physicalAddressBits: selectGPABits(arm64, feats.physicalAddressBits, cpuPABits),
	}
	fpSize := arch.FPSIMDBodySize
	var vec guestVector
	if !arm64 {
		layout, fpLimit := opts.xsaveLayout, opts.fpLimit
		if layout == nil {
			layout, fpLimit = hostVectorState()
		}
		vec = selectGuestVector(feats.xsaveFeatures, layout, fpLimit)
		cfg.xsaveFeatures, cfg.clearProcFeatures = vec.xsaveFeatures, vec.clearProcFeatures
		fpSize = vec.imageSize
	}
	info, err := be.createPartition(cfg)
	if err != nil {
		return nil, fmt.Errorf("whpx: create partition: %w", err)
	}
	gpaBits := selectGPABits(arm64, info.physicalAddressBits, cpuPABits)
	p = &Platform{
		be:       be,
		opts:     opts,
		arm64:    arm64,
		fsgsbase: !arm64 && feats.fsgsbaseSupport && hostSupportsFSGSBase(),
		vpCount:  int(info.vpCount),
		info:     info,
		vec:      vec,
		fpSize:   fpSize,
		gpaBits:  gpaBits,
		gpaEnd:   uint64(1) << gpaBits,
	}
	p.busyLimit = busyShare(runtime.NumCPU(), p.vpCount)
	p.icGen.Store(1)
	p.cond = sync.NewCond(&p.mu)
	defer func() {
		if err != nil {
			err = errors.Join(err, p.teardown())
			p = nil
		}
	}()

	if !arm64 {
		if missing := missingFeatures(vec.xcr0, info.xsaveFeatures); missing != 0 {
			return p, fmt.Errorf("whpx: the partition dropped XSAVE features %#x that XCR0 %#x needs", missing, vec.xcr0)
		}
	}

	archInit()
	p.gpa = newGPAAllocator(gpaWindowBase, gpaTableEnd)
	p.mem = newMemoryMap(be, gpaTableEnd, p.gpaEnd)
	p.pool = newPTPool(be, p.gpa)
	p.kernel, err = buildKernelRegion(be, p.gpa, p.pool, arm64, p.fsgsbase, p.vpCount)
	if err != nil {
		return p, fmt.Errorf("whpx: build kernel region: %w", err)
	}
	for i := p.vpCount - 1; i >= 0; i-- {
		p.freeIdx = append(p.freeIdx, uint32(i))
	}
	if (!arm64 || !opts.skipCounterCalib) && len(p.freeIdx) > 0 {
		// Bring-up checks the XSAVE layout on amd64, probes HLT auto-advance,
		// and calibrates the per-partition guest counter offset for VDSO. Keep
		// VP 0 alive in p.vps so the first Switch avoids recreating it.
		n := len(p.freeIdx)
		index := p.freeIdx[n-1]
		p.freeIdx = p.freeIdx[:n-1]
		v, err := newVP(p, index)
		if err != nil {
			p.freeIdx = append(p.freeIdx, index)
			return p, err
		}
		if !arm64 && !opts.skipHaltProbe {
			if p.probeHaltAutoResume(v) {
				if err := v.destroy(); err != nil {
					p.freeIdx = append(p.freeIdx, index)
					return p, err
				}
				v, err = newVP(p, index)
				if err != nil {
					p.freeIdx = append(p.freeIdx, index)
					return p, err
				}
			}
		}
		if !opts.skipCounterCalib {
			p.calibrateCounter(v)
		}
		p.vps = append(p.vps, v)
		if !opts.skipCounterCalib && p.SupportsHostVDSO() && len(p.freeIdx) > 0 {
			// Verify a second VP during startup so hosts with unsynchronized
			// per-VP counters fail closed before Timekeeper publishes VDSO.
			n := len(p.freeIdx)
			idx1 := p.freeIdx[n-1]
			p.freeIdx = p.freeIdx[:n-1]
			v1, err := newVP(p, idx1)
			if err != nil {
				p.freeIdx = append(p.freeIdx, idx1)
				return p, err
			}
			p.vps = append(p.vps, v1)
		}
	}
	return p, nil
}

// noteICFlushed advances icFlushed to at least gen after IC IALLUIS completes.
func (p *Platform) noteICFlushed(gen uint64) {
	for {
		cur := p.icFlushed.Load()
		if cur >= gen {
			return
		}
		if p.icFlushed.CompareAndSwap(cur, gen) {
			return
		}
	}
}

// teardown releases the resources of a platform whose virtual processors are
// stopped. Any remaining virtual processors are deleted before the partition.
func (p *Platform) teardown() error {
	p.tablesMu.Lock()
	p.tablesFreed = true
	p.tablesMu.Unlock()
	var errs []error
	for _, v := range p.vps {
		errs = append(errs, v.destroy())
	}
	p.vps = nil
	if p.mem != nil {
		errs = append(errs, p.mem.close())
	}
	if p.kernel != nil {
		errs = append(errs, p.kernel.release(p.be, p.gpa))
	}
	if p.pool != nil {
		errs = append(errs, p.pool.release())
	}
	errs = append(errs, p.be.closePartition())
	return errors.Join(errs...)
}

// Close stops every virtual processor and deletes the partition. It waits for
// running Switch calls to return and makes later calls fail.
func (p *Platform) Close() error {
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return nil
	}
	p.closed = true
	p.closing.Store(true)
	p.wakeAllWaitersLocked(errClosed)
	p.cond.Broadcast()
	for p.creating {
		p.cond.Wait()
	}
	vps := append([]*vcpu(nil), p.vps...)
	p.mu.Unlock()

	// A virtual processor in the guest leaves it after the cancel. One that
	// enters the guest later sees the closing flag and returns.
	for _, v := range vps {
		v.kickAndWait()
	}
	p.mu.Lock()
	for p.anyBusy(vps) {
		p.cond.Wait()
	}
	p.vps = nil
	p.mu.Unlock()

	var errs []error
	for _, v := range vps {
		errs = append(errs, v.destroy())
	}
	errs = append(errs, p.teardown())
	return errors.Join(errs...)
}

func (p *Platform) anyBusy(vps []*vcpu) bool {
	for _, v := range vps {
		if v.busy {
			return true
		}
	}
	return false
}

// SupportsAddressSpaceIO implements platform.Platform.SupportsAddressSpaceIO.
// The Sentry reads and writes guest memory through the host mappings of the
// memory file, so the address space has no copy methods.
func (*Platform) SupportsAddressSpaceIO() bool { return false }

// HaveGlobalMemoryBarrier implements platform.Platform.HaveGlobalMemoryBarrier.
func (*Platform) HaveGlobalMemoryBarrier() bool { return true }

// GlobalMemoryBarrier implements platform.Platform.GlobalMemoryBarrier. It
// cancels every processor that runs guest code and waits until each one left
// its Switch call. A processor outside Switch needs no kick, because its next
// enter comes after the call began. Threads of the Sentry also pass a barrier,
// because they access guest memory for system calls in progress.
//
// WHY: WHvCancelRunVirtualProcessor makes a running processor exit to the host
// and the documentation promises no memory ordering for it. The order comes
// from lock-free atomic operations on inGuest and epoch: enter executes
// inGuest.Swap(true) (full barrier), leave executes inGuest.Store(false)
// followed by epoch.Add(1) (full barrier), and kickAndWait loads inGuest and
// epoch. Either kickAndWait observes the processor outside the guest and any
// later enter follows this call, or it waits until epoch advances on a leave
// that follows this call. The wait is longer than a barrier needs, because a
// cancel in user mode ends Switch with ErrContextInterrupt and the kernel runs
// the task again.
func (p *Platform) GlobalMemoryBarrier() error {
	p.be.flushProcessWriteBuffers()
	p.mu.Lock()
	vps := slices.Clone(p.vps)
	p.mu.Unlock()
	for _, v := range vps {
		v.kickRunning()
	}
	for _, v := range vps {
		v.kickAndWait()
	}
	return nil
}

// MapUnit implements platform.Platform.MapUnit. One fault maps up to 2 MiB.
// MapFile registers host memory in the partition once. It writes one run of
// page-table entries for each contiguous range.
func (*Platform) MapUnit() uint64 { return 2 << 20 }

var _ platform.CopyUnitPlatform = (*Platform)(nil)

// CopyUnit implements platform.CopyUnitPlatform.CopyUnit. The guest page tables
// hold 4 KiB entries, so a copy of 16 KiB costs less than a copy of 2 MiB. A
// guest with many forked processes, such as Android, then keeps most of its
// memory shared.
func (*Platform) CopyUnit() uint64 { return 16 << 10 }

// MinUserAddress implements platform.Platform.MinUserAddress.
func (*Platform) MinUserAddress() hostarch.Addr { return hostarch.Addr(minUserAddr) }

// MaxUserAddress implements platform.Platform.MaxUserAddress.
func (p *Platform) MaxUserAddress() hostarch.Addr {
	return hostarch.Addr(p.maxUser())
}

func (p *Platform) maxUser() uint64 {
	if p.arm64 {
		return maxUserAddrA64
	}
	return maxUserAddrX64
}

// NewAddressSpace implements platform.Platform.NewAddressSpace.
func (p *Platform) NewAddressSpace(_ platform.AddressSpaceOptions) (platform.AddressSpace, error) {
	return newAddressSpace(p)
}

// NewContext implements platform.Platform.NewContext.
func (p *Platform) NewContext(_ pkgcontext.Context) platform.Context {
	return newContext(p)
}

// ConcurrencyCount implements platform.Platform.ConcurrencyCount. Busy threads
// wait for each other above this count, so the kernel preempts them then. Other
// threads use the rest of the processors.
func (p *Platform) ConcurrencyCount() int { return p.busyLimit }

// SeccompInfo implements platform.Platform.SeccompInfo.
func (*Platform) SeccompInfo() platform.SeccompInfo {
	return platform.StaticSeccompInfo{PlatformName: PlatformName}
}

// kernelPageTables returns the shared kernel page tables.
func (p *Platform) kernelPageTables() *pagetables.PageTables { return p.kernel.pt }
