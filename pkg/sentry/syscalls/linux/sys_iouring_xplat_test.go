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

package linux

import (
	"bytes"
	"debug/elf"
	"encoding/binary"
	"fmt"
	"math"
	"os"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"z.gfire.dev/gvx/pkg/abi"
	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/cpuid"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/fspath"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/memutil"
	"z.gfire.dev/gvx/pkg/sentry/arch"
	"z.gfire.dev/gvx/pkg/sentry/fsimpl/cgroup2fs"
	"z.gfire.dev/gvx/pkg/sentry/fsimpl/eventfd"
	"z.gfire.dev/gvx/pkg/sentry/fsimpl/tmpfs"
	"z.gfire.dev/gvx/pkg/sentry/iouring"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/sentry/kernel/auth"
	"z.gfire.dev/gvx/pkg/sentry/limits"
	"z.gfire.dev/gvx/pkg/sentry/loader"
	"z.gfire.dev/gvx/pkg/sentry/memmap"
	"z.gfire.dev/gvx/pkg/sentry/mm"
	"z.gfire.dev/gvx/pkg/sentry/pgalloc"
	"z.gfire.dev/gvx/pkg/sentry/platform"
	sentrytime "z.gfire.dev/gvx/pkg/sentry/time"
	"z.gfire.dev/gvx/pkg/sentry/usage"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
	"z.gfire.dev/gvx/pkg/usermem"

	"z.gfire.dev/gvx/pkg/sentry/inet"
	"z.gfire.dev/gvx/pkg/waiter"
)

var initIOUringTestOnce sync.Once

func ensureIOUringTestEnv() {
	initIOUringTestOnce.Do(func() {
		cpuid.Initialize()
		if _, ok := kernel.LookupSyscallTable(abi.Linux, arch.Host); !ok {
			kernel.RegisterSyscallTable(&kernel.SyscallTable{
				OS:   abi.Linux,
				Arch: arch.Host,
			})
		}
	})
}

type ioUringTaskWork func(*kernel.Task)

func (f ioUringTaskWork) TaskWork(t *kernel.Task) {
	f(t)
}

type ioUringTestPlatform struct {
	platform.NoCPUPreemptionDetection
	platform.NoCPUNumbers
	mu       sync.Mutex
	contexts []*ioUringTestPlatformContext
}

func (*ioUringTestPlatform) SupportsAddressSpaceIO() bool  { return false }
func (*ioUringTestPlatform) HaveGlobalMemoryBarrier() bool { return false }
func (*ioUringTestPlatform) GlobalMemoryBarrier() error    { return nil }
func (*ioUringTestPlatform) MinUserAddress() hostarch.Addr { return hostarch.Addr(hostarch.PageSize) }
func (*ioUringTestPlatform) MaxUserAddress() hostarch.Addr { return 0x0000_7fff_ffff_f000 }
func (*ioUringTestPlatform) MapUnit() uint64               { return 0 }
func (*ioUringTestPlatform) ConcurrencyCount() int         { return math.MaxInt }
func (*ioUringTestPlatform) SeccompInfo() platform.SeccompInfo {
	return platform.StaticSeccompInfo{PlatformName: "test"}
}

func (p *ioUringTestPlatform) NewContext(context.Context) platform.Context {
	c := &ioUringTestPlatformContext{
		intrCh: make(chan struct{}, 1),
	}
	p.mu.Lock()
	p.contexts = append(p.contexts, c)
	p.mu.Unlock()
	return c
}

func (*ioUringTestPlatform) NewAddressSpace(platform.AddressSpaceOptions) (platform.AddressSpace, error) {
	return ioUringTestAddressSpace{}, nil
}

type ioUringTestPlatformContext struct {
	platform.NoCPUNumbers
	intrCh      chan struct{}
	exitSyscall atomic.Bool
}

func (*ioUringTestPlatformContext) Release()                     {}
func (*ioUringTestPlatformContext) FullStateChanged()            {}
func (*ioUringTestPlatformContext) Preempt()                     {}
func (*ioUringTestPlatformContext) PrepareSleep()                {}
func (*ioUringTestPlatformContext) PrepareUninterruptibleSleep() {}
func (*ioUringTestPlatformContext) PrepareStop()                 {}
func (*ioUringTestPlatformContext) PrepareExecve()               {}
func (*ioUringTestPlatformContext) PrepareExit()                 {}
func (*ioUringTestPlatformContext) PullFullState(platform.AddressSpace, *arch.Context64) error {
	return nil
}

func (c *ioUringTestPlatformContext) Interrupt() {
	select {
	case c.intrCh <- struct{}{}:
	default:
	}
}

func (c *ioUringTestPlatformContext) Switch(_ context.Context, _ platform.MemoryManager, ac *arch.Context64, _ int32) (*linux.SignalInfo, hostarch.AccessType, error) {
	if c.exitSyscall.Swap(false) {
		setTestExitSyscall(ac)
		return nil, hostarch.NoAccess, nil
	}
	<-c.intrCh
	if c.exitSyscall.Swap(false) {
		setTestExitSyscall(ac)
		return nil, hostarch.NoAccess, nil
	}
	return nil, hostarch.NoAccess, platform.ErrContextInterrupt
}

type ioUringTestAddressSpace struct {
	platform.NoAddressSpaceIO
}

func (ioUringTestAddressSpace) Release()                    {}
func (ioUringTestAddressSpace) PreFork()                    {}
func (ioUringTestAddressSpace) PostFork()                   {}
func (ioUringTestAddressSpace) Unmap(hostarch.Addr, uint64) {}
func (ioUringTestAddressSpace) PrepareForPtrace(context.Context, platform.MemoryManager) error {
	return nil
}

func (ioUringTestAddressSpace) UserModifiedGS(context.Context, platform.MemoryManager) error {
	return nil
}

func (ioUringTestAddressSpace) MapFile(hostarch.Addr, memmap.File, memmap.FileRange, hostarch.AccessType, bool) error {
	return nil
}

func minimalIOUringELF64() []byte {
	machine := uint16(elf.EM_AARCH64)
	if arch.Host == arch.AMD64 {
		machine = uint16(elf.EM_X86_64)
	}
	const (
		loadAddr  = 0x400000
		totalSize = 64 + 56
	)
	var hdr elf.Header64
	copy(hdr.Ident[:], []byte{0x7f, 'E', 'L', 'F', byte(elf.ELFCLASS64), byte(elf.ELFDATA2LSB), byte(elf.EV_CURRENT)})
	hdr.Type = uint16(elf.ET_EXEC)
	hdr.Machine = machine
	hdr.Version = uint32(elf.EV_CURRENT)
	hdr.Entry = loadAddr
	hdr.Phoff = 64
	hdr.Ehsize = 64
	hdr.Phentsize = 56
	hdr.Phnum = 1

	phdr := elf.Prog64{
		Type:   uint32(elf.PT_LOAD),
		Flags:  uint32(elf.PF_R | elf.PF_X),
		Off:    0,
		Vaddr:  loadAddr,
		Paddr:  loadAddr,
		Filesz: totalSize,
		Memsz:  totalSize,
		Align:  0x10000,
	}
	var buf bytes.Buffer
	_ = binary.Write(&buf, binary.LittleEndian, &hdr)
	_ = binary.Write(&buf, binary.LittleEndian, &phdr)
	return buf.Bytes()
}

type ioUringTaskHarness struct {
	k       *kernel.Kernel
	task    *kernel.Task
	pctx    *ioUringTestPlatformContext
	scratch hostarch.Addr

	// afterRelease runs in reverse order after the kernel and every mount
	// are released. Host resources that a mount borrows, and the host
	// directories behind them, are closed and removed here.
	afterRelease []func() error
	// hostDirs lists the host directories that offTaskHostDir created.
	hostDirs []string
}

// onRelease registers fn to run after the kernel is released.
func (h *ioUringTaskHarness) onRelease(fn func() error) {
	h.afterRelease = append(h.afterRelease, fn)
}

// runAfterRelease runs the functions that onRelease registered and reports
// their errors.
func (h *ioUringTaskHarness) runAfterRelease(t *testing.T) {
	for _, release := range slices.Backward(h.afterRelease) {
		if err := release(); err != nil {
			t.Errorf("harness teardown: %v", err)
		}
	}
	h.afterRelease = nil
}

func (h *ioUringTaskHarness) run(t *testing.T, fn func(*kernel.Task) error) {
	t.Helper()
	var (
		runErr   error
		panicVal any
	)
	done := make(chan struct{})
	h.task.RegisterWork(ioUringTaskWork(func(task *kernel.Task) {
		defer func() {
			if r := recover(); r != nil {
				panicVal = r
			}
			close(done)
		}()
		runErr = fn(task)
	}))
	h.pctx.Interrupt()
	select {
	case <-done:
	case <-time.After(30 * time.Second):
		t.Fatal("ioUringTaskHarness.run timed out after 30s waiting for task work")
	}
	if panicVal != nil {
		t.Fatalf("task goroutine panicked: %v", panicVal)
	}
	if runErr != nil {
		t.Fatal(runErr)
	}
}

const defaultTestEnterTimeout = 5 * time.Second

// ioUringEnterBounded invokes io_uring_enter with IORING_ENTER_EXT_ARG and a
// bounded Timespec deadline so a missing completion fails with ETIME instead
// of hanging until the test binary timeout.
func ioUringEnterBounded(task *kernel.Task, ringFD int32, toSubmit, minComplete, flags uint32, d time.Duration) (uintptr, error) {
	if d <= 0 {
		d = defaultTestEnterTimeout
	}
	// Hint a low-mid address away from the top-down mmap allocator so a
	// temporary EXT_ARG page never reuses a virtual address that a test just
	// munmapped to assert EFAULT.
	page, err := task.MemoryManager().MMap(task, memmap.MMapOpts{
		Addr:     0x6f00_0000,
		Length:   uint64(hostarch.PageSize),
		Private:  true,
		Perms:    hostarch.ReadWrite,
		MaxPerms: hostarch.ReadWrite,
	})
	if err != nil {
		return 0, fmt.Errorf("ioUringEnterBounded mmap: %w", err)
	}
	defer func() {
		_ = task.MemoryManager().MUnmap(task, page, uint64(hostarch.PageSize))
	}()
	tsAddr := page
	argAddr := page + 64
	ts := linux.Timespec{
		Sec:  int64(d / time.Second),
		Nsec: int64(d % time.Second),
	}
	if _, err := ts.CopyOut(task, tsAddr); err != nil {
		return 0, err
	}
	extArg := linux.IOUringGeteventsArg{Ts: uint64(tsAddr)}
	var argBuf [24]byte
	extArg.MarshalBytes(argBuf[:])
	if _, err := task.CopyOutBytes(argAddr, argBuf[:]); err != nil {
		return 0, err
	}
	rval, _, err := ioUringEnterXplat(task, ioUringEnterNo, arch.SyscallArguments{
		{Value: uintptr(ringFD)},
		{Value: uintptr(toSubmit)},
		{Value: uintptr(minComplete)},
		{Value: uintptr(flags | linux.IORING_ENTER_GETEVENTS | linux.IORING_ENTER_EXT_ARG)},
		{Value: uintptr(argAddr)},
		{Value: 24},
	})
	if linuxerr.Equals(linuxerr.ETIME, err) {
		return rval, fmt.Errorf("io_uring_enter(fd=%d, toSubmit=%d, minComplete=%d, flags=%#x) timed out after %v: %w",
			ringFD, toSubmit, minComplete, flags, d, err)
	}
	return rval, err
}

// ioUringBootOptions configures optional kernel state for
// bootIOUringTestTask.
type ioUringBootOptions struct {
	// rootNetworkNamespace, when set, returns the root network namespace that
	// Kernel.Init installs. The default kernel has no network stack.
	rootNetworkNamespace func(userNS *auth.UserNamespace) *inet.Namespace
}

// ioUringBootOption sets one field of ioUringBootOptions.
type ioUringBootOption func(*ioUringBootOptions)

func bootIOUringTestTask(t *testing.T, name string, opts ...ioUringBootOption) *ioUringTaskHarness {
	t.Helper()
	ensureIOUringTestEnv()
	var bootOpts ioUringBootOptions
	for _, opt := range opts {
		opt(&bootOpts)
	}

	// The first cleanup runs last, after the kernel is released.
	h := &ioUringTaskHarness{}
	t.Cleanup(func() { h.runAfterRelease(t) })

	memFD, err := memutil.CreateMemFD(name, 0)
	if err != nil {
		t.Fatalf("CreateMemFD: %v", err)
	}
	f := os.NewFile(uintptr(memFD), name)
	mf, err := pgalloc.NewMemoryFile(f, pgalloc.MemoryFileOpts{
		DisableIMAWorkAround: true,
		Accounting:           usage.NewMemoryLocked(),
	})
	if err != nil {
		_ = f.Close()
		t.Fatalf("NewMemoryFile: %v", err)
	}
	t.Cleanup(mf.Destroy)

	plat := &ioUringTestPlatform{}
	k := &kernel.Kernel{Platform: plat}
	k.IOUringEnabled = true
	k.SetMemoryFile(mf)

	vdso, err := loader.PrepareVDSO(mf)
	if err != nil {
		t.Fatalf("PrepareVDSO: %v", err)
	}
	tk := kernel.NewTimekeeper()
	paramsRange, err := mf.Allocate(uint64(hostarch.PageSize), pgalloc.AllocOpts{Kind: usage.System})
	if err != nil {
		t.Fatalf("mf.Allocate: %v", err)
	}
	vdsoParams := kernel.NewVDSOParamPage(mf, paramsRange)
	tk.SetClocks(sentrytime.NewCalibratedClocks(false), vdsoParams)
	t.Cleanup(tk.Destroy)

	userNS := auth.NewRootUserNamespace()
	creds := auth.NewRootCredentials(userNS)
	var rootNetNS *inet.Namespace
	if bootOpts.rootNetworkNamespace != nil {
		rootNetNS = bootOpts.rootNetworkNamespace(userNS)
	}
	if err := k.Init(kernel.InitKernelArgs{
		FeatureSet:           cpuid.HostFeatureSet(),
		Timekeeper:           tk,
		RootUserNamespace:    userNS,
		ApplicationCores:     1,
		Vdso:                 vdso,
		VdsoParams:           vdsoParams,
		RootUTSNamespace:     kernel.NewUTSNamespace("host", "domain", userNS),
		RootIPCNamespace:     kernel.NewIPCNamespace(userNS),
		RootPIDNamespace:     kernel.NewRootPIDNamespace(userNS),
		RootNetworkNamespace: rootNetNS,
		MaxFDLimit:           kernel.MaxFdLimit,
		Cgroup2FSInit:        cgroup2fs.NewFilesystem,
	}); err != nil {
		t.Fatalf("Kernel.Init: %v", err)
	}
	// Kernel.Release needs the mounts that the loader creates, which this
	// harness does not, so release what the harness owns instead. This
	// cleanup runs after the task exits and the mount namespace references
	// below are dropped: the VFS, and the root network namespace, whose
	// last reference destroys its netstack. The CPU clock ticker goroutine
	// that Kernel.Start creates has no stop function and stays parked.
	t.Cleanup(func() {
		sctx := k.SupervisorContext()
		k.RootNetworkNamespace().DecRef(sctx)
		k.VFS().Release(sctx)
	})

	sctx := k.SupervisorContext()
	vfsObj := k.VFS()
	vfsObj.MustRegisterFilesystemType("tmpfs", tmpfs.FilesystemType{}, &vfs.RegisterFilesystemTypeOptions{AllowUserMount: true})
	mntns, err := vfsObj.NewMountNamespace(sctx, creds, "", "tmpfs", &vfs.MountOptions{}, k)
	if err != nil {
		t.Fatalf("NewMountNamespace: %v", err)
	}
	t.Cleanup(func() { mntns.DecRef(sctx) })
	root := mntns.Root(sctx)
	t.Cleanup(func() { root.DecRef(sctx) })

	initPop := &vfs.PathOperation{Root: root, Start: root, Path: fspath.Parse("/init")}
	initFD, err := vfsObj.OpenAt(sctx, creds, initPop, &vfs.OpenOptions{Flags: linux.O_CREAT | linux.O_WRONLY, Mode: 0o755})
	if err != nil {
		t.Fatalf("OpenAt(/init): %v", err)
	}
	if _, err := initFD.Write(sctx, usermem.BytesIOSequence(minimalIOUringELF64()), vfs.WriteOptions{}); err != nil {
		initFD.DecRef(sctx)
		t.Fatalf("Write(/init): %v", err)
	}
	initFD.DecRef(sctx)

	ls, err := limits.NewLinuxLimitSet()
	if err != nil {
		t.Fatalf("NewLinuxLimitSet: %v", err)
	}
	ls.SetUnchecked(limits.AS, limits.Limit{Cur: limits.Infinity, Max: limits.Infinity})
	fdTable := k.NewFDTable()
	mntns.IncRef()
	tg, _, err := k.CreateProcess(kernel.CreateProcessArgs{
		Filename:             "/init",
		Argv:                 []string{"/init"},
		WorkingDirectory:     "/",
		Credentials:          creds,
		FDTable:              fdTable,
		MountNamespace:       mntns,
		Limits:               ls,
		MaxSymlinkTraversals: linux.MaxSymlinkTraversals,
		UTSNamespace:         k.RootUTSNamespace(),
		IPCNamespace:         k.RootIPCNamespace(),
		PIDNamespace:         k.RootPIDNamespace(),
		Origin:               kernel.OriginExec,
	})
	fdTable.DecRef(sctx)
	if err != nil {
		t.Fatalf("CreateProcess: %v", err)
	}

	plat.mu.Lock()
	pctx := plat.contexts[len(plat.contexts)-1]
	plat.mu.Unlock()

	if err := k.Start(); err != nil {
		t.Fatalf("Kernel.Start: %v", err)
	}
	// Runs before mf.Destroy (cleanups run last-in first-out). Shutdown joins
	// every io_uring worker, timer callback, and async goroutine, as a
	// sandbox does before it destroys its MemoryFile.
	t.Cleanup(func() {
		k.Kill(linux.WaitStatusExit(0))
		k.WaitExited()
		k.Pause()
		iouring.Shutdown(k.SupervisorContext(), k)
	})

	h.k = k
	h.task = tg.Leader()
	h.pctx = pctx
	h.run(t, func(task *kernel.Task) error {
		addr, err := task.MemoryManager().MMap(task, memmap.MMapOpts{
			Length:   4 * uint64(hostarch.PageSize),
			Private:  true,
			Perms:    hostarch.ReadWrite,
			MaxPerms: hostarch.AnyAccess,
		})
		if err != nil {
			return fmt.Errorf("MMap scratch: %w", err)
		}
		h.scratch = addr
		task.Arch().SetStack(uintptr(addr + 4*hostarch.Addr(hostarch.PageSize)))
		return nil
	})
	return h
}

func setupRingForTask(task *kernel.Task, scratch hostarch.Addr, entries uint32, flags uint32, cqEntries uint32) (int32, linux.IOUringParams, hostarch.Addr, hostarch.Addr, error) {
	params := linux.IOUringParams{Flags: flags, CqEntries: cqEntries}
	if _, err := params.CopyOut(task, scratch); err != nil {
		return 0, params, 0, 0, fmt.Errorf("params.CopyOut: %w", err)
	}
	rval, _, err := ioUringSetupXplat(task, ioUringSetupNo, arch.SyscallArguments{
		{Value: uintptr(entries)},
		{Value: uintptr(scratch)},
	})
	if err != nil {
		return 0, params, 0, 0, fmt.Errorf("io_uring_setup: %w", err)
	}
	if _, err := params.CopyIn(task, scratch); err != nil {
		return 0, params, 0, 0, fmt.Errorf("params.CopyIn: %w", err)
	}
	ringFD := int32(rval)
	ringsAddr, sqesAddr, err := mapRingForTask(task, ringFD, params, flags)
	if err != nil {
		return 0, params, 0, 0, err
	}
	return ringFD, params, ringsAddr, sqesAddr, nil
}

// mapRingForTask maps the SQ/CQ rings and the SQE array of ring ringFD,
// set up with params and flags, into task's address space.
func mapRingForTask(task *kernel.Task, ringFD int32, params linux.IOUringParams, flags uint32) (hostarch.Addr, hostarch.Addr, error) {
	file := task.GetFile(ringFD)
	if file == nil {
		return 0, 0, fmt.Errorf("GetFile(%d) returned nil", ringFD)
	}
	defer file.DecRef(task)

	ringsEnd := uint64(params.CqOff.Cqes) + uint64(params.CqEntries)*16
	if flags&linux.IORING_SETUP_NO_SQARRAY == 0 {
		sqArrEnd := uint64(params.SqOff.Array) + uint64(params.SqEntries)*4
		if sqArrEnd > ringsEnd {
			ringsEnd = sqArrEnd
		}
	}
	ringsLen, ok := hostarch.Addr(ringsEnd).RoundUp()
	if !ok {
		return 0, 0, fmt.Errorf("rings size overflow")
	}
	sqesLen, ok := hostarch.Addr(uint64(params.SqEntries) * 64).RoundUp()
	if !ok {
		return 0, 0, fmt.Errorf("sqes size overflow")
	}

	ringsOpts := memmap.MMapOpts{
		Length:   uint64(ringsLen),
		Offset:   linux.IORING_OFF_SQ_RING,
		Perms:    hostarch.ReadWrite,
		MaxPerms: hostarch.ReadWrite,
	}
	if err := file.ConfigureMMap(task, &ringsOpts); err != nil {
		return 0, 0, fmt.Errorf("ConfigureMMap(SQ_RING): %w", err)
	}
	ringsAddr, err := task.MemoryManager().MMap(task, ringsOpts)
	if ringsOpts.MappingIdentity != nil {
		ringsOpts.MappingIdentity.DecRef(task)
	}
	if err != nil {
		return 0, 0, fmt.Errorf("MMap(SQ_RING): %w", err)
	}

	sqesOpts := memmap.MMapOpts{
		Length:   uint64(sqesLen),
		Offset:   linux.IORING_OFF_SQES,
		Perms:    hostarch.ReadWrite,
		MaxPerms: hostarch.ReadWrite,
	}
	if err := file.ConfigureMMap(task, &sqesOpts); err != nil {
		return 0, 0, fmt.Errorf("ConfigureMMap(SQES): %w", err)
	}
	sqesAddr, err := task.MemoryManager().MMap(task, sqesOpts)
	if sqesOpts.MappingIdentity != nil {
		sqesOpts.MappingIdentity.DecRef(task)
	}
	if err != nil {
		return 0, 0, fmt.Errorf("MMap(SQES): %w", err)
	}
	return ringsAddr, sqesAddr, nil
}

func putUserU32(task *kernel.Task, addr hostarch.Addr, val uint32) error {
	var buf [4]byte
	hostarch.ByteOrder.PutUint32(buf[:], val)
	_, err := task.CopyOutBytes(addr, buf[:])
	return err
}

func putUserSQE(task *kernel.Task, sqesAddr hostarch.Addr, idx uint32, sqe linux.IOUringSqe) error {
	var buf [64]byte
	sqe.MarshalBytes(buf[:])
	_, err := task.CopyOutBytes(sqesAddr+hostarch.Addr(idx)*64, buf[:])
	return err
}

func TestIOUringEnterOrderAndShortSubmit(t *testing.T) {
	h := bootIOUringTestTask(t, "iouring-enter-order")
	h.run(t, func(task *kernel.Task) error {
		ringFD, params, ringsAddr, sqesAddr, err := setupRingForTask(task, h.scratch, 4, linux.IORING_SETUP_NO_SQARRAY, 0)
		if err != nil {
			return err
		}

		// 1. A bad wait pointer without GETEVENTS must not prevent submission.
		if err := putUserSQE(task, sqesAddr, 0, linux.IOUringSqe{Opcode: linux.IORING_OP_NOP, UserData: 11}); err != nil {
			return err
		}
		if err := putUserU32(task, ringsAddr+hostarch.Addr(params.SqOff.Tail), 1); err != nil {
			return err
		}
		rval, _, err := ioUringEnterXplat(task, ioUringEnterNo, arch.SyscallArguments{
			{Value: uintptr(ringFD)},
			{Value: 1},
			{Value: 0},
			{Value: linux.IORING_ENTER_EXT_ARG}, // No GETEVENTS.
			{Value: 0xdead0000},                 // Unmapped pointer.
			{Value: 999},                        // Wrong argsz.
		})
		if err != nil || rval != 1 {
			return fmt.Errorf("enter without GETEVENTS = (%d, %w), want (1, nil)", rval, err)
		}

		// 2. to_submit=2 with only 1 SQE pending and GETEVENTS + min_complete=2
		// must return the short count 1 immediately instead of blocking forever.
		if err := putUserU32(task, ringsAddr+hostarch.Addr(params.CqOff.Head), 1); err != nil {
			return err
		}
		if err := putUserSQE(task, sqesAddr, 1, linux.IOUringSqe{Opcode: linux.IORING_OP_NOP, UserData: 22}); err != nil {
			return err
		}
		if err := putUserU32(task, ringsAddr+hostarch.Addr(params.SqOff.Tail), 2); err != nil {
			return err
		}
		rval, err = ioUringEnterBounded(task, ringFD, 2, 2, 0, defaultTestEnterTimeout)
		if err != nil || rval != 1 {
			return fmt.Errorf("short submit with GETEVENTS = (%d, %w), want (1, nil)", rval, err)
		}

		// 3. A positive submit count is preserved even when GETEVENTS arg parsing fails.
		if err := putUserSQE(task, sqesAddr, 2, linux.IOUringSqe{Opcode: linux.IORING_OP_NOP, UserData: 33}); err != nil {
			return err
		}
		if err := putUserU32(task, ringsAddr+hostarch.Addr(params.SqOff.Tail), 3); err != nil {
			return err
		}
		rval, _, err = ioUringEnterXplat(task, ioUringEnterNo, arch.SyscallArguments{
			{Value: uintptr(ringFD)},
			{Value: 1},
			{Value: 1},
			{Value: linux.IORING_ENTER_GETEVENTS | linux.IORING_ENTER_EXT_ARG},
			{Value: 0xdead0000},
			{Value: 24},
		})
		if err != nil || rval != 1 {
			return fmt.Errorf("positive submit with bad ext_arg = (%d, %w), want (1, nil)", rval, err)
		}
		return nil
	})
}

func TestIOUringWaitTimeoutReturnsZeroWhenCQENonEmpty(t *testing.T) {
	h := bootIOUringTestTask(t, "iouring-wait-timeout")
	h.run(t, func(task *kernel.Task) error {
		ringFD, params, ringsAddr, sqesAddr, err := setupRingForTask(task, h.scratch, 4, linux.IORING_SETUP_NO_SQARRAY, 0)
		if err != nil {
			return err
		}

		// Prepare an EXT_ARG with a 10ms relative timeout.
		tsAddr := h.scratch + 256
		extAddr := h.scratch + 320
		ts := linux.Timespec{Sec: 0, Nsec: int64(10 * time.Millisecond)}
		if _, err := ts.CopyOut(task, tsAddr); err != nil {
			return fmt.Errorf("ts.CopyOut: %w", err)
		}
		extArg := linux.IOUringGeteventsArg{Ts: uint64(tsAddr)}
		var extBuf [24]byte
		extArg.MarshalBytes(extBuf[:])
		if _, err := task.CopyOutBytes(extAddr, extBuf[:]); err != nil {
			return fmt.Errorf("CopyOutBytes(extArg): %w", err)
		}

		// With 0 CQEs available, an expired timeout returns ETIME.
		_, _, err = ioUringEnterXplat(task, ioUringEnterNo, arch.SyscallArguments{
			{Value: uintptr(ringFD)},
			{Value: 0},
			{Value: 1},
			{Value: linux.IORING_ENTER_GETEVENTS | linux.IORING_ENTER_EXT_ARG},
			{Value: uintptr(extAddr)},
			{Value: 24},
		})
		if !linuxerr.Equals(linuxerr.ETIME, err) {
			return fmt.Errorf("wait with 0 CQEs err = %w, want ETIME", err)
		}

		// With 1 CQE available and min_complete=2, an expired timeout returns 0.
		if err := putUserSQE(task, sqesAddr, 0, linux.IOUringSqe{Opcode: linux.IORING_OP_NOP, UserData: 1}); err != nil {
			return err
		}
		if err := putUserU32(task, ringsAddr+hostarch.Addr(params.SqOff.Tail), 1); err != nil {
			return err
		}
		if n, _, err := ioUringEnterXplat(task, ioUringEnterNo, arch.SyscallArguments{
			{Value: uintptr(ringFD)}, {Value: 1}, {Value: 0}, {Value: 0},
		}); err != nil || n != 1 {
			return fmt.Errorf("submit 1 NOP = (%d, %w), want (1, nil)", n, err)
		}

		rval, _, err := ioUringEnterXplat(task, ioUringEnterNo, arch.SyscallArguments{
			{Value: uintptr(ringFD)},
			{Value: 0},
			{Value: 2},
			{Value: linux.IORING_ENTER_GETEVENTS | linux.IORING_ENTER_EXT_ARG},
			{Value: uintptr(extAddr)},
			{Value: 24},
		})
		if err != nil || rval != 0 {
			return fmt.Errorf("wait with 1 CQE on timeout = (%d, %w), want (0, nil)", rval, err)
		}
		return nil
	})
}

func TestIOUringWaitRestartBlockHoldsRefAndRestoresSigMask(t *testing.T) {
	h := bootIOUringTestTask(t, "iouring-restart-block")
	h.run(t, func(task *kernel.Task) error {
		ringFD, _, ringsAddr, sqesAddr, err := setupRingForTask(task, h.scratch, 4, linux.IORING_SETUP_NO_SQARRAY, 0)
		if err != nil {
			return err
		}

		origMask := linux.MakeSignalSet(linux.SIGUSR1)
		waitMask := linux.MakeSignalSet(linux.SIGUSR2)
		task.SetSignalMask(origMask)

		maskAddr := h.scratch + 256
		if _, err := waitMask.CopyOut(task, maskAddr); err != nil {
			return fmt.Errorf("waitMask.CopyOut: %w", err)
		}

		// Interrupt the task before entering so BlockWithDeadline returns
		// ErrInterrupted and ioUringEnterXplat installs the restart block.
		task.Interrupt()
		_, _, err = ioUringEnterXplat(task, ioUringEnterNo, arch.SyscallArguments{
			{Value: uintptr(ringFD)},
			{Value: 0},
			{Value: 1},
			{Value: linux.IORING_ENTER_GETEVENTS},
			{Value: uintptr(maskAddr)},
			{Value: linux.SignalSetSize},
		})
		if err != linuxerr.ERESTART_RESTARTBLOCK {
			return fmt.Errorf("interrupted enter err = %w, want ERESTART_RESTARTBLOCK", err)
		}

		rb := task.SyscallRestartBlock()
		if rb == nil {
			return fmt.Errorf("SyscallRestartBlock is nil after ERESTART_RESTARTBLOCK")
		}

		// Simulate task_run.go restoring the saved signal mask before restart.
		task.SetSignalMask(origMask)

		// Re-interrupt so Restart returns immediately after reinstalling the wait mask.
		task.Interrupt()
		_, err = rb.Restart(task)
		if err != linuxerr.ERESTART_RESTARTBLOCK {
			return fmt.Errorf("rb.Restart err = %w, want ERESTART_RESTARTBLOCK", err)
		}
		if got := task.SignalMask(); got != waitMask {
			return fmt.Errorf("task.SignalMask during Restart = %#x, want waitMask %#x", got, waitMask)
		}

		// Unmap every ring region and close the ring fd so the file refcount reaches zero.
		page := uint64(hostarch.PageSize)
		if err := task.MemoryManager().MUnmap(task, ringsAddr, page); err != nil {
			return fmt.Errorf("MUnmap(rings): %w", err)
		}
		if err := task.MemoryManager().MUnmap(task, sqesAddr, page); err != nil {
			return fmt.Errorf("MUnmap(sqes): %w", err)
		}
		if file := task.FDTable().Remove(task, ringFD); file != nil {
			file.DecRef(task)
		}
		_, err = rb.Restart(task)
		if !linuxerr.Equals(linuxerr.EBADF, err) {
			return fmt.Errorf("rb.Restart after close err = %w, want EBADF", err)
		}
		return nil
	})
}

func TestIOUringEventFDDeliveryRules(t *testing.T) {
	h := bootIOUringTestTask(t, "iouring-eventfd")
	h.run(t, func(task *kernel.Task) error {
		ringFD, params, ringsAddr, sqesAddr, err := setupRingForTask(task, h.scratch, 4, linux.IORING_SETUP_CQSIZE|linux.IORING_SETUP_NO_SQARRAY, 4)
		if err != nil {
			return err
		}

		efdFile, err := eventfd.New(task, h.k.VFS(), 0, false, linux.EFD_NONBLOCK)
		if err != nil {
			return fmt.Errorf("eventfd.New: %w", err)
		}
		defer efdFile.DecRef(task)
		efdFD, err := task.NewFDFrom(0, efdFile, kernel.FDFlags{})
		if err != nil {
			return fmt.Errorf("NewFDFrom(eventfd): %w", err)
		}

		rig := eventFDRig{
			ring:      taskRingCursor{ringFD: ringFD, params: params, ringsAddr: ringsAddr, sqesAddr: sqesAddr},
			efdFile:   efdFile,
			fdArgAddr: h.scratch + 256,
		}
		if err := putUserU32(task, rig.fdArgAddr, uint32(efdFD)); err != nil {
			return err
		}
		if err := rig.checkSyncDelivery(task); err != nil {
			return err
		}
		return rig.checkAsyncDelivery(task)
	})
}

// eventFDRig is a ring with 4 CQ slots and an eventfd whose descriptor is
// stored at fdArgAddr.
type eventFDRig struct {
	ring      taskRingCursor
	efdFile   *vfs.FileDescription
	fdArgAddr hostarch.Addr
}

// read reads the eventfd counter.
func (e *eventFDRig) read(task *kernel.Task) (uint64, error) {
	var buf [8]byte
	if _, err := e.efdFile.Read(task, usermem.BytesIOSequence(buf[:]), vfs.ReadOptions{}); err != nil {
		return 0, err
	}
	return hostarch.ByteOrder.Uint64(buf[:]), nil
}

// register calls io_uring_register with op and the eventfd argument.
func (e *eventFDRig) register(task *kernel.Task, op uintptr) error {
	_, _, err := ioUringRegisterXplat(task, ioUringRegisterNo, arch.SyscallArguments{
		{Value: uintptr(e.ring.ringFD)}, {Value: op}, {Value: uintptr(e.fdArgAddr)}, {Value: 1},
	})
	return err
}

// unregister calls IORING_UNREGISTER_EVENTFD.
func (e *eventFDRig) unregister(task *kernel.Task) error {
	_, _, err := ioUringRegisterXplat(task, ioUringRegisterNo, arch.SyscallArguments{
		{Value: uintptr(e.ring.ringFD)}, {Value: linux.IORING_UNREGISTER_EVENTFD}, {Value: 0}, {Value: 0},
	})
	return err
}

// submitNOP writes a NOP with user_data ud in SQ slot, publishes SQ tail
// sqTail, and submits one SQE.
func (e *eventFDRig) submitNOP(task *kernel.Task, slot uint32, ud uint64, sqTail uint32) (uintptr, error) {
	if err := putUserSQE(task, e.ring.sqesAddr, slot, linux.IOUringSqe{Opcode: linux.IORING_OP_NOP, UserData: ud}); err != nil {
		return 0, err
	}
	if err := putUserU32(task, e.ring.ringsAddr+hostarch.Addr(e.ring.params.SqOff.Tail), sqTail); err != nil {
		return 0, err
	}
	n, _, err := ioUringEnterXplat(task, ioUringEnterNo, arch.SyscallArguments{
		{Value: uintptr(e.ring.ringFD)}, {Value: 1},
	})
	return n, err
}

// checkSyncDelivery verifies that IORING_REGISTER_EVENTFD signals once when
// the CQ tail advances and not for an overflow-only batch.
func (e *eventFDRig) checkSyncDelivery(task *kernel.Task) error {
	// Unregistering before any registration returns ENXIO.
	if err := e.unregister(task); !linuxerr.Equals(linuxerr.ENXIO, err) {
		return fmt.Errorf("UNREGISTER_EVENTFD without registration err = %w, want ENXIO", err)
	}
	if err := e.register(task, linux.IORING_REGISTER_EVENTFD); err != nil {
		return fmt.Errorf("REGISTER_EVENTFD: %w", err)
	}

	// Fill all 4 CQ slots; CQ tail advances and signals eventfd once.
	for i := range uint32(4) {
		if err := putUserSQE(task, e.ring.sqesAddr, i, linux.IOUringSqe{Opcode: linux.IORING_OP_NOP, UserData: uint64(i)}); err != nil {
			return err
		}
	}
	if err := putUserU32(task, e.ring.ringsAddr+hostarch.Addr(e.ring.params.SqOff.Tail), 4); err != nil {
		return err
	}
	if n, _, err := ioUringEnterXplat(task, ioUringEnterNo, arch.SyscallArguments{
		{Value: uintptr(e.ring.ringFD)}, {Value: 4},
	}); err != nil || n != 4 {
		return fmt.Errorf("submit 4 = (%d, %w), want (4, nil)", n, err)
	}
	if v, err := e.read(task); err != nil || v != 1 {
		return fmt.Errorf("eventfd after CQ fill = (%d, %w), want (1, nil)", v, err)
	}

	// Overflow-only batch leaves CQ tail unchanged and does not signal eventfd.
	if n, err := e.submitNOP(task, 0, 99, 5); err != nil || n != 1 {
		return fmt.Errorf("submit overflow = (%d, %w), want (1, nil)", n, err)
	}
	if v, err := e.read(task); !linuxerr.Equals(linuxerr.ErrWouldBlock, err) {
		return fmt.Errorf("eventfd after overflow-only batch = (%d, %w), want ErrWouldBlock", v, err)
	}
	return nil
}

// checkAsyncDelivery switches to IORING_REGISTER_EVENTFD_ASYNC and verifies
// that an inline overflow flush and an inline NOP do not signal it.
func (e *eventFDRig) checkAsyncDelivery(task *kernel.Task) error {
	if err := e.unregister(task); err != nil {
		return fmt.Errorf("UNREGISTER_EVENTFD: %w", err)
	}
	if err := e.register(task, linux.IORING_REGISTER_EVENTFD_ASYNC); err != nil {
		return fmt.Errorf("REGISTER_EVENTFD_ASYNC: %w", err)
	}
	if err := putUserU32(task, e.ring.ringsAddr+hostarch.Addr(e.ring.params.CqOff.Head), 4); err != nil {
		return err
	}
	if n, err := e.submitNOP(task, 1, 100, 6); err != nil || n != 1 {
		return fmt.Errorf("inline submit with EVENTFD_ASYNC = (%d, %w), want (1, nil)", n, err)
	}
	if v, err := e.read(task); !linuxerr.Equals(linuxerr.ErrWouldBlock, err) {
		return fmt.Errorf("EVENTFD_ASYNC signaled on inline completion/flush: (%d, %w), want ErrWouldBlock", v, err)
	}
	return nil
}

func TestIOUringRegisterProbeValidation(t *testing.T) {
	h := bootIOUringTestTask(t, "iouring-probe-val")
	h.run(t, func(task *kernel.Task) error {
		ringFD, _, _, _, err := setupRingForTask(task, h.scratch, 4, 0, 0)
		if err != nil {
			return err
		}

		// Null arg returns EINVAL.
		if _, _, err := ioUringRegisterXplat(task, ioUringRegisterNo, arch.SyscallArguments{
			{Value: uintptr(ringFD)}, {Value: linux.IORING_REGISTER_PROBE}, {Value: 0}, {Value: 16},
		}); !linuxerr.Equals(linuxerr.EINVAL, err) {
			return fmt.Errorf("PROBE(arg=0) err = %w, want EINVAL", err)
		}

		// nr_args > 256 returns EINVAL.
		probeAddr := h.scratch + 512
		if _, _, err := ioUringRegisterXplat(task, ioUringRegisterNo, arch.SyscallArguments{
			{Value: uintptr(ringFD)}, {Value: linux.IORING_REGISTER_PROBE}, {Value: uintptr(probeAddr)}, {Value: 257},
		}); !linuxerr.Equals(linuxerr.EINVAL, err) {
			return fmt.Errorf("PROBE(nr_args=257) err = %w, want EINVAL", err)
		}

		// Non-zero user memory returns EINVAL.
		if _, err := task.CopyOutBytes(probeAddr+4, []byte{1}); err != nil {
			return fmt.Errorf("CopyOutBytes: %w", err)
		}
		if _, _, err := ioUringRegisterXplat(task, ioUringRegisterNo, arch.SyscallArguments{
			{Value: uintptr(ringFD)}, {Value: linux.IORING_REGISTER_PROBE}, {Value: uintptr(probeAddr)}, {Value: 8},
		}); !linuxerr.Equals(linuxerr.EINVAL, err) {
			return fmt.Errorf("PROBE(nonzero buf) err = %w, want EINVAL", err)
		}

		// Zeroed user memory succeeds and fills LastOp, OpsLen, and NOP flag.
		zeros := make([]byte, 16+64*8)
		if _, err := task.CopyOutBytes(probeAddr, zeros); err != nil {
			return fmt.Errorf("CopyOutBytes(zeros): %w", err)
		}
		if _, _, err := ioUringRegisterXplat(task, ioUringRegisterNo, arch.SyscallArguments{
			{Value: uintptr(ringFD)}, {Value: linux.IORING_REGISTER_PROBE}, {Value: uintptr(probeAddr)}, {Value: 64},
		}); err != nil {
			return fmt.Errorf("PROBE(zeroed buf): %w", err)
		}
		var hdrBuf [16]byte
		if _, err := task.CopyInBytes(probeAddr, hdrBuf[:]); err != nil {
			return fmt.Errorf("CopyInBytes(hdr): %w", err)
		}
		var hdr linux.IOUringProbeHeader
		hdr.UnmarshalBytes(hdrBuf[:])
		if hdr.LastOp != linux.IORING_OP_PIPE || hdr.OpsLen != linux.IORING_OP_LAST {
			return fmt.Errorf("probe hdr = %+v, want LastOp=%d OpsLen=%d", hdr, linux.IORING_OP_PIPE, linux.IORING_OP_LAST)
		}
		return nil
	})
}

func TestIOUringExactErrnos(t *testing.T) {
	h := bootIOUringTestTask(t, "iouring-errnos")
	h.run(t, func(task *kernel.Task) error {
		efdFile, err := eventfd.New(task, h.k.VFS(), 0, false, 0)
		if err != nil {
			return fmt.Errorf("eventfd.New: %w", err)
		}
		defer efdFile.DecRef(task)
		nonRingFD, err := task.NewFDFrom(0, efdFile, kernel.FDFlags{})
		if err != nil {
			return fmt.Errorf("NewFDFrom: %w", err)
		}

		// Open non-ring fd returns EOPNOTSUPP for both enter and register.
		if _, _, err := ioUringEnterXplat(task, ioUringEnterNo, arch.SyscallArguments{
			{Value: uintptr(nonRingFD)},
		}); !linuxerr.Equals(linuxerr.EOPNOTSUPP, err) {
			return fmt.Errorf("enter(non-ring fd) err = %w, want EOPNOTSUPP", err)
		}
		if _, _, err := ioUringRegisterXplat(task, ioUringRegisterNo, arch.SyscallArguments{
			{Value: uintptr(nonRingFD)}, {Value: linux.IORING_REGISTER_ENABLE_RINGS},
		}); !linuxerr.Equals(linuxerr.EOPNOTSUPP, err) {
			return fmt.Errorf("register(non-ring fd) err = %w, want EOPNOTSUPP", err)
		}

		// Closed or invalid fd stays EBADF.
		if _, _, err := ioUringEnterXplat(task, ioUringEnterNo, arch.SyscallArguments{
			{Value: 999},
		}); !linuxerr.Equals(linuxerr.EBADF, err) {
			return fmt.Errorf("enter(bad fd) err = %w, want EBADF", err)
		}
		if _, _, err := ioUringRegisterXplat(task, ioUringRegisterNo, arch.SyscallArguments{
			{Value: 999}, {Value: linux.IORING_REGISTER_ENABLE_RINGS},
		}); !linuxerr.Equals(linuxerr.EBADF, err) {
			return fmt.Errorf("register(bad fd) err = %w, want EBADF", err)
		}

		// Repeated ENABLE_RINGS returns EBADFD.
		ringFD, _, _, _, err := setupRingForTask(task, h.scratch, 4, linux.IORING_SETUP_R_DISABLED, 0)
		if err != nil {
			return err
		}
		if _, _, err := ioUringRegisterXplat(task, ioUringRegisterNo, arch.SyscallArguments{
			{Value: uintptr(ringFD)}, {Value: linux.IORING_REGISTER_ENABLE_RINGS},
		}); err != nil {
			return fmt.Errorf("first ENABLE_RINGS: %w", err)
		}
		if _, _, err := ioUringRegisterXplat(task, ioUringRegisterNo, arch.SyscallArguments{
			{Value: uintptr(ringFD)}, {Value: linux.IORING_REGISTER_ENABLE_RINGS},
		}); !linuxerr.Equals(linuxerr.EBADFD, err) {
			return fmt.Errorf("second ENABLE_RINGS err = %w, want EBADFD", err)
		}
		return nil
	})
}

func TestIOUringMMapAndMRemapForbidsGrowth(t *testing.T) {
	h := bootIOUringTestTask(t, "iouring-mremap")
	h.run(t, func(task *kernel.Task) error {
		ringFD, _, _, _, err := setupRingForTask(task, h.scratch, 4, 0, 0)
		if err != nil {
			return err
		}

		page := uint64(hostarch.PageSize)
		// Reserve a 3-page gap and release it so the page immediately after
		// ringsAddr is guaranteed unmapped for in-place MRemap growth, and a
		// third page is available for MRemapMustMove.
		gapAddr, err := task.MemoryManager().MMap(task, memmap.MMapOpts{
			Length:   3 * page,
			Private:  true,
			Perms:    hostarch.ReadWrite,
			MaxPerms: hostarch.ReadWrite,
		})
		if err != nil {
			return fmt.Errorf("MMap gap: %w", err)
		}
		if err := task.MemoryManager().MUnmap(task, gapAddr, 3*page); err != nil {
			return fmt.Errorf("MUnmap gap: %w", err)
		}

		file := task.GetFile(ringFD)
		if file == nil {
			return fmt.Errorf("GetFile(%d) returned nil", ringFD)
		}
		defer file.DecRef(task)
		ringsOpts := memmap.MMapOpts{
			Length:   page,
			Addr:     gapAddr,
			Fixed:    true,
			Offset:   linux.IORING_OFF_SQ_RING,
			Perms:    hostarch.ReadWrite,
			MaxPerms: hostarch.ReadWrite,
		}
		if err := file.ConfigureMMap(task, &ringsOpts); err != nil {
			return fmt.Errorf("ConfigureMMap: %w", err)
		}
		ringsAddr, err := task.MemoryManager().MMap(task, ringsOpts)
		if ringsOpts.MappingIdentity != nil {
			ringsOpts.MappingIdentity.DecRef(task)
		}
		if err != nil {
			return fmt.Errorf("MMap(SQ_RING): %w", err)
		}

		// In-place growth into the unmapped adjacent page must fail with EFAULT.
		if _, err := task.MemoryManager().MRemap(task, ringsAddr, page, 2*page, mm.MRemapOpts{Move: mm.MRemapNoMove}); !linuxerr.Equals(linuxerr.EFAULT, err) {
			return fmt.Errorf("MRemap in-place growth err = %w, want EFAULT", err)
		}
		// Moving growth must fail with EFAULT.
		if _, err := task.MemoryManager().MRemap(task, ringsAddr, page, 2*page, mm.MRemapOpts{Move: mm.MRemapMayMove}); !linuxerr.Equals(linuxerr.EFAULT, err) {
			return fmt.Errorf("MRemap moving growth err = %w, want EFAULT", err)
		}
		// Same-size move remains allowed.
		dstAddr := gapAddr + hostarch.Addr(2*page)
		movedAddr, err := task.MemoryManager().MRemap(task, ringsAddr, page, page, mm.MRemapOpts{
			Move:    mm.MRemapMustMove,
			NewAddr: dstAddr,
		})
		if err != nil {
			return fmt.Errorf("MRemap same-size move: %w", err)
		}
		if movedAddr != dstAddr {
			return fmt.Errorf("MRemap same-size move addr = %#x, want %#x", movedAddr, dstAddr)
		}
		return nil
	})
}

func getUserU32(task *kernel.Task, addr hostarch.Addr) (uint32, error) {
	var buf [4]byte
	if _, err := task.CopyInBytes(addr, buf[:]); err != nil {
		return 0, err
	}
	return hostarch.ByteOrder.Uint32(buf[:]), nil
}

func getUserCQE(task *kernel.Task, ringsAddr hostarch.Addr, params linux.IOUringParams, seq uint32) (linux.IOUringCqe, error) {
	slot := seq & (params.CqEntries - 1)
	var buf [16]byte
	if _, err := task.CopyInBytes(ringsAddr+hostarch.Addr(params.CqOff.Cqes)+hostarch.Addr(slot)*16, buf[:]); err != nil {
		return linux.IOUringCqe{}, err
	}
	var cqe linux.IOUringCqe
	cqe.UnmarshalBytes(buf[:])
	return cqe, nil
}

func TestIOUringEnterZeroSubmitFlushesOverflow(t *testing.T) {
	h := bootIOUringTestTask(t, "iouring-enter-zero-flush")
	h.run(t, func(task *kernel.Task) error {
		ringFD, params, ringsAddr, sqesAddr, err := setupRingForTask(task, h.scratch, 4, linux.IORING_SETUP_CQSIZE|linux.IORING_SETUP_NO_SQARRAY, 4)
		if err != nil {
			return err
		}

		// Submit 6 NOPs into a 4-slot CQ so 2 spill into the overflow backlog.
		ring := taskRingCursor{ringFD: ringFD, params: params, ringsAddr: ringsAddr, sqesAddr: sqesAddr}
		if err := submitNOPsSingly(task, &ring, 6, 100); err != nil {
			return err
		}

		sqFlags, err := getUserU32(task, ringsAddr+hostarch.Addr(params.SqOff.Flags))
		if err != nil {
			return err
		}
		if sqFlags&linux.IORING_SQ_CQ_OVERFLOW == 0 {
			return fmt.Errorf("sq.flags = %#x, want IORING_SQ_CQ_OVERFLOW set", sqFlags)
		}

		// Free all 4 CQ slots, then call io_uring_enter(to_submit=0, flags=0).
		if err := putUserU32(task, ringsAddr+hostarch.Addr(params.CqOff.Head), 4); err != nil {
			return err
		}
		rval, _, err := ioUringEnterXplat(task, ioUringEnterNo, arch.SyscallArguments{
			{Value: uintptr(ringFD)}, {Value: 0}, {Value: 0}, {Value: 0},
		})
		if err != nil || rval != 0 {
			return fmt.Errorf("enter(to_submit=0, flags=0) = (%d, %w), want (0, nil)", rval, err)
		}

		return checkOverflowFlushed(task, ringsAddr, params)
	})
}

// submitNOPsSingly submits n NOPs with user_data udBase+i through n
// io_uring_enter calls of one SQE each.
func submitNOPsSingly(task *kernel.Task, r *taskRingCursor, n uint32, udBase uint64) error {
	for i := range n {
		if err := r.queue(task, linux.IOUringSqe{Opcode: linux.IORING_OP_NOP, UserData: udBase + uint64(i)}, 0); err != nil {
			return err
		}
		if err := r.publish(task); err != nil {
			return err
		}
		if got, _, err := ioUringEnterXplat(task, ioUringEnterNo, arch.SyscallArguments{
			{Value: uintptr(r.ringFD)}, {Value: 1},
		}); err != nil || got != 1 {
			return fmt.Errorf("submit %d = (%d, %w), want (1, nil)", i, got, err)
		}
	}
	return nil
}

// checkOverflowFlushed verifies that the two overflowed NOP CQEs of
// TestIOUringEnterZeroSubmitFlushesOverflow reached the CQ and that
// IORING_SQ_CQ_OVERFLOW is clear.
func checkOverflowFlushed(task *kernel.Task, ringsAddr hostarch.Addr, params linux.IOUringParams) error {
	cqTail, err := getUserU32(task, ringsAddr+hostarch.Addr(params.CqOff.Tail))
	if err != nil {
		return err
	}
	if cqTail != 6 {
		return fmt.Errorf("cq.tail after enter(0, 0) = %d, want 6", cqTail)
	}
	for i := uint32(4); i < 6; i++ {
		cqe, err := getUserCQE(task, ringsAddr, params, i)
		if err != nil {
			return err
		}
		if cqe.UserData != uint64(100+i) || cqe.Res != 0 {
			return fmt.Errorf("cqe[%d] = %+v, want UserData=%d Res=0", i, cqe, 100+i)
		}
	}
	sqFlags, err := getUserU32(task, ringsAddr+hostarch.Addr(params.SqOff.Flags))
	if err != nil {
		return err
	}
	if sqFlags&linux.IORING_SQ_CQ_OVERFLOW != 0 {
		return fmt.Errorf("sq.flags after flush = %#x, want IORING_SQ_CQ_OVERFLOW cleared", sqFlags)
	}
	return nil
}

func TestIOUringEnterSubmitWithPendingInterrupt(t *testing.T) {
	h := bootIOUringTestTask(t, "iouring-submit-intr")
	h.run(t, func(task *kernel.Task) error {
		ringFD, params, ringsAddr, sqesAddr, err := setupRingForTask(task, h.scratch, 4, linux.IORING_SETUP_NO_SQARRAY, 0)
		if err != nil {
			return err
		}

		// 1. A pending interrupt at entry must not prevent consuming the first SQE.
		if err := putUserSQE(task, sqesAddr, 0, linux.IOUringSqe{Opcode: linux.IORING_OP_NOP, UserData: 51}); err != nil {
			return err
		}
		if err := putUserU32(task, ringsAddr+hostarch.Addr(params.SqOff.Tail), 1); err != nil {
			return err
		}
		task.Interrupt()
		rval, err := ioUringEnterBounded(task, ringFD, 1, 2, 0, defaultTestEnterTimeout)
		if err != nil || rval != 1 {
			return fmt.Errorf("enter(to_submit=1) with pending interrupt = (%d, %w), want (1, nil)", rval, err)
		}
		cqe0, err := getUserCQE(task, ringsAddr, params, 0)
		if err != nil {
			return err
		}
		if cqe0.UserData != 51 || cqe0.Res != 0 {
			return fmt.Errorf("cqe[0] = %+v, want UserData=51 Res=0", cqe0)
		}

		// 2. For a multi-SQE batch with a non-fatal pending interrupt, Linux
		// io_submit_sqes submits the entire batch without truncating on
		// ordinary signals or task interrupts.
		for i := range uint32(3) {
			if err := putUserSQE(task, sqesAddr, (1+i)&3, linux.IOUringSqe{Opcode: linux.IORING_OP_NOP, UserData: uint64(60 + i)}); err != nil {
				return err
			}
		}
		if err := putUserU32(task, ringsAddr+hostarch.Addr(params.SqOff.Tail), 4); err != nil {
			return err
		}
		task.Interrupt()
		rval, _, err = ioUringEnterXplat(task, ioUringEnterNo, arch.SyscallArguments{
			{Value: uintptr(ringFD)},
			{Value: 3},
			{Value: 0},
			{Value: 0},
		})
		if err != nil || rval != 3 {
			return fmt.Errorf("enter(to_submit=3) with pending interrupt = (%d, %w), want (3, nil)", rval, err)
		}
		return nil
	})
}

func TestIOUringMMapRejectsPrivateAndExecute(t *testing.T) {
	h := bootIOUringTestTask(t, "iouring-mmap-perms")
	h.run(t, func(task *kernel.Task) error {
		ringFD, _, _, _, err := setupRingForTask(task, h.scratch, 4, 0, 0)
		if err != nil {
			return err
		}
		file := task.GetFile(ringFD)
		if file == nil {
			return fmt.Errorf("GetFile(%d) returned nil", ringFD)
		}
		defer file.DecRef(task)

		page := uint64(hostarch.PageSize)

		// MAP_PRIVATE must return EINVAL.
		privOpts := memmap.MMapOpts{
			Length:   page,
			Offset:   linux.IORING_OFF_SQ_RING,
			Private:  true,
			Perms:    hostarch.ReadWrite,
			MaxPerms: hostarch.AnyAccess,
		}
		if err := file.ConfigureMMap(task, &privOpts); !linuxerr.Equals(linuxerr.EINVAL, err) {
			return fmt.Errorf("ConfigureMMap(MAP_PRIVATE) err = %w, want EINVAL", err)
		}

		// PROT_EXEC must return EPERM.
		execOpts := memmap.MMapOpts{
			Length:   page,
			Offset:   linux.IORING_OFF_SQ_RING,
			Perms:    hostarch.AccessType{Read: true, Execute: true},
			MaxPerms: hostarch.AnyAccess,
		}
		if err := file.ConfigureMMap(task, &execOpts); !linuxerr.Equals(linuxerr.EPERM, err) {
			return fmt.Errorf("ConfigureMMap(PROT_EXEC) err = %w, want EPERM", err)
		}

		// Valid MAP_SHARED RW mapping must clear MaxPerms.Execute so mprotect
		// cannot add execute permission later.
		rwOpts := memmap.MMapOpts{
			Length:   page,
			Offset:   linux.IORING_OFF_SQ_RING,
			Perms:    hostarch.ReadWrite,
			MaxPerms: hostarch.AnyAccess,
		}
		if err := file.ConfigureMMap(task, &rwOpts); err != nil {
			return fmt.Errorf("ConfigureMMap(RW): %w", err)
		}
		addr, err := task.MemoryManager().MMap(task, rwOpts)
		if rwOpts.MappingIdentity != nil {
			rwOpts.MappingIdentity.DecRef(task)
		}
		if err != nil {
			return fmt.Errorf("MMap(RW): %w", err)
		}
		if err := task.MemoryManager().MProtect(addr, page, hostarch.AccessType{Read: true, Execute: true}, false); !linuxerr.Equals(linuxerr.EACCES, err) {
			return fmt.Errorf("MProtect(PROT_READ|PROT_EXEC) err = %w, want EACCES", err)
		}
		return nil
	})
}

func TestIOUringRWAndCurPosSerialization(t *testing.T) {
	h := bootIOUringTestTask(t, "iouring-rw-curpos")
	h.run(t, func(task *kernel.Task) error {
		ringFD, params, ringsAddr, sqesAddr, err := setupRingForTask(task, h.scratch, 8, linux.IORING_SETUP_NO_SQARRAY, 0)
		if err != nil {
			return err
		}

		// Create a regular file on tmpfs.
		root := task.FSContext().RootDirectory()
		defer root.DecRef(task)
		pop := &vfs.PathOperation{Root: root, Start: root, Path: fspath.Parse("/rwtest")}
		file, err := h.k.VFS().OpenAt(task, task.Credentials(), pop, &vfs.OpenOptions{
			Flags: linux.O_CREAT | linux.O_RDWR | linux.O_TRUNC,
			Mode:  0o644,
		})
		if err != nil {
			return fmt.Errorf("OpenAt(/rwtest): %w", err)
		}
		defer file.DecRef(task)
		fileFD, err := task.NewFDFrom(0, file, kernel.FDFlags{})
		if err != nil {
			return fmt.Errorf("NewFDFrom: %w", err)
		}

		// Submit 4 concurrent worker writes with offset=-1 (RW_CUR_POS) and
		// IOSQE_ASYNC; each writes a distinct 4-byte token. File offset
		// serialization must keep all 4 tokens intact across 16 bytes.
		tokens := []string{"AAAA", "BBBB", "CCCC", "DDDD"}
		bufBase := h.scratch + 512
		for i, tok := range tokens {
			addr := bufBase + hostarch.Addr(i*16)
			if _, err := task.CopyOutBytes(addr, []byte(tok)); err != nil {
				return fmt.Errorf("CopyOutBytes(tok %d): %w", i, err)
			}
			sqe := linux.IOUringSqe{
				Opcode:           linux.IORING_OP_WRITE,
				Flags:            linux.IOSQE_ASYNC,
				Fd:               fileFD,
				OffOrAddrOrCmdOp: ^uint64(0),
				AddrOrSpliceOff:  uint64(addr),
				Len:              4,
				UserData:         uint64(10 + i),
			}
			if err := putUserSQE(task, sqesAddr, uint32(i), sqe); err != nil {
				return err
			}
		}
		if err := putUserU32(task, ringsAddr+hostarch.Addr(params.SqOff.Tail), 4); err != nil {
			return err
		}
		if n, err := ioUringEnterBounded(task, ringFD, 4, 4, 0, defaultTestEnterTimeout); err != nil || n != 4 {
			return fmt.Errorf("enter 4 async writes = (%d, %v), want (4, nil)", n, err)
		}
		for i := range uint32(4) {
			cqe, err := getUserCQE(task, ringsAddr, params, i)
			if err != nil {
				return err
			}
			if cqe.Res != 4 {
				return fmt.Errorf("write cqe[%d] = %+v, want Res=4", i, cqe)
			}
		}
		if err := putUserU32(task, ringsAddr+hostarch.Addr(params.CqOff.Head), 4); err != nil {
			return err
		}

		// Verify file position reached 16 and every 4-byte chunk matches one token.
		pos, err := file.Seek(task, 0, linux.SEEK_CUR)
		if err != nil {
			return fmt.Errorf("Seek: %w", err)
		}
		if pos != 16 {
			return fmt.Errorf("file offset after 4x4 writes = %d, want 16", pos)
		}

		// Read all 16 bytes back via IORING_OP_READ at offset 0.
		readBuf := h.scratch + 1024
		if err := putUserSQE(task, sqesAddr, 4, linux.IOUringSqe{
			Opcode:          linux.IORING_OP_READ,
			Fd:              fileFD,
			AddrOrSpliceOff: uint64(readBuf),
			Len:             16,
			UserData:        50,
		}); err != nil {
			return err
		}
		if err := putUserU32(task, ringsAddr+hostarch.Addr(params.SqOff.Tail), 5); err != nil {
			return err
		}
		if n, err := ioUringEnterBounded(task, ringFD, 1, 1, 0, defaultTestEnterTimeout); err != nil || n != 1 {
			return fmt.Errorf("enter read = (%d, %v), want (1, nil)", n, err)
		}
		cqe, err := getUserCQE(task, ringsAddr, params, 4)
		if err != nil {
			return err
		}
		if cqe.UserData != 50 || cqe.Res != 16 {
			return fmt.Errorf("read cqe = %+v, want UserData=50 Res=16", cqe)
		}
		var got [16]byte
		if _, err := task.CopyInBytes(readBuf, got[:]); err != nil {
			return fmt.Errorf("CopyInBytes(readBuf): %w", err)
		}
		seen := make(map[string]bool)
		for i := range 4 {
			seen[string(got[i*4:(i+1)*4])] = true
		}
		for _, tok := range tokens {
			if !seen[tok] {
				return fmt.Errorf("missing token %q in serialized writes %q", tok, string(got[:]))
			}
		}

		// Verify IORING_OP_FSYNC succeeds on the file.
		if err := putUserSQE(task, sqesAddr, 5, linux.IOUringSqe{
			Opcode:   linux.IORING_OP_FSYNC,
			Fd:       fileFD,
			UserData: 60,
		}); err != nil {
			return err
		}
		if err := putUserU32(task, ringsAddr+hostarch.Addr(params.SqOff.Tail), 6); err != nil {
			return err
		}
		if n, err := ioUringEnterBounded(task, ringFD, 1, 1, 0, defaultTestEnterTimeout); err != nil || n != 1 {
			return fmt.Errorf("enter fsync = (%d, %v), want (1, nil)", n, err)
		}
		cqe, err = getUserCQE(task, ringsAddr, params, 5)
		if err != nil {
			return err
		}
		if cqe.UserData != 60 || cqe.Res != 0 {
			return fmt.Errorf("fsync cqe = %+v, want UserData=60 Res=0", cqe)
		}
		return nil
	})
}

func TestIOUringArmedPipeDeferTaskrunAndInflightCap(t *testing.T) {
	h := bootIOUringTestTask(t, "iouring-defer-pipe")
	if err := iouring.SetLimits(h.k, iouring.Limits{MaxInflight: 1}); err != nil {
		t.Fatalf("SetLimits: %v", err)
	}
	h.run(t, func(task *kernel.Task) error {
		flags := uint32(linux.IORING_SETUP_SINGLE_ISSUER | linux.IORING_SETUP_DEFER_TASKRUN | linux.IORING_SETUP_TASKRUN_FLAG | linux.IORING_SETUP_NO_SQARRAY)
		ringFD, params, ringsAddr, sqesAddr, err := setupRingForTask(task, h.scratch, 4, flags, 0)
		if err != nil {
			return err
		}

		pipeFDsAddr := h.scratch + 256
		if err := pipe2(task, pipeFDsAddr, 0); err != nil {
			return fmt.Errorf("pipe2: %w", err)
		}
		var pipeFDsBuf [8]byte
		if _, err := task.CopyInBytes(pipeFDsAddr, pipeFDsBuf[:]); err != nil {
			return err
		}
		readFD := int32(hostarch.ByteOrder.Uint32(pipeFDsBuf[0:4]))
		writeFD := int32(hostarch.ByteOrder.Uint32(pipeFDsBuf[4:8]))
		wFile := task.GetFile(writeFD)
		if wFile == nil {
			return fmt.Errorf("GetFile(writeFD=%d) returned nil", writeFD)
		}
		defer wFile.DecRef(task)

		// Submit an armed READ on the empty pipe; occupies the single MaxInflight slot.
		readBuf := h.scratch + 512
		if err := putUserSQE(task, sqesAddr, 0, linux.IOUringSqe{
			Opcode:          linux.IORING_OP_READ,
			Fd:              readFD,
			AddrOrSpliceOff: uint64(readBuf),
			Len:             16,
			UserData:        71,
		}); err != nil {
			return err
		}
		if err := putUserU32(task, ringsAddr+hostarch.Addr(params.SqOff.Tail), 1); err != nil {
			return err
		}
		if n, _, err := ioUringEnterXplat(task, ioUringEnterNo, arch.SyscallArguments{
			{Value: uintptr(ringFD)}, {Value: 1}, {Value: 0}, {Value: 0},
		}); err != nil || n != 1 {
			return fmt.Errorf("arm pipe read = (%d, %v), want (1, nil)", n, err)
		}

		// While the armed read occupies MaxInflight=1, another SQE returns EBUSY.
		if err := putUserSQE(task, sqesAddr, 1, linux.IOUringSqe{
			Opcode:   linux.IORING_OP_NOP,
			UserData: 72,
		}); err != nil {
			return err
		}
		if err := putUserU32(task, ringsAddr+hostarch.Addr(params.SqOff.Tail), 2); err != nil {
			return err
		}
		if _, _, err := ioUringEnterXplat(task, ioUringEnterNo, arch.SyscallArguments{
			{Value: uintptr(ringFD)}, {Value: 1}, {Value: 0}, {Value: 0},
		}); !linuxerr.Equals(linuxerr.EBUSY, err) {
			return fmt.Errorf("submit at MaxInflight=1 err = %v, want EBUSY", err)
		}

		// Write to the pipe: DEFER_TASKRUN queues work and sets IORING_SQ_TASKRUN
		// without completing the CQE until io_uring_enter(GETEVENTS).
		if _, err := wFile.Write(task, usermem.BytesIOSequence([]byte("hello")), vfs.WriteOptions{}); err != nil {
			return fmt.Errorf("pipe write: %w", err)
		}
		sqFlags, err := getUserU32(task, ringsAddr+hostarch.Addr(params.SqOff.Flags))
		if err != nil {
			return err
		}
		if sqFlags&linux.IORING_SQ_TASKRUN == 0 {
			return fmt.Errorf("sq.flags = %#x, want IORING_SQ_TASKRUN set", sqFlags)
		}
		cqTail, err := getUserU32(task, ringsAddr+hostarch.Addr(params.CqOff.Tail))
		if err != nil {
			return err
		}
		if cqTail != 0 {
			return fmt.Errorf("cq.tail before GETEVENTS = %d, want 0 under DEFER_TASKRUN", cqTail)
		}

		// Enter with GETEVENTS drains deferred task work and clears TASKRUN.
		if rval, err := ioUringEnterBounded(task, ringFD, 0, 1, 0, defaultTestEnterTimeout); err != nil || rval != 0 {
			return fmt.Errorf("enter(GETEVENTS) = (%d, %v), want (0, nil)", rval, err)
		}
		cqe, err := getUserCQE(task, ringsAddr, params, 0)
		if err != nil {
			return err
		}
		if cqe.UserData != 71 || cqe.Res != 5 {
			return fmt.Errorf("pipe read cqe = %+v, want UserData=71 Res=5", cqe)
		}
		sqFlags, err = getUserU32(task, ringsAddr+hostarch.Addr(params.SqOff.Flags))
		if err != nil {
			return err
		}
		if sqFlags&linux.IORING_SQ_TASKRUN != 0 {
			return fmt.Errorf("sq.flags after GETEVENTS = %#x, want IORING_SQ_TASKRUN cleared", sqFlags)
		}
		var out [5]byte
		if _, err := task.CopyInBytes(readBuf, out[:]); err != nil {
			return err
		}
		if string(out[:]) != "hello" {
			return fmt.Errorf("pipe read data = %q, want hello", string(out[:]))
		}
		return nil
	})
}

// blockingSyncFile wraps a regular tmpfs file description so FSYNC blocks on a
// channel gate inside a real io_uring worker goroutine.
type blockingSyncFile struct {
	vfsfd vfs.FileDescription
	vfs.FileDescriptionDefaultImpl
	vfs.DentryMetadataFileDescriptionImpl
	vfs.NoLockFD

	entered chan struct{}
	release chan struct{}
}

func (f *blockingSyncFile) Release(context.Context) {}

func (f *blockingSyncFile) Sync(ctx context.Context, _ vfs.SyncOptions) error {
	select {
	case f.entered <- struct{}{}:
	default:
	}
	return ctx.Block(f.release)
}

func (f *blockingSyncFile) PWrite(ctx context.Context, src usermem.IOSequence, _ int64, _ vfs.WriteOptions) (int64, error) {
	select {
	case f.entered <- struct{}{}:
	default:
	}
	if err := ctx.Block(f.release); err != nil {
		return 0, err
	}
	return src.NumBytes(), nil
}

func (f *blockingSyncFile) Stat(_ context.Context, opts vfs.StatOptions) (linux.Statx, error) {
	return linux.Statx{
		Mask: linux.STATX_TYPE,
		Mode: linux.S_IFREG | 0o644,
	}, nil
}

func newBlockingSyncFD(ctx context.Context, k *kernel.Kernel, entered, release chan struct{}) (*vfs.FileDescription, error) {
	vd := k.VFS().NewAnonVirtualDentry("[blocking-sync]")
	defer vd.DecRef(ctx)
	impl := &blockingSyncFile{
		entered: entered,
		release: release,
	}
	if err := impl.vfsfd.Init(impl, uint32(linux.O_RDWR), auth.CredentialsFromContext(ctx), vd.Mount(), vd.Dentry(), &vfs.FileDescriptionOptions{}); err != nil {
		return nil, err
	}
	return &impl.vfsfd, nil
}

func TestIOUringPipeMaxMinusOneWriteDoesNotSpinAndReArms(t *testing.T) {
	h := bootIOUringTestTask(t, "iouring-b1-pipe-spin")
	var (
		ringFD    int32
		params    linux.IOUringParams
		ringsAddr hostarch.Addr
		sqesAddr  hostarch.Addr
		readFD    int32
		tsAddr    hostarch.Addr
		extAddr   hostarch.Addr
	)
	h.run(t, func(task *kernel.Task) error {
		var err error
		ringFD, params, ringsAddr, sqesAddr, err = setupRingForTask(task, h.scratch, 8, linux.IORING_SETUP_NO_SQARRAY, 0)
		if err != nil {
			return err
		}

		pipeFDsAddr := h.scratch + 256
		if err := pipe2(task, pipeFDsAddr, linux.O_NONBLOCK); err != nil {
			return fmt.Errorf("pipe2: %w", err)
		}
		var pipeFDsBuf [8]byte
		if _, err := task.CopyInBytes(pipeFDsAddr, pipeFDsBuf[:]); err != nil {
			return err
		}
		readFD = int32(hostarch.ByteOrder.Uint32(pipeFDsBuf[0:4]))
		writeFD := int32(hostarch.ByteOrder.Uint32(pipeFDsBuf[4:8]))
		rFile := task.GetFile(readFD)
		wFile := task.GetFile(writeFD)
		if rFile == nil || wFile == nil {
			return fmt.Errorf("GetFile(pipe) returned nil")
		}
		defer rFile.DecRef(task)
		defer wFile.DecRef(task)

		// Fill the pipe completely, then drain exactly 1 byte so avail == 1
		// (pipe reports WritableEvents, yet atomic 64-byte write returns ErrWouldBlock).
		chunk := make([]byte, 4096)
		for {
			_, err := wFile.Write(task, usermem.BytesIOSequence(chunk), vfs.WriteOptions{})
			if linuxerr.Equals(linuxerr.ErrWouldBlock, err) {
				break
			}
			if err != nil {
				return fmt.Errorf("fill pipe: %w", err)
			}
		}
		var one [1]byte
		if n, err := rFile.Read(task, usermem.BytesIOSequence(one[:]), vfs.ReadOptions{}); err != nil || n != 1 {
			return fmt.Errorf("read 1 byte from full pipe = (%d, %v), want (1, nil)", n, err)
		}

		writeBuf := h.scratch + 512
		payload := bytes.Repeat([]byte("W"), 64)
		if _, err := task.CopyOutBytes(writeBuf, payload); err != nil {
			return err
		}
		if err := putUserSQE(task, sqesAddr, 0, linux.IOUringSqe{
			Opcode:          linux.IORING_OP_WRITE,
			Fd:              writeFD,
			AddrOrSpliceOff: uint64(writeBuf),
			Len:             uint32(len(payload)),
			UserData:        101,
		}); err != nil {
			return err
		}
		if err := putUserU32(task, ringsAddr+hostarch.Addr(params.SqOff.Tail), 1); err != nil {
			return err
		}
		if n, _, err := ioUringEnterXplat(task, ioUringEnterNo, arch.SyscallArguments{
			{Value: uintptr(ringFD)}, {Value: 1},
		}); err != nil || n != 1 {
			return fmt.Errorf("submit pipe write = (%d, %v), want (1, nil)", n, err)
		}

		// A 50 ms timed enter MUST return ETIME instead of spinning forever.
		tsAddr = h.scratch + 768
		extAddr = h.scratch + 832
		ts := linux.Timespec{Sec: 0, Nsec: int64(50 * time.Millisecond)}
		if _, err := ts.CopyOut(task, tsAddr); err != nil {
			return err
		}
		var extBuf [24]byte
		extArg := linux.IOUringGeteventsArg{Ts: uint64(tsAddr)}
		extArg.MarshalBytes(extBuf[:])
		if _, err := task.CopyOutBytes(extAddr, extBuf[:]); err != nil {
			return err
		}
		if _, _, err := ioUringEnterXplat(task, ioUringEnterNo, arch.SyscallArguments{
			{Value: uintptr(ringFD)}, {Value: 0}, {Value: 1},
			{Value: linux.IORING_ENTER_GETEVENTS | linux.IORING_ENTER_EXT_ARG},
			{Value: uintptr(extAddr)}, {Value: 24},
		}); !linuxerr.Equals(linuxerr.ETIME, err) {
			return fmt.Errorf("first timed enter err = %v, want ETIME", err)
		}
		return nil
	})

	// Read 10 single bytes one by one across real runApp turns so each read
	// fires a real NotifyEvent edge, TaskWork runs the retry, and rearmPoll
	// parks the request back in reqArmed without spinning.
	for i := range 10 {
		h.run(t, func(task *kernel.Task) error {
			rFile := task.GetFile(readFD)
			defer rFile.DecRef(task)
			var one [1]byte
			if _, err := rFile.Read(task, usermem.BytesIOSequence(one[:]), vfs.ReadOptions{}); err != nil {
				return fmt.Errorf("drain 1 byte #%d: %w", i, err)
			}
			return nil
		})
		h.run(t, func(task *kernel.Task) error {
			shortTS := linux.Timespec{Sec: 0, Nsec: int64(5 * time.Millisecond)}
			if _, err := shortTS.CopyOut(task, tsAddr); err != nil {
				return err
			}
			if _, _, err := ioUringEnterXplat(task, ioUringEnterNo, arch.SyscallArguments{
				{Value: uintptr(ringFD)}, {Value: 0}, {Value: 1},
				{Value: linux.IORING_ENTER_GETEVENTS | linux.IORING_ENTER_EXT_ARG},
				{Value: uintptr(extAddr)}, {Value: 24},
			}); !linuxerr.Equals(linuxerr.ETIME, err) {
				return fmt.Errorf("retry #%d timed enter err = %v, want ETIME", i, err)
			}
			return nil
		})
	}

	// Drain 128 bytes so the 64-byte atomic write fits and completes.
	h.run(t, func(task *kernel.Task) error {
		rFile := task.GetFile(readFD)
		defer rFile.DecRef(task)
		drain := make([]byte, 128)
		if _, err := rFile.Read(task, usermem.BytesIOSequence(drain), vfs.ReadOptions{}); err != nil {
			return fmt.Errorf("drain 128 bytes: %w", err)
		}
		return nil
	})
	h.run(t, func(task *kernel.Task) error {
		longTS := linux.Timespec{Sec: 2}
		if _, err := longTS.CopyOut(task, tsAddr); err != nil {
			return err
		}
		if _, _, err := ioUringEnterXplat(task, ioUringEnterNo, arch.SyscallArguments{
			{Value: uintptr(ringFD)}, {Value: 0}, {Value: 1},
			{Value: linux.IORING_ENTER_GETEVENTS | linux.IORING_ENTER_EXT_ARG},
			{Value: uintptr(extAddr)}, {Value: 24},
		}); err != nil {
			return fmt.Errorf("wait after pipe space opened: %w", err)
		}
		cqe, err := getUserCQE(task, ringsAddr, params, 0)
		if err != nil {
			return err
		}
		if cqe.UserData != 101 || cqe.Res != 64 {
			return fmt.Errorf("pipe write cqe = %+v, want UserData=101 Res=64", cqe)
		}
		return nil
	})
}

func TestIOUringKillTerminatesWithArmedAndQueuedRequests(t *testing.T) {
	h := bootIOUringTestTask(t, "iouring-kill-bound")
	h.run(t, func(task *kernel.Task) error {
		ringFD, params, ringsAddr, sqesAddr, err := setupRingForTask(task, h.scratch, 8, linux.IORING_SETUP_NO_SQARRAY, 0)
		if err != nil {
			return err
		}
		pipeFDsAddr := h.scratch + 256
		if err := pipe2(task, pipeFDsAddr, 0); err != nil {
			return fmt.Errorf("pipe2: %w", err)
		}
		var pipeFDsBuf [8]byte
		if _, err := task.CopyInBytes(pipeFDsAddr, pipeFDsBuf[:]); err != nil {
			return err
		}
		readFD := int32(hostarch.ByteOrder.Uint32(pipeFDsBuf[0:4]))
		writeFD := int32(hostarch.ByteOrder.Uint32(pipeFDsBuf[4:8]))
		wFile := task.GetFile(writeFD)
		defer wFile.DecRef(task)

		// Arm two pipe reads: leave one armed and wake the other into task work.
		readBuf := h.scratch + 512
		for i := range uint32(2) {
			if err := putUserSQE(task, sqesAddr, i, linux.IOUringSqe{
				Opcode:          linux.IORING_OP_READ,
				Fd:              readFD,
				AddrOrSpliceOff: uint64(readBuf + hostarch.Addr(i*16)),
				Len:             16,
				UserData:        uint64(200 + i),
			}); err != nil {
				return err
			}
		}
		if err := putUserU32(task, ringsAddr+hostarch.Addr(params.SqOff.Tail), 2); err != nil {
			return err
		}
		if n, _, err := ioUringEnterXplat(task, ioUringEnterNo, arch.SyscallArguments{
			{Value: uintptr(ringFD)}, {Value: 2},
		}); err != nil || n != 2 {
			return fmt.Errorf("arm 2 reads = (%d, %v), want (2, nil)", n, err)
		}
		if _, err := wFile.Write(task, usermem.BytesIOSequence([]byte("x")), vfs.WriteOptions{}); err != nil {
			return err
		}
		return nil
	})

	done := make(chan struct{})
	go func() {
		h.k.Kill(linux.WaitStatusExit(0))
		h.k.WaitExited()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("Kernel.Kill + WaitExited hung with armed and queued io_uring requests")
	}
}

func TestIOUringWorkerReleaseOnOwnerExitNoDeadlock(t *testing.T) {
	// Subtest 1: FDTable holds the last ring ref; task exits while worker runs;
	// worker finalize drops FDTable and runs Ring.Release on the worker goroutine.
	t.Run("fdtable_last_ref_on_worker", func(t *testing.T) {
		h := bootIOUringTestTask(t, "iouring-b2-fdtable")
		entered := make(chan struct{}, 1)
		release := make(chan struct{})

		h.run(t, func(task *kernel.Task) error {
			ringFD, params, ringsAddr, sqesAddr, err := setupRingForTask(task, h.scratch, 4, linux.IORING_SETUP_NO_SQARRAY, 0)
			if err != nil {
				return err
			}
			// Unmap ring regions so FDTable holds the sole remaining reference to the ring.
			page := uint64(hostarch.PageSize)
			if err := task.MemoryManager().MUnmap(task, ringsAddr, page); err != nil {
				return err
			}
			if err := task.MemoryManager().MUnmap(task, sqesAddr, page); err != nil {
				return err
			}

			// Re-map rings only to push one SQE, or push before unmap: re-map is unnecessary
			// if we push first; let's use a second ring cleanly below.
			if file := task.FDTable().Remove(task, ringFD); file != nil {
				file.DecRef(task)
			}
			ringFD, params, ringsAddr, sqesAddr, err = setupRingForTask(task, h.scratch, 4, linux.IORING_SETUP_NO_SQARRAY, 0)
			if err != nil {
				return err
			}

			blockFile, err := newBlockingSyncFD(task, h.k, entered, release)
			if err != nil {
				return err
			}
			defer blockFile.DecRef(task)
			blockFD, err := task.NewFDFrom(0, blockFile, kernel.FDFlags{})
			if err != nil {
				return err
			}

			if err := putUserSQE(task, sqesAddr, 0, linux.IOUringSqe{
				Opcode:   linux.IORING_OP_FSYNC,
				Flags:    linux.IOSQE_ASYNC,
				Fd:       blockFD,
				UserData: 301,
			}); err != nil {
				return err
			}
			if err := putUserU32(task, ringsAddr+hostarch.Addr(params.SqOff.Tail), 1); err != nil {
				return err
			}
			if n, _, err := ioUringEnterXplat(task, ioUringEnterNo, arch.SyscallArguments{
				{Value: uintptr(ringFD)}, {Value: 1},
			}); err != nil || n != 1 {
				return fmt.Errorf("submit blocking fsync = (%d, %v), want (1, nil)", n, err)
			}

			// Unmap ring memory so only FDTable keeps the ring alive.
			if err := task.MemoryManager().MUnmap(task, ringsAddr, page); err != nil {
				return err
			}
			if err := task.MemoryManager().MUnmap(task, sqesAddr, page); err != nil {
				return err
			}
			return nil
		})

		select {
		case <-entered:
		case <-time.After(2 * time.Second):
			t.Fatal("worker never entered blocking FSYNC")
		}

		// Kill the process while the worker holds the last FDTable reference.
		h.k.Kill(linux.WaitStatusExit(0))
		h.k.WaitExited()

		// Release the worker; finalize drops the last FDTable ref and invokes
		// Ring.Release directly on the worker goroutine. It must not self-deadlock.
		close(release)

		deadline := time.Now().Add(2 * time.Second)
		for time.Now().Before(deadline) {
			if st := iouring.SandboxStats(h.k); st.Rings == 0 && st.Workers == 0 {
				return
			}
			time.Sleep(5 * time.Millisecond)
		}
		t.Fatal("Ring.Release deadlocked on worker goroutine (ring still active after owner exit)")
	})

	// Subtest 2: ring fd closed while mmap holds the ring; worker holds last MM users.
	t.Run("mm_last_ref_on_worker", func(t *testing.T) {
		h := bootIOUringTestTask(t, "iouring-b2-mm")
		entered := make(chan struct{}, 1)
		release := make(chan struct{})

		h.run(t, func(task *kernel.Task) error {
			ringFD, params, ringsAddr, sqesAddr, err := setupRingForTask(task, h.scratch, 4, linux.IORING_SETUP_NO_SQARRAY, 0)
			if err != nil {
				return err
			}
			blockFile, err := newBlockingSyncFD(task, h.k, entered, release)
			if err != nil {
				return err
			}
			defer blockFile.DecRef(task)
			blockFD, err := task.NewFDFrom(0, blockFile, kernel.FDFlags{})
			if err != nil {
				return err
			}

			// Use WRITE with IOSQE_ASYNC so the worker holds MM IncUsers(), then
			// remove ringFD from FDTable so ONLY the MM mappings keep the ring alive.
			writeBuf := h.scratch + 512
			if _, err := task.CopyOutBytes(writeBuf, []byte("mm-b2")); err != nil {
				return err
			}
			if err := putUserSQE(task, sqesAddr, 0, linux.IOUringSqe{
				Opcode:          linux.IORING_OP_WRITE,
				Flags:           linux.IOSQE_ASYNC,
				Fd:              blockFD,
				AddrOrSpliceOff: uint64(writeBuf),
				Len:             5,
				UserData:        302,
			}); err != nil {
				return err
			}
			if err := putUserU32(task, ringsAddr+hostarch.Addr(params.SqOff.Tail), 1); err != nil {
				return err
			}
			if n, _, err := ioUringEnterXplat(task, ioUringEnterNo, arch.SyscallArguments{
				{Value: uintptr(ringFD)}, {Value: 1},
			}); err != nil || n != 1 {
				return fmt.Errorf("submit blocking write = (%d, %v), want (1, nil)", n, err)
			}
			// Remove ringFD from FDTable so ONLY the MM mappings hold the ring.
			if file := task.FDTable().Remove(task, ringFD); file != nil {
				file.DecRef(task)
			}
			return nil
		})

		select {
		case <-entered:
		case <-time.After(2 * time.Second):
			t.Fatal("worker never entered blocking FSYNC")
		}

		h.k.Kill(linux.WaitStatusExit(0))
		h.k.WaitExited()
		close(release)

		deadline := time.Now().Add(2 * time.Second)
		for time.Now().Before(deadline) {
			if st := iouring.SandboxStats(h.k); st.Rings == 0 && st.Workers == 0 {
				return
			}
			time.Sleep(5 * time.Millisecond)
		}
		t.Fatal("Ring.Release deadlocked on worker goroutine via MM teardown")
	})
}

func TestIOUringDeferAndCoopWithEpollAndEventFD(t *testing.T) {
	for _, tc := range []struct {
		name      string
		flags     uint32
		deferMode bool
	}{
		{"defer_taskrun", linux.IORING_SETUP_SINGLE_ISSUER | linux.IORING_SETUP_DEFER_TASKRUN | linux.IORING_SETUP_TASKRUN_FLAG | linux.IORING_SETUP_NO_SQARRAY, true},
		{"coop_taskrun", linux.IORING_SETUP_COOP_TASKRUN | linux.IORING_SETUP_TASKRUN_FLAG | linux.IORING_SETUP_NO_SQARRAY, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := bootIOUringTestTask(t, "iouring-"+tc.name)
			var (
				ringFD    int32
				params    linux.IOUringParams
				ringsAddr hostarch.Addr
				sqesAddr  hostarch.Addr
				efdFD     int32
				epFD      int32
			)
			h.run(t, func(task *kernel.Task) error {
				var err error
				ringFD, params, ringsAddr, sqesAddr, err = setupRingForTask(task, h.scratch, 4, tc.flags, 0)
				if err != nil {
					return err
				}

				// Register eventfd on ring.
				efdFile, err := eventfd.New(task, h.k.VFS(), 0, false, linux.EFD_NONBLOCK)
				if err != nil {
					return err
				}
				defer efdFile.DecRef(task)
				efdFD, err = task.NewFDFrom(0, efdFile, kernel.FDFlags{})
				if err != nil {
					return err
				}
				efdArgAddr := h.scratch + 128
				if err := putUserU32(task, efdArgAddr, uint32(efdFD)); err != nil {
					return err
				}
				if _, _, err := ioUringRegisterXplat(task, ioUringRegisterNo, arch.SyscallArguments{
					{Value: uintptr(ringFD)}, {Value: linux.IORING_REGISTER_EVENTFD}, {Value: uintptr(efdArgAddr)}, {Value: 1},
				}); err != nil {
					return fmt.Errorf("REGISTER_EVENTFD: %w", err)
				}

				// Create epoll watching ringFD for EPOLLIN.
				epFDVal, _, err := EpollCreate1(task, 0, arch.SyscallArguments{{Value: 0}})
				if err != nil {
					return fmt.Errorf("EpollCreate1: %w", err)
				}
				epFD = int32(epFDVal)
				evAddr := h.scratch + 192
				var ev linux.EpollEvent
				ev.Events = linux.EPOLLIN
				ev.Data = [2]int32{ringFD, 0}
				if _, err := ev.CopyOut(task, evAddr); err != nil {
					return err
				}
				if _, _, err := EpollCtl(task, 0, arch.SyscallArguments{
					{Value: uintptr(epFD)}, {Value: linux.EPOLL_CTL_ADD}, {Value: uintptr(ringFD)}, {Value: uintptr(evAddr)},
				}); err != nil {
					return fmt.Errorf("EpollCtl: %w", err)
				}

				// Arm a pipe read.
				pipeFDsAddr := h.scratch + 256
				if err := pipe2(task, pipeFDsAddr, 0); err != nil {
					return err
				}
				var pipeFDsBuf [8]byte
				if _, err := task.CopyInBytes(pipeFDsAddr, pipeFDsBuf[:]); err != nil {
					return err
				}
				readFD := int32(hostarch.ByteOrder.Uint32(pipeFDsBuf[0:4]))
				writeFD := int32(hostarch.ByteOrder.Uint32(pipeFDsBuf[4:8]))
				wFile := task.GetFile(writeFD)
				defer wFile.DecRef(task)

				readBuf := h.scratch + 512
				if err := putUserSQE(task, sqesAddr, 0, linux.IOUringSqe{
					Opcode:          linux.IORING_OP_READ,
					Fd:              readFD,
					AddrOrSpliceOff: uint64(readBuf),
					Len:             16,
					UserData:        401,
				}); err != nil {
					return err
				}
				if err := putUserU32(task, ringsAddr+hostarch.Addr(params.SqOff.Tail), 1); err != nil {
					return err
				}
				if n, _, err := ioUringEnterXplat(task, ioUringEnterNo, arch.SyscallArguments{
					{Value: uintptr(ringFD)}, {Value: 1},
				}); err != nil || n != 1 {
					return fmt.Errorf("submit pipe read = (%d, %v), want (1, nil)", n, err)
				}

				// Write to pipe asynchronously while the task sleeps in EpollWait.
				sctx := h.k.SupervisorContext()
				wFile.IncRef()
				go func() {
					defer wFile.DecRef(sctx)
					time.Sleep(20 * time.Millisecond)
					_, _ = wFile.Write(sctx, usermem.BytesIOSequence([]byte("wake-ok")), vfs.WriteOptions{})
				}()

				outEvAddr := h.scratch + 640
				nEv, _, err := EpollWait(task, 0, arch.SyscallArguments{
					{Value: uintptr(epFD)}, {Value: uintptr(outEvAddr)}, {Value: 1}, {Value: 2000},
				})
				if !tc.deferMode && linuxerr.Equals(linuxerr.ErrInterrupted, err) {
					// COOP_TASKRUN interrupts a blocked owner independent of
					// pollers; wait for the async ring-poller wakeup and verify
					// readiness/eventfd after leaving this syscall turn.
					return nil
				}
				if err != nil || nEv != 1 {
					return fmt.Errorf("EpollWait(ringFD) = (%d, %v), want (1, nil)", nEv, err)
				}
				var gotEv linux.EpollEvent
				if _, err := gotEv.CopyIn(task, outEvAddr); err != nil {
					return err
				}
				if gotEv.Events&linux.EPOLLIN == 0 {
					return fmt.Errorf("EpollWait events = %#x, want EPOLLIN", gotEv.Events)
				}
				return nil
			})

			// In a real guest, runApp runs between the interrupted epoll_wait
			// and the retry (clearing interruptChan and running COOP TaskWork).
			// Verify epoll_wait returns EPOLLIN, eventfd is signaled, and the
			// CQE completes with the pipe bytes.
			h.run(t, func(task *kernel.Task) error {
				outEvAddr := h.scratch + 640
				nEv, _, err := EpollWait(task, 0, arch.SyscallArguments{
					{Value: uintptr(epFD)}, {Value: uintptr(outEvAddr)}, {Value: 1}, {Value: 2000},
				})
				if err != nil || nEv != 1 {
					return fmt.Errorf("EpollWait(ringFD) post-wake = (%d, %v), want (1, nil)", nEv, err)
				}
				var gotEv linux.EpollEvent
				if _, err := gotEv.CopyIn(task, outEvAddr); err != nil {
					return err
				}
				if gotEv.Events&linux.EPOLLIN == 0 {
					return fmt.Errorf("EpollWait post-wake events = %#x, want EPOLLIN", gotEv.Events)
				}

				// Eventfd must also have been signaled.
				efdFile := task.GetFile(efdFD)
				defer efdFile.DecRef(task)
				deadline := time.Now().Add(2 * time.Second)
				var efdOut [8]byte
				for {
					_, err := efdFile.Read(task, usermem.BytesIOSequence(efdOut[:]), vfs.ReadOptions{})
					if err == nil {
						break
					}
					if time.Now().After(deadline) {
						return fmt.Errorf("eventfd read after wake: %w", err)
					}
					time.Sleep(time.Millisecond)
				}
				if v := hostarch.ByteOrder.Uint64(efdOut[:]); v == 0 {
					return fmt.Errorf("eventfd value = 0, want > 0")
				}

				// Drain completion via GETEVENTS and confirm data.
				if _, err := ioUringEnterBounded(task, ringFD, 0, 1, 0, defaultTestEnterTimeout); err != nil {
					return fmt.Errorf("enter(GETEVENTS): %w", err)
				}
				cqe, err := getUserCQE(task, ringsAddr, params, 0)
				if err != nil {
					return err
				}
				if cqe.UserData != 401 || cqe.Res != 7 {
					return fmt.Errorf("cqe = %+v, want UserData=401 Res=7", cqe)
				}
				return nil
			})
		})
	}
}

func TestIOUringBatchIssueErrorDoesNotTruncate(t *testing.T) {
	h := bootIOUringTestTask(t, "iouring-m3-batch")
	h.run(t, func(task *kernel.Task) error {
		// No SUBMIT_ALL flag: issue-time EBADF must NOT stop the batch,
		// while SQE validation failure MUST stop the batch.
		ringFD, params, ringsAddr, sqesAddr, err := setupRingForTask(task, h.scratch, 8, linux.IORING_SETUP_NO_SQARRAY, 0)
		if err != nil {
			return err
		}

		// Batch 1: [READ bad fd=999, NOP] with to_submit=2 returns 2.
		if err := putUserSQE(task, sqesAddr, 0, linux.IOUringSqe{
			Opcode:          linux.IORING_OP_READ,
			Fd:              999,
			AddrOrSpliceOff: uint64(h.scratch + 512),
			Len:             16,
			UserData:        501,
		}); err != nil {
			return err
		}
		if err := putUserSQE(task, sqesAddr, 1, linux.IOUringSqe{
			Opcode:   linux.IORING_OP_NOP,
			UserData: 502,
		}); err != nil {
			return err
		}
		if err := putUserU32(task, ringsAddr+hostarch.Addr(params.SqOff.Tail), 2); err != nil {
			return err
		}
		n, _, err := ioUringEnterXplat(task, ioUringEnterNo, arch.SyscallArguments{
			{Value: uintptr(ringFD)}, {Value: 2},
		})
		if err != nil || n != 2 {
			return fmt.Errorf("[READ bad fd, NOP] enter = (%d, %v), want (2, nil)", n, err)
		}
		cqe0, err := getUserCQE(task, ringsAddr, params, 0)
		if err != nil {
			return err
		}
		cqe1, err := getUserCQE(task, ringsAddr, params, 1)
		if err != nil {
			return err
		}
		if cqe0.UserData != 501 || cqe0.Res != -int32(linuxerr.EBADF.Errno()) {
			return fmt.Errorf("cqe[0] = %+v, want UserData=501 Res=-EBADF", cqe0)
		}
		if cqe1.UserData != 502 || cqe1.Res != 0 {
			return fmt.Errorf("cqe[1] = %+v, want UserData=502 Res=0", cqe1)
		}

		// Batch 2: [invalid SQE flags, NOP] without SUBMIT_ALL stops at 1.
		if err := putUserSQE(task, sqesAddr, 2, linux.IOUringSqe{
			Opcode:   linux.IORING_OP_NOP,
			Flags:    0x80,
			UserData: 503,
		}); err != nil {
			return err
		}
		if err := putUserSQE(task, sqesAddr, 3, linux.IOUringSqe{
			Opcode:   linux.IORING_OP_NOP,
			UserData: 504,
		}); err != nil {
			return err
		}
		if err := putUserU32(task, ringsAddr+hostarch.Addr(params.SqOff.Tail), 4); err != nil {
			return err
		}
		n, _, err = ioUringEnterXplat(task, ioUringEnterNo, arch.SyscallArguments{
			{Value: uintptr(ringFD)}, {Value: 2},
		})
		if err != nil || n != 1 {
			return fmt.Errorf("[bad flags, NOP] enter = (%d, %v), want (1, nil)", n, err)
		}
		return nil
	})
}

func TestIOUringNonblockPipeArmsAndRWFNowaitReturnsEAGAIN(t *testing.T) {
	h := bootIOUringTestTask(t, "iouring-m4-nonblock")
	h.run(t, func(task *kernel.Task) error {
		ringFD, params, ringsAddr, sqesAddr, err := setupRingForTask(task, h.scratch, 8, linux.IORING_SETUP_NO_SQARRAY, 0)
		if err != nil {
			return err
		}
		pipeFDsAddr := h.scratch + 256
		if err := pipe2(task, pipeFDsAddr, linux.O_NONBLOCK); err != nil {
			return fmt.Errorf("pipe2(O_NONBLOCK): %w", err)
		}
		var pipeFDsBuf [8]byte
		if _, err := task.CopyInBytes(pipeFDsAddr, pipeFDsBuf[:]); err != nil {
			return err
		}
		readFD := int32(hostarch.ByteOrder.Uint32(pipeFDsBuf[0:4]))
		writeFD := int32(hostarch.ByteOrder.Uint32(pipeFDsBuf[4:8]))
		wFile := task.GetFile(writeFD)
		defer wFile.DecRef(task)

		// 1. READ on empty O_NONBLOCK pipe without RWF_NOWAIT arms poll instead
		// of posting -EAGAIN.
		readBuf := h.scratch + 512
		if err := putUserSQE(task, sqesAddr, 0, linux.IOUringSqe{
			Opcode:          linux.IORING_OP_READ,
			Fd:              readFD,
			AddrOrSpliceOff: uint64(readBuf),
			Len:             16,
			UserData:        601,
		}); err != nil {
			return err
		}
		if err := putUserU32(task, ringsAddr+hostarch.Addr(params.SqOff.Tail), 1); err != nil {
			return err
		}
		if n, _, err := ioUringEnterXplat(task, ioUringEnterNo, arch.SyscallArguments{
			{Value: uintptr(ringFD)}, {Value: 1},
		}); err != nil || n != 1 {
			return fmt.Errorf("submit O_NONBLOCK pipe read = (%d, %v), want (1, nil)", n, err)
		}
		if cqTail, err := getUserU32(task, ringsAddr+hostarch.Addr(params.CqOff.Tail)); err != nil || cqTail != 0 {
			return fmt.Errorf("cq.tail on empty O_NONBLOCK pipe = (%d, %v), want (0, nil)", cqTail, err)
		}

		// Write to the pipe and drain the armed read.
		if _, err := wFile.Write(task, usermem.BytesIOSequence([]byte("nonblock")), vfs.WriteOptions{}); err != nil {
			return err
		}
		if _, err := ioUringEnterBounded(task, ringFD, 0, 1, 0, defaultTestEnterTimeout); err != nil {
			return err
		}
		cqe0, err := getUserCQE(task, ringsAddr, params, 0)
		if err != nil {
			return err
		}
		if cqe0.UserData != 601 || cqe0.Res != 8 {
			return fmt.Errorf("O_NONBLOCK armed read cqe = %+v, want UserData=601 Res=8", cqe0)
		}

		// 2. READ with RWF_NOWAIT on the now-empty pipe returns -EAGAIN immediately.
		sqeNowait := linux.IOUringSqe{
			Opcode:          linux.IORING_OP_READ,
			Fd:              readFD,
			AddrOrSpliceOff: uint64(readBuf),
			Len:             16,
			UserData:        602,
		}
		var rawSQE [64]byte
		sqeNowait.MarshalBytes(rawSQE[:])
		hostarch.ByteOrder.PutUint32(rawSQE[28:32], rwfNowait)
		if _, err := task.CopyOutBytes(sqesAddr+64, rawSQE[:]); err != nil {
			return err
		}
		if err := putUserU32(task, ringsAddr+hostarch.Addr(params.SqOff.Tail), 2); err != nil {
			return err
		}
		if n, _, err := ioUringEnterXplat(task, ioUringEnterNo, arch.SyscallArguments{
			{Value: uintptr(ringFD)}, {Value: 1},
		}); err != nil || n != 1 {
			return fmt.Errorf("submit RWF_NOWAIT read = (%d, %v), want (1, nil)", n, err)
		}
		cqe1, err := getUserCQE(task, ringsAddr, params, 1)
		if err != nil {
			return err
		}
		if cqe1.UserData != 602 || cqe1.Res != -int32(linuxerr.EAGAIN.Errno()) {
			return fmt.Errorf("RWF_NOWAIT cqe = %+v, want UserData=602 Res=-EAGAIN", cqe1)
		}
		return nil
	})
}

func TestIOUringRLimitFSizeEISDIRWriteOnlyAndRingTarget(t *testing.T) {
	h := bootIOUringTestTask(t, "iouring-m1-m6")
	h.run(t, func(task *kernel.Task) error {
		ringFD, params, ringsAddr, sqesAddr, err := setupRingForTask(task, h.scratch, 8, linux.IORING_SETUP_NO_SQARRAY, 0)
		if err != nil {
			return err
		}

		root := task.FSContext().RootDirectory()
		defer root.DecRef(task)

		// 1. RLIMIT_FSIZE exceeded on inline and IOSQE_ASYNC write posts -EFBIG
		// and delivers SIGXFSZ.
		pop := &vfs.PathOperation{Root: root, Start: root, Path: fspath.Parse("/fsize")}
		fFile, err := h.k.VFS().OpenAt(task, task.Credentials(), pop, &vfs.OpenOptions{
			Flags: linux.O_CREAT | linux.O_RDWR | linux.O_TRUNC,
			Mode:  0o644,
		})
		if err != nil {
			return err
		}
		defer fFile.DecRef(task)
		fFD, err := task.NewFDFrom(0, fFile, kernel.FDFlags{})
		if err != nil {
			return err
		}

		// Block SIGXFSZ so we can observe it in task.PendingSignals without killing the task.
		task.SetSignalMask(linux.MakeSignalSet(linux.SIGXFSZ))
		task.Limits().SetUnchecked(limits.FileSize, limits.Limit{Cur: 16, Max: 16})

		writeBuf := h.scratch + 512
		if _, err := task.CopyOutBytes(writeBuf, bytes.Repeat([]byte("Z"), 32)); err != nil {
			return err
		}
		// Inline write past RLIMIT_FSIZE (offset 16, len 16).
		if err := putUserSQE(task, sqesAddr, 0, linux.IOUringSqe{
			Opcode:           linux.IORING_OP_WRITE,
			Fd:               fFD,
			OffOrAddrOrCmdOp: 16,
			AddrOrSpliceOff:  uint64(writeBuf),
			Len:              16,
			UserData:         701,
		}); err != nil {
			return err
		}
		// Worker (IOSQE_ASYNC) write past RLIMIT_FSIZE.
		if err := putUserSQE(task, sqesAddr, 1, linux.IOUringSqe{
			Opcode:           linux.IORING_OP_WRITE,
			Flags:            linux.IOSQE_ASYNC,
			Fd:               fFD,
			OffOrAddrOrCmdOp: 16,
			AddrOrSpliceOff:  uint64(writeBuf),
			Len:              16,
			UserData:         702,
		}); err != nil {
			return err
		}

		// 2. EISDIR on reading directory "/".
		dirFile, err := h.k.VFS().OpenAt(task, task.Credentials(), &vfs.PathOperation{
			Root: root, Start: root, Path: fspath.Parse("/"),
		}, &vfs.OpenOptions{Flags: linux.O_RDONLY | linux.O_DIRECTORY})
		if err != nil {
			return err
		}
		defer dirFile.DecRef(task)
		dirFD, err := task.NewFDFrom(0, dirFile, kernel.FDFlags{})
		if err != nil {
			return err
		}
		if err := putUserSQE(task, sqesAddr, 2, linux.IOUringSqe{
			Opcode:          linux.IORING_OP_READ,
			Fd:              dirFD,
			AddrOrSpliceOff: uint64(writeBuf),
			Len:             16,
			UserData:        703,
		}); err != nil {
			return err
		}

		// 3. EBADF on reading a write-only file descriptor.
		woFile, err := h.k.VFS().OpenAt(task, task.Credentials(), &vfs.PathOperation{
			Root: root, Start: root, Path: fspath.Parse("/wonly"),
		}, &vfs.OpenOptions{Flags: linux.O_CREAT | linux.O_WRONLY, Mode: 0o644})
		if err != nil {
			return err
		}
		defer woFile.DecRef(task)
		woFD, err := task.NewFDFrom(0, woFile, kernel.FDFlags{})
		if err != nil {
			return err
		}
		if err := putUserSQE(task, sqesAddr, 3, linux.IOUringSqe{
			Opcode:          linux.IORING_OP_READ,
			Fd:              woFD,
			AddrOrSpliceOff: uint64(writeBuf),
			Len:             16,
			UserData:        704,
		}); err != nil {
			return err
		}

		// 4. m6: READ | IOSQE_ASYNC targeting a fresh ring's own fd (with an
		// empty CQ so Readiness is 0) returns -EINVAL immediately instead of
		// arming on itself and leaking a reference cycle.
		selfFD, selfParams, selfRingsAddr, selfSQEsAddr, err := setupRingForTask(task, h.scratch+1536, 4, linux.IORING_SETUP_NO_SQARRAY, 0)
		if err != nil {
			return err
		}
		if err := putUserSQE(task, selfSQEsAddr, 0, linux.IOUringSqe{
			Opcode:          linux.IORING_OP_READ,
			Flags:           linux.IOSQE_ASYNC,
			Fd:              selfFD,
			AddrOrSpliceOff: uint64(writeBuf),
			Len:             16,
			UserData:        705,
		}); err != nil {
			return err
		}
		if err := putUserU32(task, selfRingsAddr+hostarch.Addr(selfParams.SqOff.Tail), 1); err != nil {
			return err
		}
		if n, _, err := ioUringEnterXplat(task, ioUringEnterNo, arch.SyscallArguments{
			{Value: uintptr(selfFD)}, {Value: 1},
		}); err != nil || n != 1 {
			return fmt.Errorf("submit READ|ASYNC on self ringFD = (%d, %v), want (1, nil)", n, err)
		}
		selfCQE, err := getUserCQE(task, selfRingsAddr, selfParams, 0)
		if err != nil {
			return err
		}
		if selfCQE.UserData != 705 || selfCQE.Res != -int32(linuxerr.EINVAL.Errno()) {
			return fmt.Errorf("READ|ASYNC on self ringFD cqe = %+v, want UserData=705 Res=-EINVAL (%d)", selfCQE, -int32(linuxerr.EINVAL.Errno()))
		}

		if err := putUserU32(task, ringsAddr+hostarch.Addr(params.SqOff.Tail), 4); err != nil {
			return err
		}
		if n, err := ioUringEnterBounded(task, ringFD, 4, 4, 0, defaultTestEnterTimeout); err != nil || n != 4 {
			return fmt.Errorf("submit 4 error cases = (%d, %v), want (4, nil)", n, err)
		}

		gotByUD := make(map[uint64]int32, 4)
		for i := range uint32(4) {
			cqe, err := getUserCQE(task, ringsAddr, params, i)
			if err != nil {
				return err
			}
			gotByUD[cqe.UserData] = cqe.Res
		}
		if got := gotByUD[701]; got != -int32(linuxerr.EFBIG.Errno()) {
			return fmt.Errorf("inline RLIMIT_FSIZE Res = %d, want -EFBIG (%d)", got, -int32(linuxerr.EFBIG.Errno()))
		}
		if got := gotByUD[702]; got != -int32(linuxerr.EFBIG.Errno()) {
			return fmt.Errorf("worker RLIMIT_FSIZE Res = %d, want -EFBIG (%d)", got, -int32(linuxerr.EFBIG.Errno()))
		}
		if task.PendingSignals()&linux.MakeSignalSet(linux.SIGXFSZ) == 0 {
			return fmt.Errorf("SIGXFSZ not pending after RLIMIT_FSIZE write (pending=%#x)", task.PendingSignals())
		}
		if got := gotByUD[703]; got != -int32(linuxerr.EISDIR.Errno()) {
			return fmt.Errorf("EISDIR Res = %d, want -EISDIR (%d)", got, -int32(linuxerr.EISDIR.Errno()))
		}
		if got := gotByUD[704]; got != -int32(linuxerr.EBADF.Errno()) {
			return fmt.Errorf("write-only READ Res = %d, want -EBADF (%d)", got, -int32(linuxerr.EBADF.Errno()))
		}

		// Close both ring FDs and unmap regions; confirm zero reference cycle leaks.
		page := uint64(hostarch.PageSize)
		for _, r := range []struct {
			fd    int32
			rings hostarch.Addr
			sqes  hostarch.Addr
		}{
			{ringFD, ringsAddr, sqesAddr},
			{selfFD, selfRingsAddr, selfSQEsAddr},
		} {
			if err := task.MemoryManager().MUnmap(task, r.rings, page); err != nil {
				return err
			}
			if err := task.MemoryManager().MUnmap(task, r.sqes, page); err != nil {
				return err
			}
			if file := task.FDTable().Remove(task, r.fd); file != nil {
				file.DecRef(task)
			}
		}
		if st := iouring.SandboxStats(h.k); st.Rings != 0 || st.Workers != 0 {
			return fmt.Errorf("rings still active after ring close (possible ring-on-ring leak): %+v", st)
		}
		return nil
	})
}

func TestIOUringCurPosConcurrentWithReadWriteSyscalls(t *testing.T) {
	h := bootIOUringTestTask(t, "iouring-curpos-concurrent")
	h.run(t, func(task *kernel.Task) error {
		ringFD, params, ringsAddr, sqesAddr, err := setupRingForTask(task, h.scratch, 16, linux.IORING_SETUP_NO_SQARRAY, 0)
		if err != nil {
			return err
		}
		root := task.FSContext().RootDirectory()
		defer root.DecRef(task)
		file, err := h.k.VFS().OpenAt(task, task.Credentials(), &vfs.PathOperation{
			Root: root, Start: root, Path: fspath.Parse("/curpos"),
		}, &vfs.OpenOptions{Flags: linux.O_CREAT | linux.O_RDWR | linux.O_TRUNC, Mode: 0o644})
		if err != nil {
			return err
		}
		defer file.DecRef(task)
		fileFD, err := task.NewFDFrom(0, file, kernel.FDFlags{})
		if err != nil {
			return err
		}

		// Submit 8 async RW_CUR_POS writes while a goroutine concurrently
		// writes 8 chunks via file.Write on the same FileDescription.
		bufAddr := h.scratch + 512
		if _, err := task.CopyOutBytes(bufAddr, []byte("UUUU")); err != nil {
			return err
		}
		for i := range uint32(8) {
			if err := putUserSQE(task, sqesAddr, i, linux.IOUringSqe{
				Opcode:           linux.IORING_OP_WRITE,
				Flags:            linux.IOSQE_ASYNC,
				Fd:               fileFD,
				OffOrAddrOrCmdOp: ^uint64(0),
				AddrOrSpliceOff:  uint64(bufAddr),
				Len:              4,
				UserData:         uint64(800 + i),
			}); err != nil {
				return err
			}
		}
		if err := putUserU32(task, ringsAddr+hostarch.Addr(params.SqOff.Tail), 8); err != nil {
			return err
		}

		sctx := h.k.SupervisorContext()
		file.IncRef()
		errCh := make(chan error, 1)
		go func() {
			defer file.DecRef(sctx)
			for range 8 {
				if n, err := file.Write(sctx, usermem.BytesIOSequence([]byte("SSSS")), vfs.WriteOptions{}); err != nil || n != 4 {
					errCh <- fmt.Errorf("concurrent file.Write = (%d, %v)", n, err)
					return
				}
			}
			errCh <- nil
		}()

		if n, err := ioUringEnterBounded(task, ringFD, 8, 8, 0, defaultTestEnterTimeout); err != nil || n != 8 {
			return fmt.Errorf("enter 8 async writes = (%d, %v), want (8, nil)", n, err)
		}
		select {
		case err := <-errCh:
			if err != nil {
				return err
			}
		case <-time.After(5 * time.Second):
			return fmt.Errorf("timed out waiting for concurrent file.Write goroutine")
		}
		pos, err := file.Seek(task, 0, linux.SEEK_CUR)
		if err != nil {
			return err
		}
		if pos != 64 {
			return fmt.Errorf("file offset after 16x4 concurrent writes = %d, want 64", pos)
		}

		// Reset offset to 0 and race 8 async RW_CUR_POS reads against 8 concurrent file.Read calls.
		if _, err := file.Seek(task, 0, linux.SEEK_SET); err != nil {
			return err
		}
		if err := putUserU32(task, ringsAddr+hostarch.Addr(params.CqOff.Head), 8); err != nil {
			return err
		}
		readBase := h.scratch + 1024
		for i := range uint32(8) {
			if err := putUserSQE(task, sqesAddr, 8+i, linux.IOUringSqe{
				Opcode:           linux.IORING_OP_READ,
				Flags:            linux.IOSQE_ASYNC,
				Fd:               fileFD,
				OffOrAddrOrCmdOp: ^uint64(0),
				AddrOrSpliceOff:  uint64(readBase + hostarch.Addr(i*8)),
				Len:              4,
				UserData:         uint64(900 + i),
			}); err != nil {
				return err
			}
		}
		if err := putUserU32(task, ringsAddr+hostarch.Addr(params.SqOff.Tail), 16); err != nil {
			return err
		}

		file.IncRef()
		go func() {
			defer file.DecRef(sctx)
			var tmp [4]byte
			for range 8 {
				if n, err := file.Read(sctx, usermem.BytesIOSequence(tmp[:]), vfs.ReadOptions{}); err != nil || n != 4 {
					errCh <- fmt.Errorf("concurrent file.Read = (%d, %v)", n, err)
					return
				}
			}
			errCh <- nil
		}()
		if n, err := ioUringEnterBounded(task, ringFD, 8, 8, 0, defaultTestEnterTimeout); err != nil || n != 8 {
			return fmt.Errorf("enter 8 async reads = (%d, %v), want (8, nil)", n, err)
		}
		select {
		case err := <-errCh:
			if err != nil {
				return err
			}
		case <-time.After(5 * time.Second):
			return fmt.Errorf("timed out waiting for concurrent file.Read goroutine")
		}
		pos, err = file.Seek(task, 0, linux.SEEK_CUR)
		if err != nil {
			return err
		}
		if pos != 64 {
			return fmt.Errorf("file offset after 16x4 concurrent reads = %d, want 64", pos)
		}
		return nil
	})
}

func TestIOUringSingleIssuerBindingAndWaitOnly(t *testing.T) {
	h := bootIOUringTestTask(t, "iouring-m2-single-issuer")
	h.run(t, func(task *kernel.Task) error {
		// 1. SINGLE_ISSUER without R_DISABLED binds creator task at setup time.
		ringFD, params, ringsAddr, sqesAddr, err := setupRingForTask(task, h.scratch, 4, linux.IORING_SETUP_SINGLE_ISSUER|linux.IORING_SETUP_NO_SQARRAY, 0)
		if err != nil {
			return err
		}
		file := task.GetFile(ringFD)
		defer file.DecRef(task)
		ring, ok := iouring.FromFile(file)
		if !ok {
			return fmt.Errorf("FromFile failed")
		}
		otherTask := new(kernel.Task)

		// Another task submitting BEFORE creator ever enters must fail with EEXIST.
		if _, err := ring.Submit(otherTask, 1); !linuxerr.Equals(linuxerr.EEXIST, err) {
			return fmt.Errorf("otherTask Submit before creator enter = %w, want EEXIST", err)
		}
		// Another task calling Wait (non-DEFER_TASKRUN) is allowed.
		if err := ring.Wait(otherTask, iouring.WaitSpec{MinComplete: 0}); err != nil {
			return fmt.Errorf("otherTask Wait on non-DEFER ring = %w, want nil", err)
		}
		// Creator task submits normally.
		if err := putUserSQE(task, sqesAddr, 0, linux.IOUringSqe{Opcode: linux.IORING_OP_NOP, UserData: 1}); err != nil {
			return err
		}
		if err := putUserU32(task, ringsAddr+hostarch.Addr(params.SqOff.Tail), 1); err != nil {
			return err
		}
		if n, err := ring.Submit(task, 1); err != nil || n != 1 {
			return fmt.Errorf("creator Submit = (%d, %w), want (1, nil)", n, err)
		}

		// 2. SINGLE_ISSUER | R_DISABLED binds the enabler task on ENABLE_RINGS.
		disFD, _, _, _, err := setupRingForTask(task, h.scratch+512, 4, linux.IORING_SETUP_SINGLE_ISSUER|linux.IORING_SETUP_R_DISABLED|linux.IORING_SETUP_NO_SQARRAY, 0)
		if err != nil {
			return err
		}
		disFile := task.GetFile(disFD)
		defer disFile.DecRef(task)
		disRing, _ := iouring.FromFile(disFile)
		if _, err := disRing.Register(otherTask, linux.IORING_REGISTER_ENABLE_RINGS, 0, 0); err != nil {
			return fmt.Errorf("otherTask ENABLE_RINGS: %w", err)
		}
		if _, err := disRing.Submit(task, 1); !linuxerr.Equals(linuxerr.EEXIST, err) {
			return fmt.Errorf("creator Submit after otherTask enabled = %w, want EEXIST", err)
		}
		if _, err := disRing.Submit(otherTask, 0); err != nil {
			return fmt.Errorf("enabler Submit(0) = %w, want nil", err)
		}

		// 3. SINGLE_ISSUER | DEFER_TASKRUN rejects Wait from another task with EEXIST.
		defFD, _, _, _, err := setupRingForTask(task, h.scratch+1024, 4, linux.IORING_SETUP_SINGLE_ISSUER|linux.IORING_SETUP_DEFER_TASKRUN|linux.IORING_SETUP_NO_SQARRAY, 0)
		if err != nil {
			return err
		}
		defFile := task.GetFile(defFD)
		defer defFile.DecRef(task)
		defRing, _ := iouring.FromFile(defFile)
		if err := defRing.Wait(otherTask, iouring.WaitSpec{MinComplete: 0}); !linuxerr.Equals(linuxerr.EEXIST, err) {
			return fmt.Errorf("otherTask Wait on DEFER_TASKRUN ring = %w, want EEXIST", err)
		}
		return nil
	})
}

func TestIOUringBlockedPipeWritesHoldNoWorkerSlot(t *testing.T) {
	h := bootIOUringTestTask(t, "iouring-n2-no-worker-slot")
	if err := iouring.SetLimits(h.k, iouring.Limits{MaxWorkers: 1}); err != nil {
		t.Fatalf("SetLimits: %v", err)
	}
	var (
		ringFD    int32
		params    linux.IOUringParams
		ringsAddr hostarch.Addr
		sqesAddr  hostarch.Addr
		readFD    int32
		writeBuf  hostarch.Addr
		tsAddr    hostarch.Addr
		extAddr   hostarch.Addr
	)
	h.run(t, func(task *kernel.Task) error {
		var err error
		ringFD, params, ringsAddr, sqesAddr, err = setupRingForTask(task, h.scratch, 8, linux.IORING_SETUP_NO_SQARRAY, 0)
		if err != nil {
			return err
		}

		// Fill a real pipe to max-1 bytes.
		pipeFDsAddr := h.scratch + 256
		if err := pipe2(task, pipeFDsAddr, linux.O_NONBLOCK); err != nil {
			return err
		}
		var pipeFDsBuf [8]byte
		if _, err := task.CopyInBytes(pipeFDsAddr, pipeFDsBuf[:]); err != nil {
			return err
		}
		readFD = int32(hostarch.ByteOrder.Uint32(pipeFDsBuf[0:4]))
		writeFD := int32(hostarch.ByteOrder.Uint32(pipeFDsBuf[4:8]))
		rFile := task.GetFile(readFD)
		wFile := task.GetFile(writeFD)
		defer rFile.DecRef(task)
		defer wFile.DecRef(task)

		chunk := make([]byte, 4096)
		for {
			_, err := wFile.Write(task, usermem.BytesIOSequence(chunk), vfs.WriteOptions{})
			if linuxerr.Equals(linuxerr.ErrWouldBlock, err) {
				break
			}
			if err != nil {
				return err
			}
		}
		var one [1]byte
		if _, err := rFile.Read(task, usermem.BytesIOSequence(one[:]), vfs.ReadOptions{}); err != nil {
			return err
		}

		// Submit a 64-byte atomic pipe write.
		writeBuf = h.scratch + 512
		if _, err := task.CopyOutBytes(writeBuf, bytes.Repeat([]byte("P"), 64)); err != nil {
			return err
		}
		if err := putUserSQE(task, sqesAddr, 0, linux.IOUringSqe{
			Opcode:          linux.IORING_OP_WRITE,
			Fd:              writeFD,
			AddrOrSpliceOff: uint64(writeBuf),
			Len:             64,
			UserData:        1001,
		}); err != nil {
			return err
		}
		if err := putUserU32(task, ringsAddr+hostarch.Addr(params.SqOff.Tail), 1); err != nil {
			return err
		}
		if n, _, err := ioUringEnterXplat(task, ioUringEnterNo, arch.SyscallArguments{
			{Value: uintptr(ringFD)}, {Value: 1},
		}); err != nil || n != 1 {
			return fmt.Errorf("submit pipe write = (%d, %v), want (1, nil)", n, err)
		}

		tsAddr = h.scratch + 768
		extAddr = h.scratch + 832
		var extBuf [24]byte
		extArg := linux.IOUringGeteventsArg{Ts: uint64(tsAddr)}
		extArg.MarshalBytes(extBuf[:])
		if _, err := task.CopyOutBytes(extAddr, extBuf[:]); err != nil {
			return err
		}
		return nil
	})

	// Trigger 12 real NotifyEvent retries that still return ErrWouldBlock across
	// real runApp turns; the request must stay Armed with zero worker slots held.
	for range 12 {
		h.run(t, func(task *kernel.Task) error {
			rFile := task.GetFile(readFD)
			defer rFile.DecRef(task)
			var one [1]byte
			_, err := rFile.Read(task, usermem.BytesIOSequence(one[:]), vfs.ReadOptions{})
			return err
		})
	}

	// With MaxWorkers=1, an IOSQE_ASYNC regular-file write MUST run and
	// complete immediately while the pipe write remains parked.
	h.run(t, func(task *kernel.Task) error {
		root := task.FSContext().RootDirectory()
		defer root.DecRef(task)
		regFile, err := h.k.VFS().OpenAt(task, task.Credentials(), &vfs.PathOperation{
			Root: root, Start: root, Path: fspath.Parse("/n2-worker-ok"),
		}, &vfs.OpenOptions{Flags: linux.O_CREAT | linux.O_RDWR | linux.O_TRUNC, Mode: 0o644})
		if err != nil {
			return err
		}
		defer regFile.DecRef(task)
		regFD, err := task.NewFDFrom(0, regFile, kernel.FDFlags{})
		if err != nil {
			return err
		}
		if err := putUserSQE(task, sqesAddr, 1, linux.IOUringSqe{
			Opcode:          linux.IORING_OP_WRITE,
			Flags:           linux.IOSQE_ASYNC,
			Fd:              regFD,
			AddrOrSpliceOff: uint64(writeBuf),
			Len:             8,
			UserData:        1002,
		}); err != nil {
			return err
		}
		if err := putUserU32(task, ringsAddr+hostarch.Addr(params.SqOff.Tail), 2); err != nil {
			return err
		}
		waitTS := linux.Timespec{Sec: 0, Nsec: int64(500 * time.Millisecond)}
		if _, err := waitTS.CopyOut(task, tsAddr); err != nil {
			return err
		}
		if n, _, err := ioUringEnterXplat(task, ioUringEnterNo, arch.SyscallArguments{
			{Value: uintptr(ringFD)}, {Value: 1}, {Value: 0}, {Value: 0},
		}); err != nil || n != 1 {
			return fmt.Errorf("submit async file write = (%d, %v), want (1, nil)", n, err)
		}
		if _, _, err := ioUringEnterXplat(task, ioUringEnterNo, arch.SyscallArguments{
			{Value: uintptr(ringFD)}, {Value: 0}, {Value: 1},
			{Value: linux.IORING_ENTER_GETEVENTS | linux.IORING_ENTER_EXT_ARG},
			{Value: uintptr(extAddr)}, {Value: 24},
		}); err != nil {
			return fmt.Errorf("IOSQE_ASYNC file write starved under MaxWorkers=1: %w", err)
		}
		cqe0, err := getUserCQE(task, ringsAddr, params, 0)
		if err != nil {
			return err
		}
		if cqe0.UserData != 1002 || cqe0.Res != 8 {
			return fmt.Errorf("async file write cqe = %+v, want UserData=1002 Res=8", cqe0)
		}
		return putUserU32(task, ringsAddr+hostarch.Addr(params.CqOff.Head), 1)
	})

	// Drain 128 bytes from the pipe and confirm the parked pipe write finishes.
	h.run(t, func(task *kernel.Task) error {
		rFile := task.GetFile(readFD)
		defer rFile.DecRef(task)
		drain := make([]byte, 128)
		_, err := rFile.Read(task, usermem.BytesIOSequence(drain), vfs.ReadOptions{})
		return err
	})
	h.run(t, func(task *kernel.Task) error {
		if _, _, err := ioUringEnterXplat(task, ioUringEnterNo, arch.SyscallArguments{
			{Value: uintptr(ringFD)}, {Value: 0}, {Value: 1},
			{Value: linux.IORING_ENTER_GETEVENTS | linux.IORING_ENTER_EXT_ARG},
			{Value: uintptr(extAddr)}, {Value: 24},
		}); err != nil {
			return fmt.Errorf("wait parked pipe write: %w", err)
		}
		cqe1, err := getUserCQE(task, ringsAddr, params, 1)
		if err != nil {
			return err
		}
		if cqe1.UserData != 1001 || cqe1.Res != 64 {
			return fmt.Errorf("parked pipe write cqe = %+v, want UserData=1001 Res=64", cqe1)
		}
		return nil
	})
}

func TestIOUringCoopWakesBlockedOwnerWithReaperAndEventFD(t *testing.T) {
	h := bootIOUringTestTask(t, "iouring-m2-coop-reaper")
	h.run(t, func(task *kernel.Task) error {
		ringFD, params, ringsAddr, sqesAddr, err := setupRingForTask(
			task, h.scratch, 4,
			linux.IORING_SETUP_COOP_TASKRUN|linux.IORING_SETUP_NO_SQARRAY, 0,
		)
		if err != nil {
			return err
		}
		ringFile := task.GetFile(ringFD)
		defer ringFile.DecRef(task)

		// Register BOTH an eventfd and an external cqQueue waiter (simulating a
		// reaper thread waiting in io_uring_enter(GETEVENTS)).
		efdFile, err := eventfd.New(task, h.k.VFS(), 0, false, linux.EFD_NONBLOCK)
		if err != nil {
			return err
		}
		defer efdFile.DecRef(task)
		efdFD, err := task.NewFDFrom(0, efdFile, kernel.FDFlags{})
		if err != nil {
			return err
		}
		efdArgAddr := h.scratch + 128
		if err := putUserU32(task, efdArgAddr, uint32(efdFD)); err != nil {
			return err
		}
		if _, _, err := ioUringRegisterXplat(task, ioUringRegisterNo, arch.SyscallArguments{
			{Value: uintptr(ringFD)}, {Value: linux.IORING_REGISTER_EVENTFD}, {Value: uintptr(efdArgAddr)}, {Value: 1},
		}); err != nil {
			return err
		}
		reaperEntry, _ := waiter.NewChannelEntry(waiter.ReadableEvents)
		if err := ringFile.EventRegister(&reaperEntry); err != nil {
			return err
		}
		defer ringFile.EventUnregister(&reaperEntry)

		pipeFDsAddr := h.scratch + 256
		if err := pipe2(task, pipeFDsAddr, 0); err != nil {
			return err
		}
		var pipeFDsBuf [8]byte
		if _, err := task.CopyInBytes(pipeFDsAddr, pipeFDsBuf[:]); err != nil {
			return err
		}
		readFD := int32(hostarch.ByteOrder.Uint32(pipeFDsBuf[0:4]))
		writeFD := int32(hostarch.ByteOrder.Uint32(pipeFDsBuf[4:8]))
		wFile := task.GetFile(writeFD)
		defer wFile.DecRef(task)

		readBuf := h.scratch + 512
		if err := putUserSQE(task, sqesAddr, 0, linux.IOUringSqe{
			Opcode:          linux.IORING_OP_READ,
			Fd:              readFD,
			AddrOrSpliceOff: uint64(readBuf),
			Len:             16,
			UserData:        1101,
		}); err != nil {
			return err
		}
		if err := putUserU32(task, ringsAddr+hostarch.Addr(params.SqOff.Tail), 1); err != nil {
			return err
		}
		if n, _, err := ioUringEnterXplat(task, ioUringEnterNo, arch.SyscallArguments{
			{Value: uintptr(ringFD)}, {Value: 1},
		}); err != nil || n != 1 {
			return fmt.Errorf("arm read = (%d, %v), want (1, nil)", n, err)
		}

		// 1. Blocked-owner case: owner sleeps in an unrelated interruptible
		// block while a reaper sits on cqQueue and an eventfd is registered.
		sctx := h.k.SupervisorContext()
		wFile.IncRef()
		go func() {
			defer wFile.DecRef(sctx)
			time.Sleep(20 * time.Millisecond)
			_, _ = wFile.Write(sctx, usermem.BytesIOSequence([]byte("coop-wake")), vfs.WriteOptions{})
		}()
		neverCh := make(chan struct{})
		deadline := h.k.MonotonicClock().Now().Add(2 * time.Second)
		if err := task.BlockWithDeadline(neverCh, true, deadline); !linuxerr.Equals(linuxerr.ErrInterrupted, err) {
			return fmt.Errorf("blocked COOP owner err = %v, want ErrInterrupted", err)
		}

		// 2. About-to-block (RunningSys) case: arm a second read, write from a
		// goroutine while owner is in RunningSys (before calling Block), and
		// verify the subsequent BlockWithDeadline returns ErrInterrupted immediately.
		if _, err := ioUringEnterBounded(task, ringFD, 0, 1, 0, defaultTestEnterTimeout); err != nil {
			return err
		}
		if err := putUserU32(task, ringsAddr+hostarch.Addr(params.CqOff.Head), 1); err != nil {
			return err
		}
		if err := putUserSQE(task, sqesAddr, 1, linux.IOUringSqe{
			Opcode:          linux.IORING_OP_READ,
			Fd:              readFD,
			AddrOrSpliceOff: uint64(readBuf),
			Len:             16,
			UserData:        1102,
		}); err != nil {
			return err
		}
		if err := putUserU32(task, ringsAddr+hostarch.Addr(params.SqOff.Tail), 2); err != nil {
			return err
		}
		if n, _, err := ioUringEnterXplat(task, ioUringEnterNo, arch.SyscallArguments{
			{Value: uintptr(ringFD)}, {Value: 1},
		}); err != nil || n != 1 {
			return err
		}
		wrote := make(chan struct{})
		wFile.IncRef()
		go func() {
			defer wFile.DecRef(sctx)
			_, _ = wFile.Write(sctx, usermem.BytesIOSequence([]byte("sys-wake")), vfs.WriteOptions{})
			close(wrote)
		}()
		select {
		case <-wrote:
		case <-time.After(5 * time.Second):
			return fmt.Errorf("timed out waiting for pipe write goroutine")
		}
		deadline = h.k.MonotonicClock().Now().Add(2 * time.Second)
		if err := task.BlockWithDeadline(neverCh, true, deadline); !linuxerr.Equals(linuxerr.ErrInterrupted, err) {
			return fmt.Errorf("about-to-block COOP owner err = %v, want ErrInterrupted", err)
		}
		return nil
	})
}

func TestIOUringDrainExceedingMaxPassSelfSignalsWait(t *testing.T) {
	h := bootIOUringTestTask(t, "iouring-n3-drain-selfsig")
	h.run(t, func(task *kernel.Task) error {
		const ringACount = 1050 // Exceeds 4 * maxDrainPass (1024) so Ring B times out with ETIME unless requeueRemainder self-signals enterWakeCh.
		flags := uint32(linux.IORING_SETUP_SINGLE_ISSUER | linux.IORING_SETUP_DEFER_TASKRUN | linux.IORING_SETUP_NO_SQARRAY)
		ringAFD, paramsA, ringsAAddr, sqesAAddr, err := setupRingForTask(
			task, h.scratch, 2048, flags|linux.IORING_SETUP_CQSIZE, 2048,
		)
		if err != nil {
			return err
		}
		ringBFD, paramsB, ringsBAddr, sqesBAddr, err := setupRingForTask(
			task, h.scratch+128, 4, flags, 0,
		)
		if err != nil {
			return err
		}

		pipeFDsAddr := h.scratch + 256
		if err := pipe2(task, pipeFDsAddr, 0); err != nil {
			return err
		}
		var pipeFDsBuf [8]byte
		if _, err := task.CopyInBytes(pipeFDsAddr, pipeFDsBuf[:]); err != nil {
			return err
		}
		readFD := int32(hostarch.ByteOrder.Uint32(pipeFDsBuf[0:4]))
		writeFD := int32(hostarch.ByteOrder.Uint32(pipeFDsBuf[4:8]))
		wFile := task.GetFile(writeFD)
		defer wFile.DecRef(task)

		// Arm 780 reads on Ring A, then 1 read on Ring B (last in tc.deferred).
		readBuf := h.scratch + 512
		for i := range uint32(ringACount) {
			if err := putUserSQE(task, sqesAAddr, i, linux.IOUringSqe{
				Opcode:          linux.IORING_OP_READ,
				Fd:              readFD,
				AddrOrSpliceOff: uint64(readBuf),
				Len:             1,
				UserData:        uint64(2000 + i),
			}); err != nil {
				return err
			}
		}
		if err := putUserU32(task, ringsAAddr+hostarch.Addr(paramsA.SqOff.Tail), ringACount); err != nil {
			return err
		}
		if n, _, err := ioUringEnterXplat(task, ioUringEnterNo, arch.SyscallArguments{
			{Value: uintptr(ringAFD)}, {Value: ringACount},
		}); err != nil || n != ringACount {
			return fmt.Errorf("arm %d Ring A reads = (%d, %v), want (%d, nil)", ringACount, n, err, ringACount)
		}

		if err := putUserSQE(task, sqesBAddr, 0, linux.IOUringSqe{
			Opcode:          linux.IORING_OP_READ,
			Fd:              readFD,
			AddrOrSpliceOff: uint64(readBuf),
			Len:             1,
			UserData:        2999,
		}); err != nil {
			return err
		}
		if err := putUserU32(task, ringsBAddr+hostarch.Addr(paramsB.SqOff.Tail), 1); err != nil {
			return err
		}
		if n, _, err := ioUringEnterXplat(task, ioUringEnterNo, arch.SyscallArguments{
			{Value: uintptr(ringBFD)}, {Value: 1},
		}); err != nil || n != 1 {
			return fmt.Errorf("arm Ring B read = (%d, %v), want (1, nil)", n, err)
		}

		// Queue all 781 items into tc.deferred BEFORE calling Ring B.Wait so no
		// concurrent enqueue can send on ch; draining past 3*maxDrainPass must
		// rely on requeueRemainder self-signaling enterWakeCh.
		if _, err := wFile.Write(task, usermem.BytesIOSequence(bytes.Repeat([]byte("X"), ringACount+1)), vfs.WriteOptions{}); err != nil {
			return err
		}

		tsAddr := h.scratch + 768
		extAddr := h.scratch + 832
		ts := linux.Timespec{Sec: 0, Nsec: int64(300 * time.Millisecond)}
		if _, err := ts.CopyOut(task, tsAddr); err != nil {
			return err
		}
		var extBuf [24]byte
		extArg := linux.IOUringGeteventsArg{Ts: uint64(tsAddr)}
		extArg.MarshalBytes(extBuf[:])
		if _, err := task.CopyOutBytes(extAddr, extBuf[:]); err != nil {
			return err
		}
		if _, _, err := ioUringEnterXplat(task, ioUringEnterNo, arch.SyscallArguments{
			{Value: uintptr(ringBFD)}, {Value: 0}, {Value: 1},
			{Value: linux.IORING_ENTER_GETEVENTS | linux.IORING_ENTER_EXT_ARG},
			{Value: uintptr(extAddr)}, {Value: 24},
		}); err != nil {
			return fmt.Errorf("Ring B Wait stalled across maxDrainPass: %w", err)
		}
		cqeB, err := getUserCQE(task, ringsBAddr, paramsB, 0)
		if err != nil {
			return err
		}
		if cqeB.UserData != 2999 || cqeB.Res != 1 {
			return fmt.Errorf("Ring B cqe = %+v, want UserData=2999 Res=1", cqeB)
		}
		return nil
	})
}

func TestIOUringEventFDTwoConsumersNoLostWakeup(t *testing.T) {
	h := bootIOUringTestTask(t, "iouring-n1-eventfd-two-consumers")
	h.run(t, func(task *kernel.Task) error {
		ringFD, params, ringsAddr, sqesAddr, err := setupRingForTask(
			task, h.scratch, 8,
			linux.IORING_SETUP_SINGLE_ISSUER|linux.IORING_SETUP_DEFER_TASKRUN|linux.IORING_SETUP_NO_SQARRAY, 0,
		)
		if err != nil {
			return err
		}
		efdFile, err := eventfd.New(task, h.k.VFS(), 0, false, linux.EFD_NONBLOCK)
		if err != nil {
			return err
		}
		defer efdFile.DecRef(task)
		efd := efdFile.Impl().(*eventfd.EventFileDescription)
		efdFD, err := task.NewFDFrom(0, efdFile, kernel.FDFlags{})
		if err != nil {
			return err
		}

		readBuf := h.scratch + 512
		tsAddr := h.scratch + 768
		extAddr := h.scratch + 832
		ts := linux.Timespec{Sec: 2}
		if _, err := ts.CopyOut(task, tsAddr); err != nil {
			return err
		}
		var extBuf [24]byte
		extArg := linux.IOUringGeteventsArg{Ts: uint64(tsAddr)}
		extArg.MarshalBytes(extBuf[:])
		if _, err := task.CopyOutBytes(extAddr, extBuf[:]); err != nil {
			return err
		}

		sctx := h.k.SupervisorContext()
		for i := range uint32(16) {
			if err := putUserSQE(task, sqesAddr, i&7, linux.IOUringSqe{
				Opcode:          linux.IORING_OP_READ,
				Fd:              efdFD,
				AddrOrSpliceOff: uint64(readBuf),
				Len:             8,
				UserData:        uint64(3000 + i),
			}); err != nil {
				return err
			}
			if err := putUserU32(task, ringsAddr+hostarch.Addr(params.SqOff.Tail), i+1); err != nil {
				return err
			}
			if n, _, err := ioUringEnterXplat(task, ioUringEnterNo, arch.SyscallArguments{
				{Value: uintptr(ringFD)}, {Value: 1},
			}); err != nil || n != 1 {
				return fmt.Errorf("iter %d arm eventfd read = (%d, %v), want (1, nil)", i, n, err)
			}

			// First signal wakes the request, competing consumer steals the count,
			// then a producer goroutine signals concurrently with retry.
			if err := efd.Signal(1); err != nil {
				return err
			}
			var stolen [8]byte
			if _, err := efdFile.Read(task, usermem.BytesIOSequence(stolen[:]), vfs.ReadOptions{}); err != nil {
				return fmt.Errorf("iter %d competing read: %w", i, err)
			}
			efdFile.IncRef()
			go func() {
				defer efdFile.DecRef(sctx)
				_ = efd.Signal(1)
			}()

			if _, _, err := ioUringEnterXplat(task, ioUringEnterNo, arch.SyscallArguments{
				{Value: uintptr(ringFD)}, {Value: 0}, {Value: 1},
				{Value: linux.IORING_ENTER_GETEVENTS | linux.IORING_ENTER_EXT_ARG},
				{Value: uintptr(extAddr)}, {Value: 24},
			}); err != nil {
				return fmt.Errorf("iter %d wait after competing read: %w", i, err)
			}
			cqe, err := getUserCQE(task, ringsAddr, params, i)
			if err != nil {
				return err
			}
			if cqe.UserData != uint64(3000+i) || cqe.Res != 8 {
				return fmt.Errorf("iter %d cqe = %+v, want UserData=%d Res=8", i, cqe, 3000+i)
			}
			if err := putUserU32(task, ringsAddr+hostarch.Addr(params.CqOff.Head), i+1); err != nil {
				return err
			}
		}
		return nil
	})
}

func TestIOUringTaskExitHookCancelsArmedAndKeepsOtherOwner(t *testing.T) {
	h := bootIOUringTestTask(t, "iouring-m4-exit-hook")
	var (
		ringFD    int32
		params    linux.IOUringParams
		ringsAddr hostarch.Addr
		sqesAddr  hostarch.Addr
		pipeReadA int32
		pipeReadB int32
		pipeWrtA  int32
	)
	h.run(t, func(task *kernel.Task) error {
		var err error
		ringFD, params, ringsAddr, sqesAddr, err = setupRingForTask(task, h.scratch, 8, linux.IORING_SETUP_NO_SQARRAY, 0)
		if err != nil {
			return err
		}
		if err := pipe2(task, h.scratch+256, 0); err != nil {
			return err
		}
		var pBuf [8]byte
		if _, err := task.CopyInBytes(h.scratch+256, pBuf[:]); err != nil {
			return err
		}
		pipeReadA = int32(hostarch.ByteOrder.Uint32(pBuf[0:4]))
		pipeWrtA = int32(hostarch.ByteOrder.Uint32(pBuf[4:8]))

		if err := pipe2(task, h.scratch+272, 0); err != nil {
			return err
		}
		if _, err := task.CopyInBytes(h.scratch+272, pBuf[:]); err != nil {
			return err
		}
		pipeReadB = int32(hostarch.ByteOrder.Uint32(pBuf[0:4]))

		// Surviving leader arms a read on pipe A.
		if err := putUserSQE(task, sqesAddr, 0, linux.IOUringSqe{
			Opcode:          linux.IORING_OP_READ,
			Fd:              pipeReadA,
			AddrOrSpliceOff: uint64(h.scratch + 512),
			Len:             16,
			UserData:        4201,
		}); err != nil {
			return err
		}
		if err := putUserU32(task, ringsAddr+hostarch.Addr(params.SqOff.Tail), 1); err != nil {
			return err
		}
		if n, _, err := ioUringEnterXplat(task, ioUringEnterNo, arch.SyscallArguments{
			{Value: uintptr(ringFD)}, {Value: 1},
		}); err != nil || n != 1 {
			return fmt.Errorf("leader arm read = (%d, %v), want (1, nil)", n, err)
		}
		return nil
	})

	// Spawn a second real process sharing the same FDTable (and ringFD) that
	// arms a read on pipe B and exits immediately, firing Task.runTaskExitHooks.
	sctx := h.k.SupervisorContext()
	fdt := h.task.FDTable()
	fdt.IncRef()
	mntns := h.task.MountNamespace()
	mntns.IncRef()
	childTG, childTID, err := h.k.CreateProcess(kernel.CreateProcessArgs{
		Filename:             "/init",
		Argv:                 []string{"/init"},
		WorkingDirectory:     "/",
		Credentials:          h.task.Credentials(),
		FDTable:              fdt,
		MountNamespace:       mntns,
		Limits:               h.task.Limits(),
		MaxSymlinkTraversals: linux.MaxSymlinkTraversals,
		UTSNamespace:         h.k.RootUTSNamespace(),
		IPCNamespace:         h.k.RootIPCNamespace(),
		PIDNamespace:         h.k.RootPIDNamespace(),
		Origin:               kernel.OriginExec,
	})
	fdt.DecRef(sctx)
	if err != nil {
		mntns.DecRef(sctx)
		t.Fatalf("CreateProcess(child): %v", err)
	}
	childTask := childTG.Leader()
	childTask.Start(childTID)
	childDone := make(chan error, 1)
	childTask.RegisterWork(ioUringTaskWork(func(ct *kernel.Task) {
		defer func() {
			ct.PrepareExit(linux.WaitStatusExit(0))
		}()
		bufAddr, err := ct.MemoryManager().MMap(ct, memmap.MMapOpts{
			Length:   uint64(hostarch.PageSize),
			Private:  true,
			Perms:    hostarch.ReadWrite,
			MaxPerms: hostarch.ReadWrite,
		})
		if err != nil {
			childDone <- err
			return
		}
		rFile := ct.GetFile(ringFD)
		if rFile == nil {
			childDone <- fmt.Errorf("child GetFile(ringFD) nil")
			return
		}
		defer rFile.DecRef(ct)
		// Map ring in child to submit SQE index 1.
		ringsOpts := memmap.MMapOpts{
			Length:   uint64(hostarch.PageSize),
			Offset:   linux.IORING_OFF_SQ_RING,
			Perms:    hostarch.ReadWrite,
			MaxPerms: hostarch.ReadWrite,
		}
		if err := rFile.ConfigureMMap(ct, &ringsOpts); err != nil {
			childDone <- err
			return
		}
		cRings, err := ct.MemoryManager().MMap(ct, ringsOpts)
		if ringsOpts.MappingIdentity != nil {
			ringsOpts.MappingIdentity.DecRef(ct)
		}
		if err != nil {
			childDone <- err
			return
		}
		sqesOpts := memmap.MMapOpts{
			Length:   uint64(hostarch.PageSize),
			Offset:   linux.IORING_OFF_SQES,
			Perms:    hostarch.ReadWrite,
			MaxPerms: hostarch.ReadWrite,
		}
		if err := rFile.ConfigureMMap(ct, &sqesOpts); err != nil {
			childDone <- err
			return
		}
		cSQEs, err := ct.MemoryManager().MMap(ct, sqesOpts)
		if sqesOpts.MappingIdentity != nil {
			sqesOpts.MappingIdentity.DecRef(ct)
		}
		if err != nil {
			childDone <- err
			return
		}
		if err := putUserSQE(ct, cSQEs, 1, linux.IOUringSqe{
			Opcode:          linux.IORING_OP_READ,
			Fd:              pipeReadB,
			AddrOrSpliceOff: uint64(bufAddr),
			Len:             16,
			UserData:        4202,
		}); err != nil {
			childDone <- err
			return
		}
		if err := putUserU32(ct, cRings+hostarch.Addr(params.SqOff.Tail), 2); err != nil {
			childDone <- err
			return
		}
		if n, _, err := ioUringEnterXplat(ct, ioUringEnterNo, arch.SyscallArguments{
			{Value: uintptr(ringFD)}, {Value: 1},
		}); err != nil || n != 1 {
			childDone <- fmt.Errorf("child arm read = (%d, %v), want (1, nil)", n, err)
			return
		}
		childDone <- nil
	}))
	childTask.Interrupt()
	select {
	case err := <-childDone:
		if err != nil {
			t.Fatalf("child setup: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("timed out waiting for child setup task work")
	}
	// Terminate the child task so Task.run hits runState==nil and fires TaskExitHook.
	_ = h.k.SendExternalSignalThreadGroup(childTG, &linux.SignalInfo{Signo: int32(linux.SIGKILL)})

	// Surviving leader must receive -ECANCELED for child's armed read, while
	// leader's own armed read stays alive until pipe A is written.
	h.run(t, func(task *kernel.Task) error {
		tsAddr := h.scratch + 768
		extAddr := h.scratch + 832
		ts := linux.Timespec{Sec: 2}
		if _, err := ts.CopyOut(task, tsAddr); err != nil {
			return err
		}
		var extBuf [24]byte
		extArg := linux.IOUringGeteventsArg{Ts: uint64(tsAddr)}
		extArg.MarshalBytes(extBuf[:])
		if _, err := task.CopyOutBytes(extAddr, extBuf[:]); err != nil {
			return err
		}
		if _, _, err := ioUringEnterXplat(task, ioUringEnterNo, arch.SyscallArguments{
			{Value: uintptr(ringFD)}, {Value: 0}, {Value: 1},
			{Value: linux.IORING_ENTER_GETEVENTS | linux.IORING_ENTER_EXT_ARG},
			{Value: uintptr(extAddr)}, {Value: 24},
		}); err != nil {
			return fmt.Errorf("wait for child exit ECANCELED: %w", err)
		}
		cqe0, err := getUserCQE(task, ringsAddr, params, 0)
		if err != nil {
			return err
		}
		if cqe0.UserData != 4202 || cqe0.Res != -int32(linuxerr.ECANCELED.Errno()) {
			return fmt.Errorf("cqe[0] = %+v, want UserData=4202 Res=-ECANCELED", cqe0)
		}
		if err := putUserU32(task, ringsAddr+hostarch.Addr(params.CqOff.Head), 1); err != nil {
			return err
		}

		// Write pipe A and verify leader's read still completes normally.
		wFile := task.GetFile(pipeWrtA)
		defer wFile.DecRef(task)
		if _, err := wFile.Write(task, usermem.BytesIOSequence([]byte("kept")), vfs.WriteOptions{}); err != nil {
			return err
		}
		if _, _, err := ioUringEnterXplat(task, ioUringEnterNo, arch.SyscallArguments{
			{Value: uintptr(ringFD)}, {Value: 0}, {Value: 1},
			{Value: linux.IORING_ENTER_GETEVENTS | linux.IORING_ENTER_EXT_ARG},
			{Value: uintptr(extAddr)}, {Value: 24},
		}); err != nil {
			return fmt.Errorf("wait for surviving leader read: %w", err)
		}
		cqe1, err := getUserCQE(task, ringsAddr, params, 1)
		if err != nil {
			return err
		}
		if cqe1.UserData != 4201 || cqe1.Res != 4 {
			return fmt.Errorf("cqe[1] = %+v, want UserData=4201 Res=4", cqe1)
		}
		return nil
	})
}

func TestIOUringLinkTimeoutAndMultishotAndSyncCancel(t *testing.T) {
	h := bootIOUringTestTask(t, "iouring-m5-order")
	h.run(t, func(task *kernel.Task) error {
		// 1. Small CQ ring (4 entries) with MULTISHOT timeout must post its
		// final CQE without IORING_CQE_F_MORE when the CQ fills.
		ringFD, params, ringsAddr, sqesAddr, err := setupRingForTask(
			task, h.scratch, 4,
			linux.IORING_SETUP_CQSIZE|linux.IORING_SETUP_NO_SQARRAY, 4,
		)
		if err != nil {
			return err
		}

		tsAddr := h.scratch + 0x400
		var tsBuf [16]byte
		ts := linux.Timespec{Sec: 0, Nsec: int64(2 * time.Millisecond)}
		ts.MarshalBytes(tsBuf[:])
		if _, err := task.CopyOutBytes(tsAddr, tsBuf[:]); err != nil {
			return err
		}

		// Infinite multishot timeout (off=0) every 2ms; CQ holds 4 entries.
		sqe := linux.IOUringSqe{
			Opcode:           linux.IORING_OP_TIMEOUT,
			OffOrAddrOrCmdOp: 0,
			AddrOrSpliceOff:  uint64(tsAddr),
			Len:              1,
			UserData:         5501,
		}
		var rawSQE [64]byte
		sqe.MarshalBytes(rawSQE[:])
		hostarch.ByteOrder.PutUint32(rawSQE[28:32], linux.IORING_TIMEOUT_MULTISHOT)
		if _, err := task.CopyOutBytes(sqesAddr, rawSQE[:]); err != nil {
			return err
		}
		if err := putUserU32(task, ringsAddr+hostarch.Addr(params.SqOff.Tail), 1); err != nil {
			return err
		}
		if n, err := ioUringEnterBounded(task, ringFD, 1, 4, 0, defaultTestEnterTimeout); err != nil || n != 1 {
			return fmt.Errorf("enter multishot = (%d, %v), want (1, nil)", n, err)
		}

		// Wait slightly past another period so the 5th tick hits full CQ,
		// posts final CQE without F_MORE into overflow, and terminates.
		time.Sleep(15 * time.Millisecond)

		var got []linux.IOUringCqe
		head := uint32(0)
		for range 8 {
			tail, err := getUserU32(task, ringsAddr+hostarch.Addr(params.CqOff.Tail))
			if err != nil {
				return err
			}
			for head != tail {
				cqe, err := getUserCQE(task, ringsAddr, params, head)
				if err != nil {
					return err
				}
				got = append(got, cqe)
				head++
			}
			if err := putUserU32(task, ringsAddr+hostarch.Addr(params.CqOff.Head), head); err != nil {
				return err
			}
			if _, _, err := ioUringEnterXplat(task, ioUringEnterNo, arch.SyscallArguments{
				{Value: uintptr(ringFD)}, {Value: 0}, {Value: 0}, {Value: 0},
			}); err != nil {
				return err
			}
		}
		if len(got) < 5 {
			return fmt.Errorf("multishot full-CQ posted %d CQEs, want >= 5: %+v", len(got), got)
		}
		last := got[len(got)-1]
		if last.Flags&linux.IORING_CQE_F_MORE != 0 {
			return fmt.Errorf("final multishot CQE after full CQ still has F_MORE: %+v", last)
		}
		if got[0].Flags&linux.IORING_CQE_F_MORE == 0 {
			return fmt.Errorf("first multishot CQE missing F_MORE: %+v", got[0])
		}

		// 2. IORING_REGISTER_CLOCK validation and switch to CLOCK_BOOTTIME.
		clkAddr := h.scratch + 0x500
		var clkBuf [16]byte
		clk := linux.IOUringClockRegister{ClockID: linux.CLOCK_BOOTTIME}
		clk.MarshalBytes(clkBuf[:])
		if _, err := task.CopyOutBytes(clkAddr, clkBuf[:]); err != nil {
			return err
		}
		if _, _, err := ioUringRegisterXplat(task, ioUringRegisterNo, arch.SyscallArguments{
			{Value: uintptr(ringFD)}, {Value: linux.IORING_REGISTER_CLOCK}, {Value: uintptr(clkAddr)}, {Value: 1},
		}); !linuxerr.Equals(linuxerr.EINVAL, err) {
			return fmt.Errorf("REGISTER_CLOCK(nrArgs=1) err = %v, want EINVAL", err)
		}
		if _, _, err := ioUringRegisterXplat(task, ioUringRegisterNo, arch.SyscallArguments{
			{Value: uintptr(ringFD)}, {Value: linux.IORING_REGISTER_CLOCK}, {Value: uintptr(clkAddr)}, {Value: 0},
		}); err != nil {
			return fmt.Errorf("REGISTER_CLOCK(CLOCK_BOOTTIME): %w", err)
		}
		clk = linux.IOUringClockRegister{ClockID: linux.CLOCK_REALTIME}
		clk.MarshalBytes(clkBuf[:])
		if _, err := task.CopyOutBytes(clkAddr, clkBuf[:]); err != nil {
			return err
		}
		if _, _, err := ioUringRegisterXplat(task, ioUringRegisterNo, arch.SyscallArguments{
			{Value: uintptr(ringFD)}, {Value: linux.IORING_REGISTER_CLOCK}, {Value: uintptr(clkAddr)}, {Value: 0},
		}); !linuxerr.Equals(linuxerr.EINVAL, err) {
			return fmt.Errorf("REGISTER_CLOCK(CLOCK_REALTIME) err = %v, want EINVAL", err)
		}

		// 3. IORING_REGISTER_SYNC_CANCEL on armed pipe read returns 0 and posts
		// ECANCELED; repeating returns ENOENT.
		pipeFDsAddr := h.scratch + 0x580
		if err := pipe2(task, pipeFDsAddr, 0); err != nil {
			return fmt.Errorf("pipe2: %w", err)
		}
		var pipeFDsBuf [8]byte
		if _, err := task.CopyInBytes(pipeFDsAddr, pipeFDsBuf[:]); err != nil {
			return err
		}
		rFD := int32(hostarch.ByteOrder.Uint32(pipeFDsBuf[0:4]))
		wFD := int32(hostarch.ByteOrder.Uint32(pipeFDsBuf[4:8]))
		defer task.FDTable().Remove(task, rFD)
		defer task.FDTable().Remove(task, wFD)

		readBufAddr := h.scratch + 0x600
		sqTail, err := getUserU32(task, ringsAddr+hostarch.Addr(params.SqOff.Tail))
		if err != nil {
			return err
		}
		if err := putUserSQE(task, sqesAddr, sqTail&(params.SqEntries-1), linux.IOUringSqe{
			Opcode:          linux.IORING_OP_READ,
			Fd:              rFD,
			AddrOrSpliceOff: uint64(readBufAddr),
			Len:             16,
			UserData:        6601,
		}); err != nil {
			return err
		}
		if err := putUserU32(task, ringsAddr+hostarch.Addr(params.SqOff.Tail), sqTail+1); err != nil {
			return err
		}
		if n, _, err := ioUringEnterXplat(task, ioUringEnterNo, arch.SyscallArguments{
			{Value: uintptr(ringFD)}, {Value: 1}, {Value: 0}, {Value: 0},
		}); err != nil || n != 1 {
			return fmt.Errorf("submit armed read = (%d, %v)", n, err)
		}

		scAddr := h.scratch + 0x700
		var scBuf [64]byte
		sc := linux.IOUringSyncCancelReg{
			Addr:    6601,
			Timeout: linux.Timespec{Sec: -1, Nsec: -1},
		}
		sc.MarshalBytes(scBuf[:])
		if _, err := task.CopyOutBytes(scAddr, scBuf[:]); err != nil {
			return err
		}
		if ret, _, err := ioUringRegisterXplat(task, ioUringRegisterNo, arch.SyscallArguments{
			{Value: uintptr(ringFD)}, {Value: linux.IORING_REGISTER_SYNC_CANCEL}, {Value: uintptr(scAddr)}, {Value: 1},
		}); err != nil || ret != 0 {
			return fmt.Errorf("SYNC_CANCEL = (%d, %v), want (0, nil)", ret, err)
		}
		if _, _, err := ioUringRegisterXplat(task, ioUringRegisterNo, arch.SyscallArguments{
			{Value: uintptr(ringFD)}, {Value: linux.IORING_REGISTER_SYNC_CANCEL}, {Value: uintptr(scAddr)}, {Value: 1},
		}); !linuxerr.Equals(linuxerr.ENOENT, err) {
			return fmt.Errorf("second SYNC_CANCEL err = %v, want ENOENT", err)
		}
		return nil
	})
}

func TestIOUringTimeoutWaitWakesBelowMinCompleteAndRemoveOrdering(t *testing.T) {
	h := bootIOUringTestTask(t, "iouring-timeout-wait-order")
	h.run(t, func(task *kernel.Task) error {
		ringFD, params, ringsAddr, sqesAddr, err := setupRingForTask(
			task, h.scratch, 8, linux.IORING_SETUP_NO_SQARRAY, 0,
		)
		if err != nil {
			return err
		}

		r := taskRingCursor{ringFD: ringFD, params: params, ringsAddr: ringsAddr, sqesAddr: sqesAddr}
		tsAddr := h.scratch + 0x400
		if err := checkTimeoutWakesBelowMinComplete(task, r, tsAddr); err != nil {
			return err
		}
		return checkTimeoutRemoveOrdering(task, r, tsAddr)
	})
}

// checkTimeoutWakesBelowMinComplete verifies that a firing IORING_OP_TIMEOUT
// wakes io_uring_enter even when min_complete exceeds the available CQE
// count (Linux cq_timeouts).
func checkTimeoutWakesBelowMinComplete(task *kernel.Task, r taskRingCursor, tsAddr hostarch.Addr) error {
	// 1. IORING_OP_TIMEOUT firing must wake io_uring_enter even when
	// min_complete exceeds the available CQE count (Linux cq_timeouts).
	var tsBuf [16]byte
	ts := linux.Timespec{Sec: 0, Nsec: int64(5 * time.Millisecond)}
	ts.MarshalBytes(tsBuf[:])
	if _, err := task.CopyOutBytes(tsAddr, tsBuf[:]); err != nil {
		return err
	}
	if err := putUserSQE(task, r.sqesAddr, 0, linux.IOUringSqe{
		Opcode:          linux.IORING_OP_TIMEOUT,
		AddrOrSpliceOff: uint64(tsAddr),
		Len:             1,
		UserData:        7101,
	}); err != nil {
		return err
	}
	if err := putUserU32(task, r.ringsAddr+hostarch.Addr(r.params.SqOff.Tail), 1); err != nil {
		return err
	}
	// Wait with min_complete=4 while only 1 timeout CQE will post.
	if _, _, err := ioUringEnterXplat(task, ioUringEnterNo, arch.SyscallArguments{
		{Value: uintptr(r.ringFD)},
		{Value: 1},
		{Value: 4},
		{Value: linux.IORING_ENTER_GETEVENTS},
	}); err != nil {
		return fmt.Errorf("enter wait min_complete=4 with timeout: %w", err)
	}
	cqe0, err := getUserCQE(task, r.ringsAddr, r.params, 0)
	if err != nil {
		return err
	}
	if cqe0.UserData != 7101 || cqe0.Res != -int32(linuxerr.ETIME.Errno()) {
		return fmt.Errorf("cqe[0] = %+v, want UserData=7101 Res=-ETIME", cqe0)
	}
	return putUserU32(task, r.ringsAddr+hostarch.Addr(r.params.CqOff.Head), 1)
}

// checkTimeoutRemoveOrdering verifies that IORING_OP_TIMEOUT_REMOVE posts its
// own 0 CQE before the removed multishot timeout posts its terminal
// -ECANCELED CQE.
func checkTimeoutRemoveOrdering(task *kernel.Task, r taskRingCursor, tsAddr hostarch.Addr) error {
	// 2. IORING_OP_TIMEOUT_REMOVE posts its own 0 CQE before the removed
	// multishot timeout posts its terminal -ECANCELED CQE.
	longTS := linux.Timespec{Sec: 10, Nsec: 0}
	var tsBuf [16]byte
	longTS.MarshalBytes(tsBuf[:])
	if _, err := task.CopyOutBytes(tsAddr, tsBuf[:]); err != nil {
		return err
	}
	sqe := linux.IOUringSqe{
		Opcode:          linux.IORING_OP_TIMEOUT,
		AddrOrSpliceOff: uint64(tsAddr),
		Len:             1,
		UserData:        7102,
	}
	var rawSQE [64]byte
	sqe.MarshalBytes(rawSQE[:])
	hostarch.ByteOrder.PutUint32(rawSQE[28:32], linux.IORING_TIMEOUT_MULTISHOT)
	if _, err := task.CopyOutBytes(r.sqesAddr+64, rawSQE[:]); err != nil {
		return err
	}
	if err := putUserU32(task, r.ringsAddr+hostarch.Addr(r.params.SqOff.Tail), 2); err != nil {
		return err
	}
	if n, _, err := ioUringEnterXplat(task, ioUringEnterNo, arch.SyscallArguments{
		{Value: uintptr(r.ringFD)}, {Value: 1}, {Value: 0}, {Value: 0},
	}); err != nil || n != 1 {
		return fmt.Errorf("submit multishot timeout = (%d, %w)", n, err)
	}

	if err := putUserSQE(task, r.sqesAddr, 2, linux.IOUringSqe{
		Opcode:          linux.IORING_OP_TIMEOUT_REMOVE,
		AddrOrSpliceOff: 7102,
		UserData:        7103,
	}); err != nil {
		return err
	}
	if err := putUserU32(task, r.ringsAddr+hostarch.Addr(r.params.SqOff.Tail), 3); err != nil {
		return err
	}
	if _, _, err := ioUringEnterXplat(task, ioUringEnterNo, arch.SyscallArguments{
		{Value: uintptr(r.ringFD)},
		{Value: 1},
		{Value: 2},
		{Value: linux.IORING_ENTER_GETEVENTS},
	}); err != nil {
		return fmt.Errorf("enter TIMEOUT_REMOVE: %w", err)
	}
	cqe1, err := getUserCQE(task, r.ringsAddr, r.params, 1)
	if err != nil {
		return err
	}
	cqe2, err := getUserCQE(task, r.ringsAddr, r.params, 2)
	if err != nil {
		return err
	}
	if cqe1.UserData != 7103 || cqe1.Res != 0 {
		return fmt.Errorf("cqe[1] = %+v, want UserData=7103 Res=0 first", cqe1)
	}
	if cqe2.UserData != 7102 || cqe2.Res != -int32(linuxerr.ECANCELED.Errno()) {
		return fmt.Errorf("cqe[2] = %+v, want UserData=7102 Res=-ECANCELED second", cqe2)
	}
	return nil
}

// mapRingPages maps one page of the SQ ring and one page of the SQE array of
// the ring file rFile into task.
func mapRingPages(task *kernel.Task, rFile *vfs.FileDescription) (rings, sqes hostarch.Addr, err error) {
	mapOne := func(offset uint64) (hostarch.Addr, error) {
		opts := memmap.MMapOpts{
			Length:   uint64(hostarch.PageSize),
			Offset:   offset,
			Perms:    hostarch.ReadWrite,
			MaxPerms: hostarch.ReadWrite,
		}
		if err := rFile.ConfigureMMap(task, &opts); err != nil {
			return 0, err
		}
		addr, err := task.MemoryManager().MMap(task, opts)
		if opts.MappingIdentity != nil {
			opts.MappingIdentity.DecRef(task)
		}
		return addr, err
	}
	if rings, err = mapOne(linux.IORING_OFF_SQ_RING); err != nil {
		return 0, 0, err
	}
	sqes, err = mapOne(linux.IORING_OFF_SQES)
	return rings, sqes, err
}

func TestIOUringTaskExitPreservesStandaloneTimeoutAndNonRingPollCancelsRingPoll(t *testing.T) {
	h := bootIOUringTestTask(t, "iouring-exit-scope")
	var (
		ringFD    int32
		params    linux.IOUringParams
		ringsAddr hostarch.Addr
		pipeRead  int32
		pipeWrite int32
	)
	h.run(t, func(task *kernel.Task) error {
		var err error
		ringFD, params, ringsAddr, _, err = setupRingForTask(task, h.scratch, 8, linux.IORING_SETUP_NO_SQARRAY, 0)
		if err != nil {
			return err
		}
		if err := pipe2(task, h.scratch+256, 0); err != nil {
			return err
		}
		var pBuf [8]byte
		if _, err := task.CopyInBytes(h.scratch+256, pBuf[:]); err != nil {
			return err
		}
		pipeRead = int32(hostarch.ByteOrder.Uint32(pBuf[0:4]))
		pipeWrite = int32(hostarch.ByteOrder.Uint32(pBuf[4:8]))
		return nil
	})

	sctx := h.k.SupervisorContext()
	fdt := h.task.FDTable()
	fdt.IncRef()
	mntns := h.task.MountNamespace()
	mntns.IncRef()
	childTG, childTID, err := h.k.CreateProcess(kernel.CreateProcessArgs{
		Filename:             "/init",
		Argv:                 []string{"/init"},
		WorkingDirectory:     "/",
		Credentials:          h.task.Credentials(),
		FDTable:              fdt,
		MountNamespace:       mntns,
		Limits:               h.task.Limits(),
		MaxSymlinkTraversals: linux.MaxSymlinkTraversals,
		UTSNamespace:         h.k.RootUTSNamespace(),
		IPCNamespace:         h.k.RootIPCNamespace(),
		PIDNamespace:         h.k.RootPIDNamespace(),
		Origin:               kernel.OriginExec,
	})
	fdt.DecRef(sctx)
	if err != nil {
		mntns.DecRef(sctx)
		t.Fatalf("CreateProcess(child): %v", err)
	}
	childTask := childTG.Leader()
	childTask.Start(childTID)
	childDone := make(chan error, 1)
	childTask.RegisterWork(ioUringTaskWork(func(ct *kernel.Task) {
		defer func() {
			ct.PrepareExit(linux.WaitStatusExit(0))
		}()
		scratchAddr, err := ct.MemoryManager().MMap(ct, memmap.MMapOpts{
			Length:   uint64(hostarch.PageSize),
			Private:  true,
			Perms:    hostarch.ReadWrite,
			MaxPerms: hostarch.ReadWrite,
		})
		if err != nil {
			childDone <- err
			return
		}
		ts := linux.Timespec{Sec: 0, Nsec: int64(25 * time.Millisecond)}
		var tsBuf [16]byte
		ts.MarshalBytes(tsBuf[:])
		if _, err := ct.CopyOutBytes(scratchAddr, tsBuf[:]); err != nil {
			childDone <- err
			return
		}
		rFile := ct.GetFile(ringFD)
		if rFile == nil {
			childDone <- fmt.Errorf("child GetFile(ringFD) nil")
			return
		}
		defer rFile.DecRef(ct)

		cRings, cSQEs, err := mapRingPages(ct, rFile)
		if err != nil {
			childDone <- err
			return
		}

		// 1. POLL_ADD(ringFD) | IO_LINK -> TIMEOUT: ringFD is inflight-tracked,
		//    so child exit cancels both with -ECANCELED.
		var rawPoll [64]byte
		pollRing := linux.IOUringSqe{
			Opcode:   linux.IORING_OP_POLL_ADD,
			Flags:    linux.IOSQE_IO_LINK,
			Fd:       ringFD,
			UserData: 7201,
		}
		pollRing.MarshalBytes(rawPoll[:])
		hostarch.ByteOrder.PutUint32(rawPoll[28:32], linux.POLLIN)
		if _, err := ct.CopyOutBytes(cSQEs, rawPoll[:]); err != nil {
			childDone <- err
			return
		}
		if err := putUserSQE(ct, cSQEs, 1, linux.IOUringSqe{
			Opcode:          linux.IORING_OP_TIMEOUT,
			AddrOrSpliceOff: uint64(scratchAddr),
			Len:             1,
			UserData:        7202,
		}); err != nil {
			childDone <- err
			return
		}
		// 2. Standalone TIMEOUT: not inflight-tracked, survives child exit -> -ETIME.
		if err := putUserSQE(ct, cSQEs, 2, linux.IOUringSqe{
			Opcode:          linux.IORING_OP_TIMEOUT,
			AddrOrSpliceOff: uint64(scratchAddr),
			Len:             1,
			UserData:        7203,
		}); err != nil {
			childDone <- err
			return
		}
		// 3. Non-ring POLL_ADD(pipeRead): survives child exit and completes via
		//    fallback worker once pipeWrite receives data.
		pollPipe := linux.IOUringSqe{
			Opcode:   linux.IORING_OP_POLL_ADD,
			Fd:       pipeRead,
			UserData: 7204,
		}
		pollPipe.MarshalBytes(rawPoll[:])
		hostarch.ByteOrder.PutUint32(rawPoll[28:32], linux.POLLIN)
		if _, err := ct.CopyOutBytes(cSQEs+3*64, rawPoll[:]); err != nil {
			childDone <- err
			return
		}
		if err := putUserU32(ct, cRings+hostarch.Addr(params.SqOff.Tail), 4); err != nil {
			childDone <- err
			return
		}
		if n, _, err := ioUringEnterXplat(ct, ioUringEnterNo, arch.SyscallArguments{
			{Value: uintptr(ringFD)}, {Value: 4},
		}); err != nil || n != 4 {
			childDone <- fmt.Errorf("child submit = (%d, %w), want (4, nil)", n, err)
			return
		}
		childDone <- nil
	}))
	childTask.Interrupt()
	select {
	case err := <-childDone:
		if err != nil {
			t.Fatalf("child setup: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("timed out waiting for child setup")
	}
	_ = h.k.SendExternalSignalThreadGroup(childTG, &linux.SignalInfo{Signo: int32(linux.SIGKILL)})

	h.run(t, func(task *kernel.Task) error {
		// Wait for the 3 completions: 7201 (-ECANCELED), 7202 (-ECANCELED), 7203 (-ETIME).
		if _, err := ioUringEnterBounded(task, ringFD, 0, 3, 0, defaultTestEnterTimeout); err != nil {
			return fmt.Errorf("wait 3 CQEs after child exit: %w", err)
		}
		got := make(map[uint64]int32, 4)
		for i := range uint32(3) {
			cqe, err := getUserCQE(task, ringsAddr, params, i)
			if err != nil {
				return err
			}
			got[cqe.UserData] = cqe.Res
		}
		if err := putUserU32(task, ringsAddr+hostarch.Addr(params.CqOff.Head), 3); err != nil {
			return err
		}
		wantCanceled := -int32(linuxerr.ECANCELED.Errno())
		wantETIME := -int32(linuxerr.ETIME.Errno())
		if got[7201] != wantCanceled || got[7202] != wantCanceled || got[7203] != wantETIME {
			return fmt.Errorf("post-exit cqes = %v, want 7201:%d 7202:%d 7203:%d", got, wantCanceled, wantCanceled, wantETIME)
		}

		// Non-ring POLL_ADD(pipeRead) survives exit and completes with -ECANCELED
		// on its next wake (Linux v6.12 io_uring/poll.c:268-269 PF_EXITING).
		wFile := task.GetFile(pipeWrite)
		defer wFile.DecRef(task)
		if _, err := wFile.Write(task, usermem.BytesIOSequence([]byte("x")), vfs.WriteOptions{}); err != nil {
			return err
		}
		if _, err := ioUringEnterBounded(task, ringFD, 0, 1, 0, defaultTestEnterTimeout); err != nil {
			return fmt.Errorf("wait post-exit poll CQE: %w", err)
		}
		cqe3, err := getUserCQE(task, ringsAddr, params, 3)
		if err != nil {
			return err
		}
		if cqe3.UserData != 7204 || cqe3.Res != wantCanceled {
			return fmt.Errorf("cqe[3] = %+v, want UserData=7204 -ECANCELED (%d)", cqe3, wantCanceled)
		}
		return nil
	})
}

func TestIOUringRWIOPrioValidationAndSubmitAll(t *testing.T) {
	h := bootIOUringTestTask(t, "iouring-rw-ioprio")
	h.run(t, func(task *kernel.Task) error {
		ringFD, params, ringsAddr, sqesAddr, err := setupRingForTask(
			task, h.scratch, 8, linux.IORING_SETUP_NO_SQARRAY, 0,
		)
		if err != nil {
			return err
		}

		// Submit 2 valid NOPs followed by 2 READs with invalid ioprio=0xffff.
		// Without SUBMIT_ALL, submission stops after the first invalid prep (3).
		for i := range uint32(2) {
			if err := putUserSQE(task, sqesAddr, i, linux.IOUringSqe{
				Opcode:   linux.IORING_OP_NOP,
				UserData: uint64(7300 + i),
			}); err != nil {
				return err
			}
		}
		for i := uint32(2); i < 4; i++ {
			if err := putUserSQE(task, sqesAddr, i, linux.IOUringSqe{
				Opcode:          linux.IORING_OP_READ,
				IoPrio:          0xffff,
				Fd:              128,
				AddrOrSpliceOff: uint64(h.scratch + 0x400),
				Len:             16,
				UserData:        uint64(7300 + i),
			}); err != nil {
				return err
			}
		}
		if err := putUserU32(task, ringsAddr+hostarch.Addr(params.SqOff.Tail), 4); err != nil {
			return err
		}
		n, _, err := ioUringEnterXplat(task, ioUringEnterNo, arch.SyscallArguments{
			{Value: uintptr(ringFD)}, {Value: 4}, {Value: 0}, {Value: 0},
		})
		if err != nil || n != 3 {
			return fmt.Errorf("submit without SUBMIT_ALL = (%d, %v), want (3, nil)", n, err)
		}
		cqe2, err := getUserCQE(task, ringsAddr, params, 2)
		if err != nil {
			return err
		}
		if cqe2.UserData != 7302 || cqe2.Res != -int32(linuxerr.EINVAL.Errno()) {
			return fmt.Errorf("cqe[2] = %+v, want UserData=7302 Res=-EINVAL", cqe2)
		}

		// A HARDLINK chain whose first SQE fails ioprio prep must cancel the
		// linked follower with -ECANCELED rather than running it.
		if err := putUserU32(task, ringsAddr+hostarch.Addr(params.CqOff.Head), 3); err != nil {
			return err
		}
		// Consume the 4th SQE left in the SQ by replacing it cleanly on a new ring.
		ring2FD, params2, rings2Addr, sqes2Addr, err := setupRingForTask(
			task, h.scratch+0x800, 8, linux.IORING_SETUP_NO_SQARRAY, 0,
		)
		if err != nil {
			return err
		}
		if err := putUserSQE(task, sqes2Addr, 0, linux.IOUringSqe{
			Opcode:          linux.IORING_OP_READ,
			Flags:           linux.IOSQE_IO_HARDLINK,
			IoPrio:          0xffff,
			Fd:              128,
			AddrOrSpliceOff: uint64(h.scratch + 0x400),
			Len:             1,
			UserData:        7310,
		}); err != nil {
			return err
		}
		if err := putUserSQE(task, sqes2Addr, 1, linux.IOUringSqe{
			Opcode:   linux.IORING_OP_NOP,
			UserData: 7311,
		}); err != nil {
			return err
		}
		if err := putUserU32(task, rings2Addr+hostarch.Addr(params2.SqOff.Tail), 2); err != nil {
			return err
		}
		n2, _, err := ioUringEnterXplat(task, ioUringEnterNo, arch.SyscallArguments{
			{Value: uintptr(ring2FD)}, {Value: 2}, {Value: 0}, {Value: 0},
		})
		if err != nil || n2 != 2 {
			return fmt.Errorf("submit hardlink invalid ioprio = (%d, %v), want (2, nil)", n2, err)
		}
		lc0, err := getUserCQE(task, rings2Addr, params2, 0)
		if err != nil {
			return err
		}
		lc1, err := getUserCQE(task, rings2Addr, params2, 1)
		if err != nil {
			return err
		}
		if lc0.UserData != 7310 || lc0.Res != -int32(linuxerr.EINVAL.Errno()) {
			return fmt.Errorf("link cqe[0] = %+v, want UserData=7310 Res=-EINVAL", lc0)
		}
		if lc1.UserData != 7311 || lc1.Res != -int32(linuxerr.ECANCELED.Errno()) {
			return fmt.Errorf("link cqe[1] = %+v, want UserData=7311 Res=-ECANCELED", lc1)
		}
		if err := putUserU32(task, rings2Addr+hostarch.Addr(params2.CqOff.Head), 2); err != nil {
			return err
		}

		// IOPRIO_CLASS_NONE rejects only nonzero low-3-bit level (1) and accepts
		// hint bits (1<<3) with level 0 on both READ and READ_MULTISHOT
		// (Linux block/ioprio.c:36,57-60, io_uring/rw.c:271-275,376).
		if err := putUserSQE(task, sqes2Addr, 2, linux.IOUringSqe{
			Opcode:          linux.IORING_OP_READ,
			IoPrio:          1 << 3, // IOPRIO_CLASS_NONE, hint=1, level=0 -> passes prep (EBADF on fd 128)
			Fd:              128,
			AddrOrSpliceOff: uint64(h.scratch + 0x400),
			Len:             1,
			UserData:        7320,
		}); err != nil {
			return err
		}
		if err := putUserSQE(task, sqes2Addr, 3, linux.IOUringSqe{
			Opcode:          linux.IORING_OP_READ,
			IoPrio:          1, // IOPRIO_CLASS_NONE, level=1 -> -EINVAL
			Fd:              128,
			AddrOrSpliceOff: uint64(h.scratch + 0x400),
			Len:             1,
			UserData:        7321,
		}); err != nil {
			return err
		}
		if err := putUserSQE(task, sqes2Addr, 4, linux.IOUringSqe{
			Opcode:          linux.IORING_OP_READ_MULTISHOT,
			Flags:           linux.IOSQE_BUFFER_SELECT,
			IoPrio:          1 << 3, // hint=1, level=0 -> passes prep (EBADF on fd 128)
			Fd:              128,
			BufIndexOrGroup: 0,
			UserData:        7322,
		}); err != nil {
			return err
		}
		if err := putUserSQE(task, sqes2Addr, 5, linux.IOUringSqe{
			Opcode:          linux.IORING_OP_READ_MULTISHOT,
			Flags:           linux.IOSQE_BUFFER_SELECT,
			IoPrio:          1, // IOPRIO_CLASS_NONE, level=1 -> -EINVAL
			Fd:              128,
			BufIndexOrGroup: 0,
			UserData:        7323,
		}); err != nil {
			return err
		}
		if err := putUserU32(task, rings2Addr+hostarch.Addr(params2.SqOff.Tail), 6); err != nil {
			return err
		}
		if _, _, err := ioUringEnterXplat(task, ioUringEnterNo, arch.SyscallArguments{
			{Value: uintptr(ring2FD)}, {Value: 4}, {Value: 0}, {Value: 0},
		}); err != nil {
			return fmt.Errorf("submit ioprio hint/mshot: %w", err)
		}
		// Without SUBMIT_ALL, submission stops at 7321 (-EINVAL), then resume for 7322..7323.
		if _, _, err := ioUringEnterXplat(task, ioUringEnterNo, arch.SyscallArguments{
			{Value: uintptr(ring2FD)}, {Value: 2}, {Value: 0}, {Value: 0},
		}); err != nil {
			return fmt.Errorf("submit ioprio mshot: %w", err)
		}
		want := map[uint64]int32{
			7320: -int32(linuxerr.EBADF.Errno()),
			7321: -int32(linuxerr.EINVAL.Errno()),
			7322: -int32(linuxerr.EBADF.Errno()),
			7323: -int32(linuxerr.EINVAL.Errno()),
		}
		for i := uint32(2); i < 6; i++ {
			c, err := getUserCQE(task, rings2Addr, params2, i)
			if err != nil {
				return err
			}
			if c.Res != want[c.UserData] {
				return fmt.Errorf("ioprio cqe[%d] = %+v, want Res=%d", i, c, want[c.UserData])
			}
		}
		return nil
	})
}

func TestIOUringLinkTimeoutAfterTimeout(t *testing.T) {
	h := bootIOUringTestTask(t, "iouring-timeout-ltimeout")
	h.run(t, func(task *kernel.Task) error {
		ringFD, params, ringsAddr, sqesAddr, err := setupRingForTask(
			task, h.scratch, 8, linux.IORING_SETUP_NO_SQARRAY, 0,
		)
		if err != nil {
			return err
		}
		ts1Addr := h.scratch + 0x400
		ts2Addr := h.scratch + 0x420
		var tsBuf [16]byte
		ts1 := linux.Timespec{Sec: 0, Nsec: int64(10 * time.Millisecond)}
		ts1.MarshalBytes(tsBuf[:])
		if _, err := task.CopyOutBytes(ts1Addr, tsBuf[:]); err != nil {
			return err
		}
		ts2 := linux.Timespec{Sec: 1, Nsec: 0}
		ts2.MarshalBytes(tsBuf[:])
		if _, err := task.CopyOutBytes(ts2Addr, tsBuf[:]); err != nil {
			return err
		}

		if err := putUserSQE(task, sqesAddr, 0, linux.IOUringSqe{
			Opcode:          linux.IORING_OP_TIMEOUT,
			Flags:           linux.IOSQE_IO_LINK,
			AddrOrSpliceOff: uint64(ts1Addr),
			Len:             1,
			UserData:        7401,
		}); err != nil {
			return err
		}
		if err := putUserSQE(task, sqesAddr, 1, linux.IOUringSqe{
			Opcode:          linux.IORING_OP_LINK_TIMEOUT,
			AddrOrSpliceOff: uint64(ts2Addr),
			Len:             1,
			UserData:        7402,
		}); err != nil {
			return err
		}
		if err := putUserU32(task, ringsAddr+hostarch.Addr(params.SqOff.Tail), 2); err != nil {
			return err
		}
		if _, err := ioUringEnterBounded(task, ringFD, 2, 2, 0, defaultTestEnterTimeout); err != nil {
			return fmt.Errorf("submit TIMEOUT -> LINK_TIMEOUT: %w", err)
		}
		got := make(map[uint64]int32, 2)
		for i := range uint32(2) {
			cqe, err := getUserCQE(task, ringsAddr, params, i)
			if err != nil {
				return err
			}
			got[cqe.UserData] = cqe.Res
		}
		wantETIME := -int32(linuxerr.ETIME.Errno())
		wantCanceled := -int32(linuxerr.ECANCELED.Errno())
		if got[7401] != wantETIME || got[7402] != wantCanceled {
			return fmt.Errorf("cqes = %v, want 7401:%d 7402:%d", got, wantETIME, wantCanceled)
		}
		if err := putUserU32(task, ringsAddr+hostarch.Addr(params.CqOff.Head), 2); err != nil {
			return err
		}

		r := taskRingCursor{ringFD: ringFD, params: params, ringsAddr: ringsAddr, sqesAddr: sqesAddr}
		return checkMissingLinkTimeoutUpdate(task, r, ts1Addr)
	})
}

// checkMissingLinkTimeoutUpdate updates a missing LINK_TIMEOUT with
// IORING_TIMEOUT_UPDATE | IORING_LINK_TIMEOUT_UPDATE (liburing
// io_uring_prep_timeout_update). The update must reach the lookup and fail
// with ENOENT, not EINVAL.
func checkMissingLinkTimeoutUpdate(task *kernel.Task, r taskRingCursor, tsAddr hostarch.Addr) error {
	// Update a missing LINK_TIMEOUT with IORING_TIMEOUT_UPDATE | IORING_LINK_TIMEOUT_UPDATE
	// (liburing io_uring_prep_timeout_update); must reach lookup (-ENOENT), not -EINVAL.
	updSQE := linux.IOUringSqe{
		Opcode:           linux.IORING_OP_TIMEOUT_REMOVE,
		AddrOrSpliceOff:  9999,
		OffOrAddrOrCmdOp: uint64(tsAddr),
		UserData:         7403,
	}
	var rawUpd [64]byte
	updSQE.MarshalBytes(rawUpd[:])
	hostarch.ByteOrder.PutUint32(rawUpd[28:32], linux.IORING_TIMEOUT_UPDATE|linux.IORING_LINK_TIMEOUT_UPDATE)
	if _, err := task.CopyOutBytes(r.sqesAddr+2*64, rawUpd[:]); err != nil {
		return err
	}
	if err := putUserU32(task, r.ringsAddr+hostarch.Addr(r.params.SqOff.Tail), 3); err != nil {
		return err
	}
	if _, err := ioUringEnterBounded(task, r.ringFD, 1, 1, 0, defaultTestEnterTimeout); err != nil {
		return fmt.Errorf("submit LINK_TIMEOUT_UPDATE: %w", err)
	}
	cqe2, err := getUserCQE(task, r.ringsAddr, r.params, 2)
	if err != nil {
		return err
	}
	if cqe2.UserData != 7403 || cqe2.Res != -int32(linuxerr.ENOENT.Errno()) {
		return fmt.Errorf("update cqe = %+v, want UserData=7403 Res=-ENOENT", cqe2)
	}
	return nil
}

func TestIOUringLinkTimeoutSkipCQESuccess(t *testing.T) {
	h := bootIOUringTestTask(t, "iouring-ltimeout-skip-cqe")
	h.run(t, func(task *kernel.Task) error {
		ringFD, params, ringsAddr, sqesAddr, err := setupRingForTask(
			task, h.scratch, 8, linux.IORING_SETUP_NO_SQARRAY, 0,
		)
		if err != nil {
			return err
		}
		tsAddr := h.scratch + 0x400
		var tsBuf [16]byte
		ts := linux.Timespec{Sec: 1, Nsec: 0}
		ts.MarshalBytes(tsBuf[:])
		if _, err := task.CopyOutBytes(tsAddr, tsBuf[:]); err != nil {
			return err
		}

		// 1. Disarmed LINK_TIMEOUT with IOSQE_CQE_SKIP_SUCCESS after inline NOP
		//    must suppress its -ECANCELED CQE, leaving only the final NOP CQE.
		if err := putUserSQE(task, sqesAddr, 0, linux.IOUringSqe{
			Opcode:   linux.IORING_OP_NOP,
			Flags:    linux.IOSQE_IO_LINK | linux.IOSQE_CQE_SKIP_SUCCESS,
			UserData: 7501,
		}); err != nil {
			return err
		}
		if err := putUserSQE(task, sqesAddr, 1, linux.IOUringSqe{
			Opcode:          linux.IORING_OP_LINK_TIMEOUT,
			Flags:           linux.IOSQE_IO_LINK | linux.IOSQE_CQE_SKIP_SUCCESS,
			AddrOrSpliceOff: uint64(tsAddr),
			Len:             1,
			UserData:        7502,
		}); err != nil {
			return err
		}
		if err := putUserSQE(task, sqesAddr, 2, linux.IOUringSqe{
			Opcode:   linux.IORING_OP_NOP,
			UserData: 7503,
		}); err != nil {
			return err
		}
		if err := putUserU32(task, ringsAddr+hostarch.Addr(params.SqOff.Tail), 3); err != nil {
			return err
		}
		if n, _, err := ioUringEnterXplat(task, ioUringEnterNo, arch.SyscallArguments{
			{Value: uintptr(ringFD)}, {Value: 3}, {Value: 1}, {Value: linux.IORING_ENTER_GETEVENTS},
		}); err != nil || n != 3 {
			return fmt.Errorf("enter disarmed ltimeout skip = (%d, %w), want (3, nil)", n, err)
		}
		cqTail, err := getUserU32(task, ringsAddr+hostarch.Addr(params.CqOff.Tail))
		if err != nil {
			return err
		}
		if cqTail != 1 {
			return fmt.Errorf("cq.tail = %d, want 1 (disarmed LINK_TIMEOUT must be skipped)", cqTail)
		}
		cqe0, err := getUserCQE(task, ringsAddr, params, 0)
		if err != nil {
			return err
		}
		if cqe0.UserData != 7503 || cqe0.Res != 0 {
			return fmt.Errorf("cqe[0] = %+v, want UserData=7503 Res=0", cqe0)
		}
		return nil
	})
}

func TestIOUringLinkTimeoutCancelReturnByOpcode(t *testing.T) {
	h := bootIOUringTestTask(t, "iouring-ltimeout-cancel-ret")
	h.run(t, func(task *kernel.Task) error {
		ringFD, params, ringsAddr, sqesAddr, err := setupRingForTask(
			task, h.scratch, 8, linux.IORING_SETUP_NO_SQARRAY, 0,
		)
		if err != nil {
			return err
		}
		futexAddr := h.scratch + 0x400
		if err := putUserU32(task, futexAddr, 0); err != nil {
			return err
		}
		tsAddr := h.scratch + 0x420
		var tsBuf [16]byte
		ts := linux.Timespec{Sec: 0, Nsec: int64(15 * time.Millisecond)}
		ts.MarshalBytes(tsBuf[:])
		if _, err := task.CopyOutBytes(tsAddr, tsBuf[:]); err != nil {
			return err
		}

		// FUTEX_WAIT -> LINK_TIMEOUT: Linux io_futex_cancel returns 1, so
		// io_req_task_link_timeout posts ret ?: -ETIME == 1 (while FUTEX_WAIT
		// posts -ECANCELED).
		sqe := linux.IOUringSqe{
			Opcode:           linux.IORING_OP_FUTEX_WAIT,
			Flags:            linux.IOSQE_IO_LINK,
			Fd:               linux.FUTEX2_SIZE_U32,
			AddrOrSpliceOff:  uint64(futexAddr),
			OffOrAddrOrCmdOp: 0,
			UserData:         7601,
		}
		var rawFutex [64]byte
		sqe.MarshalBytes(rawFutex[:])
		hostarch.ByteOrder.PutUint64(rawFutex[48:56], linux.FUTEX_BITSET_MATCH_ANY)
		if _, err := task.CopyOutBytes(sqesAddr, rawFutex[:]); err != nil {
			return err
		}
		if err := putUserSQE(task, sqesAddr, 1, linux.IOUringSqe{
			Opcode:          linux.IORING_OP_LINK_TIMEOUT,
			AddrOrSpliceOff: uint64(tsAddr),
			Len:             1,
			UserData:        7602,
		}); err != nil {
			return err
		}
		if err := putUserU32(task, ringsAddr+hostarch.Addr(params.SqOff.Tail), 2); err != nil {
			return err
		}
		if _, err := ioUringEnterBounded(task, ringFD, 2, 2, 0, defaultTestEnterTimeout); err != nil {
			return fmt.Errorf("submit FUTEX_WAIT -> LINK_TIMEOUT: %w", err)
		}
		got := make(map[uint64]int32, 2)
		for i := range uint32(2) {
			cqe, err := getUserCQE(task, ringsAddr, params, i)
			if err != nil {
				return err
			}
			got[cqe.UserData] = cqe.Res
		}
		wantCanceled := -int32(linuxerr.ECANCELED.Errno())
		if got[7601] != wantCanceled || got[7602] != 1 {
			return fmt.Errorf("futex link-timeout cqes = %v, want 7601:%d 7602:1", got, wantCanceled)
		}
		if err := putUserU32(task, ringsAddr+hostarch.Addr(params.CqOff.Head), 2); err != nil {
			return err
		}

		// IORING_REGISTER_SYNC_CANCEL on a pending FUTEX_WAIT must return 1
		// (Linux io_uring/futex.c:138-139 returns nr even without CANCEL_ALL).
		sqe2 := linux.IOUringSqe{
			Opcode:           linux.IORING_OP_FUTEX_WAIT,
			Fd:               linux.FUTEX2_SIZE_U32,
			AddrOrSpliceOff:  uint64(futexAddr),
			OffOrAddrOrCmdOp: 0,
			UserData:         7603,
		}
		sqe2.MarshalBytes(rawFutex[:])
		hostarch.ByteOrder.PutUint64(rawFutex[48:56], linux.FUTEX_BITSET_MATCH_ANY)
		if _, err := task.CopyOutBytes(sqesAddr+2*64, rawFutex[:]); err != nil {
			return err
		}
		if err := putUserU32(task, ringsAddr+hostarch.Addr(params.SqOff.Tail), 3); err != nil {
			return err
		}
		if n, _, err := ioUringEnterXplat(task, ioUringEnterNo, arch.SyscallArguments{
			{Value: uintptr(ringFD)}, {Value: 1}, {Value: 0}, {Value: 0},
		}); err != nil || n != 1 {
			return fmt.Errorf("submit FUTEX_WAIT = (%d, %v), want (1, nil)", n, err)
		}
		scAddr := h.scratch + 0x500
		var scBuf [64]byte
		sc := linux.IOUringSyncCancelReg{
			Addr:    7603,
			Timeout: linux.Timespec{Sec: -1, Nsec: -1},
		}
		sc.MarshalBytes(scBuf[:])
		if _, err := task.CopyOutBytes(scAddr, scBuf[:]); err != nil {
			return err
		}
		ret, _, err := ioUringRegisterXplat(task, ioUringRegisterNo, arch.SyscallArguments{
			{Value: uintptr(ringFD)}, {Value: linux.IORING_REGISTER_SYNC_CANCEL}, {Value: uintptr(scAddr)}, {Value: 1},
		})
		if err != nil || ret != 1 {
			return fmt.Errorf("SYNC_CANCEL(FUTEX_WAIT) = (%d, %v), want (1, nil)", ret, err)
		}
		return nil
	})
}

func TestIOUringEventFDRecursionAndMultishotLoopGuard(t *testing.T) {
	h := bootIOUringTestTask(t, "iouring-eventfd-guards")
	h.run(t, func(task *kernel.Task) error {
		// 1. DEFER_TASKRUN ring with registered eventfd: completing a NOP must
		//    signal the eventfd once (not twice via recursive task-work notify).
		ringFD, params, ringsAddr, sqesAddr, err := setupRingForTask(
			task, h.scratch, 8,
			linux.IORING_SETUP_NO_SQARRAY|linux.IORING_SETUP_SINGLE_ISSUER|linux.IORING_SETUP_DEFER_TASKRUN, 0,
		)
		if err != nil {
			return err
		}
		efdVal, _, err := Eventfd2(task, 0, arch.SyscallArguments{{Value: 0}, {Value: 0}})
		if err != nil {
			return fmt.Errorf("eventfd2: %w", err)
		}
		efd := int32(efdVal)
		efdArgAddr := h.scratch + 0x400
		if err := putUserU32(task, efdArgAddr, uint32(efd)); err != nil {
			return err
		}
		if _, _, err := ioUringRegisterXplat(task, ioUringRegisterNo, arch.SyscallArguments{
			{Value: uintptr(ringFD)}, {Value: linux.IORING_REGISTER_EVENTFD}, {Value: uintptr(efdArgAddr)}, {Value: 1},
		}); err != nil {
			return fmt.Errorf("REGISTER_EVENTFD: %w", err)
		}

		// Disable eventfd, arm READ(efd), run a NOP (no signal), re-enable, run 1 NOP.
		cqFlagsAddr := ringsAddr + hostarch.Addr(params.CqOff.Flags)
		if err := putUserU32(task, cqFlagsAddr, linux.IORING_CQ_EVENTFD_DISABLED); err != nil {
			return err
		}
		valAddr := h.scratch + 0x420
		if err := putUserSQE(task, sqesAddr, 0, linux.IOUringSqe{
			Opcode:          linux.IORING_OP_READ,
			Fd:              efd,
			AddrOrSpliceOff: uint64(valAddr),
			Len:             8,
			UserData:        7701,
		}); err != nil {
			return err
		}
		if err := putUserU32(task, ringsAddr+hostarch.Addr(params.SqOff.Tail), 1); err != nil {
			return err
		}
		if n, _, err := ioUringEnterXplat(task, ioUringEnterNo, arch.SyscallArguments{
			{Value: uintptr(ringFD)}, {Value: 1}, {Value: 0}, {Value: 0},
		}); err != nil || n != 1 {
			return fmt.Errorf("arm eventfd read = (%d, %v)", n, err)
		}
		if err := putUserU32(task, cqFlagsAddr, 0); err != nil {
			return err
		}
		if err := putUserSQE(task, sqesAddr, 1, linux.IOUringSqe{
			Opcode:   linux.IORING_OP_NOP,
			UserData: 7702,
		}); err != nil {
			return err
		}
		if err := putUserU32(task, ringsAddr+hostarch.Addr(params.SqOff.Tail), 2); err != nil {
			return err
		}
		if _, err := ioUringEnterBounded(task, ringFD, 1, 2, 0, defaultTestEnterTimeout); err != nil {
			return fmt.Errorf("submit NOP and wait eventfd read: %w", err)
		}
		var readBuf [8]byte
		if _, err := task.CopyInBytes(valAddr, readBuf[:]); err != nil {
			return err
		}
		if gotVal := hostarch.ByteOrder.Uint64(readBuf[:]); gotVal != 1 {
			return fmt.Errorf("eventfd counter = %d, want 1", gotVal)
		}

		// 2. POLL_ADD_MULTISHOT on the ring's own registered eventfd must drop
		//    multishot on self-wakeup (EPOLL_URING_WAKE) and post no extra CQEs.
		ring2FD, params2, rings2Addr, sqes2Addr, err := setupRingForTask(
			task, h.scratch+0x800, 8, linux.IORING_SETUP_NO_SQARRAY, 0,
		)
		if err != nil {
			return err
		}
		efd2Val, _, err := Eventfd2(task, 0, arch.SyscallArguments{{Value: 0}, {Value: 0}})
		if err != nil {
			return fmt.Errorf("eventfd2 #2: %w", err)
		}
		efd2 := int32(efd2Val)
		if err := putUserU32(task, efdArgAddr, uint32(efd2)); err != nil {
			return err
		}
		if _, _, err := ioUringRegisterXplat(task, ioUringRegisterNo, arch.SyscallArguments{
			{Value: uintptr(ring2FD)}, {Value: linux.IORING_REGISTER_EVENTFD}, {Value: uintptr(efdArgAddr)}, {Value: 1},
		}); err != nil {
			return fmt.Errorf("REGISTER_EVENTFD #2: %w", err)
		}
		pollSQE := linux.IOUringSqe{
			Opcode:   linux.IORING_OP_POLL_ADD,
			Fd:       efd2,
			Len:      linux.IORING_POLL_ADD_MULTI,
			UserData: 7711,
		}
		var rawPoll [64]byte
		pollSQE.MarshalBytes(rawPoll[:])
		hostarch.ByteOrder.PutUint32(rawPoll[28:32], linux.POLLIN)
		if _, err := task.CopyOutBytes(sqes2Addr, rawPoll[:]); err != nil {
			return err
		}
		if err := putUserSQE(task, sqes2Addr, 1, linux.IOUringSqe{
			Opcode:   linux.IORING_OP_NOP,
			UserData: 7712,
		}); err != nil {
			return err
		}
		if err := putUserU32(task, rings2Addr+hostarch.Addr(params2.SqOff.Tail), 2); err != nil {
			return err
		}
		if _, err := ioUringEnterBounded(task, ring2FD, 2, 2, 0, defaultTestEnterTimeout); err != nil {
			return fmt.Errorf("evloop wait 2 CQEs: %w", err)
		}
		cqTail, err := getUserU32(task, rings2Addr+hostarch.Addr(params2.CqOff.Tail))
		if err != nil {
			return err
		}
		if cqTail != 2 {
			return fmt.Errorf("evloop cq.tail = %d, want 2 (no recursive CQE storm)", cqTail)
		}
		return nil
	})
}

func TestIOUringDeferTaskrunSingleIssuerEExistAfterIssuerExit(t *testing.T) {
	h := bootIOUringTestTask(t, "iouring-defer-issuer-exit")
	var (
		ringFD    int32
		params    linux.IOUringParams
		ringsAddr hostarch.Addr
		sqesAddr  hostarch.Addr
		efd       int32
		sibTask   *kernel.Task
	)
	h.run(t, func(task *kernel.Task) error {
		var err error
		ringFD, params, ringsAddr, sqesAddr, err = setupRingForTask(
			task, h.scratch, 8,
			linux.IORING_SETUP_NO_SQARRAY|linux.IORING_SETUP_SINGLE_ISSUER|linux.IORING_SETUP_DEFER_TASKRUN|linux.IORING_SETUP_R_DISABLED, 0,
		)
		if err != nil {
			return err
		}
		v, _, err := Eventfd2(task, 0, arch.SyscallArguments{{Value: 0}, {Value: 0}})
		if err != nil {
			return fmt.Errorf("eventfd2: %w", err)
		}
		efd = int32(v)
		tid, _, err := task.Clone(&linux.CloneArgs{
			Flags: linux.CLONE_VM | linux.CLONE_FS | linux.CLONE_FILES | linux.CLONE_SIGHAND | linux.CLONE_THREAD,
		})
		if err != nil {
			return fmt.Errorf("Clone sibling thread: %w", err)
		}
		sibTask = task.PIDNamespace().TaskWithID(tid)
		if sibTask == nil {
			return fmt.Errorf("missing cloned sibling task tid=%d", tid)
		}
		return nil
	})
	plat := h.k.Platform.(*ioUringTestPlatform)
	plat.mu.Lock()
	sibPctx := plat.contexts[len(plat.contexts)-1]
	plat.mu.Unlock()

	// 1. Sibling thread in the same ThreadGroup enables the ring, arms
	//    READ(efd), and exits via real SYS_exit(0). Because the thread group
	//    remains alive, the non-tracked DEFER_TASKRUN request stays parked
	//    without posting a CQE, and the leader's GETEVENTS returns -EEXIST.
	sibDone := make(chan error, 1)
	sibTask.RegisterWork(ioUringTaskWork(func(st *kernel.Task) {
		if _, _, err := ioUringRegisterXplat(st, ioUringRegisterNo, arch.SyscallArguments{
			{Value: uintptr(ringFD)}, {Value: linux.IORING_REGISTER_ENABLE_RINGS},
		}); err != nil {
			sibDone <- fmt.Errorf("ENABLE_RINGS: %w", err)
			return
		}
		if err := putUserSQE(st, sqesAddr, 0, linux.IOUringSqe{
			Opcode:          linux.IORING_OP_READ,
			Fd:              efd,
			AddrOrSpliceOff: uint64(h.scratch + 0x500),
			Len:             8,
			UserData:        7801,
		}); err != nil {
			sibDone <- err
			return
		}
		if err := putUserU32(st, ringsAddr+hostarch.Addr(params.SqOff.Tail), 1); err != nil {
			sibDone <- err
			return
		}
		if n, _, err := ioUringEnterXplat(st, ioUringEnterNo, arch.SyscallArguments{
			{Value: uintptr(ringFD)}, {Value: 1},
		}); err != nil || n != 1 {
			sibDone <- fmt.Errorf("sibling submit = (%d, %v)", n, err)
			return
		}
		sibPctx.exitSyscall.Store(true)
		sibDone <- nil
	}))
	sibTask.Interrupt()
	select {
	case err := <-sibDone:
		if err != nil {
			t.Fatalf("sibling setup: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("timed out waiting for sibling setup")
	}
	sibTask.Interrupt()

	// Wait for sibling thread to finish exiting via SYS_exit.
	deadline := time.Now().Add(5 * time.Second)
	for sibTask.ExitState() == kernel.TaskExitNone {
		if time.Now().After(deadline) {
			t.Fatal("sibling issuer thread did not exit via SYS_exit")
		}
		time.Sleep(time.Millisecond)
	}
	for h.task.ThreadGroup().Count() > 1 {
		if time.Now().After(deadline) {
			t.Fatal("sibling issuer thread did not leave thread group")
		}
		time.Sleep(time.Millisecond)
	}

	h.run(t, func(task *kernel.Task) error {
		eFile := task.GetFile(efd)
		if eFile == nil {
			return fmt.Errorf("missing efd")
		}
		defer eFile.DecRef(task)
		var one [8]byte
		hostarch.ByteOrder.PutUint64(one[:], 1)
		if _, err := eFile.Write(task, usermem.BytesIOSequence(one[:]), vfs.WriteOptions{}); err != nil {
			return err
		}
		// CQ must stay empty so io_uring_wait_cqe enters io_uring_enter and gets EEXIST.
		cqTail, err := getUserU32(task, ringsAddr+hostarch.Addr(params.CqOff.Tail))
		if err != nil {
			return err
		}
		if cqTail != 0 {
			return fmt.Errorf("cq.tail = %d after sibling exit and eventfd write, want 0", cqTail)
		}
		_, _, err = ioUringEnterXplat(task, ioUringEnterNo, arch.SyscallArguments{
			{Value: uintptr(ringFD)}, {Value: 0}, {Value: 1}, {Value: linux.IORING_ENTER_GETEVENTS},
		})
		if !linuxerr.Equals(linuxerr.EEXIST, err) {
			return fmt.Errorf("GETEVENTS from non-issuer = %v, want EEXIST", err)
		}
		return nil
	})

	// 2. Single-threaded child process creates its own DEFER_TASKRUN ring,
	//    maps it, arms READ(efd), and exits without closing the ring. Group
	//    exit must cancel the hasMM request so the Ring <-> MM VMA cycle
	//    breaks and Ring.Release runs (pollfree regression).
	sctx := h.k.SupervisorContext()
	fdt := h.task.FDTable().Fork(sctx, math.MaxInt32)
	mntns := h.task.MountNamespace()
	mntns.IncRef()
	childTG, childTID, err := h.k.CreateProcess(kernel.CreateProcessArgs{
		Filename:             "/init",
		Argv:                 []string{"/init"},
		WorkingDirectory:     "/",
		Credentials:          h.task.Credentials(),
		FDTable:              fdt,
		MountNamespace:       mntns,
		Limits:               h.task.Limits(),
		MaxSymlinkTraversals: linux.MaxSymlinkTraversals,
		UTSNamespace:         h.k.RootUTSNamespace(),
		IPCNamespace:         h.k.RootIPCNamespace(),
		PIDNamespace:         h.k.RootPIDNamespace(),
		Origin:               kernel.OriginExec,
	})
	fdt.DecRef(sctx)
	if err != nil {
		mntns.DecRef(sctx)
		t.Fatalf("CreateProcess(child): %v", err)
	}
	childTask := childTG.Leader()
	childTask.Start(childTID)
	childDone := make(chan error, 1)
	childTask.RegisterWork(ioUringTaskWork(func(ct *kernel.Task) {
		defer func() {
			ct.PrepareExit(linux.WaitStatusExit(0))
		}()
		scratch, err := ct.MemoryManager().MMap(ct, memmap.MMapOpts{
			Length:   uint64(2 * hostarch.PageSize),
			Private:  true,
			Perms:    hostarch.ReadWrite,
			MaxPerms: hostarch.ReadWrite,
		})
		if err != nil {
			childDone <- err
			return
		}
		cRingFD, cParams, cRings, cSQEs, err := setupRingForTask(
			ct, scratch, 4,
			linux.IORING_SETUP_NO_SQARRAY|linux.IORING_SETUP_SINGLE_ISSUER|linux.IORING_SETUP_DEFER_TASKRUN, 0,
		)
		if err != nil {
			childDone <- err
			return
		}
		v, _, err := Eventfd2(ct, 0, arch.SyscallArguments{{Value: 0}, {Value: 0}})
		if err != nil {
			childDone <- err
			return
		}
		if err := putUserSQE(ct, cSQEs, 0, linux.IOUringSqe{
			Opcode:          linux.IORING_OP_READ,
			Fd:              int32(v),
			AddrOrSpliceOff: uint64(scratch + hostarch.Addr(hostarch.PageSize)),
			Len:             8,
			UserData:        7802,
		}); err != nil {
			childDone <- err
			return
		}
		if err := putUserU32(ct, cRings+hostarch.Addr(cParams.SqOff.Tail), 1); err != nil {
			childDone <- err
			return
		}
		if n, _, err := ioUringEnterXplat(ct, ioUringEnterNo, arch.SyscallArguments{
			{Value: uintptr(cRingFD)}, {Value: 1},
		}); err != nil || n != 1 {
			childDone <- fmt.Errorf("child submit = (%d, %v)", n, err)
			return
		}
		childDone <- nil
	}))
	childTask.Interrupt()
	select {
	case err := <-childDone:
		if err != nil {
			t.Fatalf("child setup: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("timed out waiting for child setup")
	}
	_ = h.k.SendExternalSignalThreadGroup(childTG, &linux.SignalInfo{Signo: int32(linux.SIGKILL)})

	// Close and unmap parent's ring so only the child's ring could block
	// QuiesceForSave if group exit failed to break the Ring <-> MM cycle.
	h.run(t, func(task *kernel.Task) error {
		if f := task.FDTable().Remove(task, ringFD); f != nil {
			f.DecRef(task)
		}
		_ = task.MemoryManager().MUnmap(task, ringsAddr, uint64(hostarch.PageSize))
		_ = task.MemoryManager().MUnmap(task, sqesAddr, uint64(hostarch.PageSize))
		return nil
	})
	// Wait for both rings (parent closed + child exited) to drop to 0.
	qDeadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(qDeadline) {
		if st := iouring.SandboxStats(h.k); st.Rings == 0 && st.Workers == 0 {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	if st := iouring.SandboxStats(h.k); st.Rings != 0 || st.Workers != 0 {
		t.Fatalf("child DEFER_TASKRUN ring leaked after group exit: stats=%+v", st)
	}
}

func TestIOUringFixedFDInstallRejectsPersonality(t *testing.T) {
	h := bootIOUringTestTask(t, "iouring-fd-install-creds")
	h.run(t, func(task *kernel.Task) error {
		ringFD, params, ringsAddr, sqesAddr, err := setupRingForTask(
			task, h.scratch, 8, linux.IORING_SETUP_NO_SQARRAY, 0,
		)
		if err != nil {
			return err
		}
		if err := pipe2(task, h.scratch+0x400, 0); err != nil {
			return err
		}
		var pBuf [8]byte
		if _, err := task.CopyInBytes(h.scratch+0x400, pBuf[:]); err != nil {
			return err
		}
		rFD := int32(hostarch.ByteOrder.Uint32(pBuf[0:4]))
		wFD := int32(hostarch.ByteOrder.Uint32(pBuf[4:8]))
		defer task.FDTable().Remove(task, rFD)
		defer task.FDTable().Remove(task, wFD)

		fdArrAddr := h.scratch + 0x420
		if err := putUserU32(task, fdArrAddr, uint32(rFD)); err != nil {
			return err
		}
		if _, _, err := ioUringRegisterXplat(task, ioUringRegisterNo, arch.SyscallArguments{
			{Value: uintptr(ringFD)}, {Value: linux.IORING_REGISTER_FILES}, {Value: uintptr(fdArrAddr)}, {Value: 1},
		}); err != nil {
			return fmt.Errorf("REGISTER_FILES: %w", err)
		}
		credID, _, err := ioUringRegisterXplat(task, ioUringRegisterNo, arch.SyscallArguments{
			{Value: uintptr(ringFD)}, {Value: linux.IORING_REGISTER_PERSONALITY}, {Value: 0}, {Value: 0},
		})
		if err != nil || credID == 0 {
			return fmt.Errorf("REGISTER_PERSONALITY = (%d, %v)", credID, err)
		}

		var rawSQE [64]byte
		sqe := linux.IOUringSqe{
			Opcode:   linux.IORING_OP_FIXED_FD_INSTALL,
			Flags:    linux.IOSQE_FIXED_FILE,
			Fd:       0,
			UserData: 7901,
		}
		sqe.MarshalBytes(rawSQE[:])
		hostarch.ByteOrder.PutUint16(rawSQE[42:44], uint16(credID))
		if _, err := task.CopyOutBytes(sqesAddr, rawSQE[:]); err != nil {
			return err
		}
		if err := putUserU32(task, ringsAddr+hostarch.Addr(params.SqOff.Tail), 1); err != nil {
			return err
		}
		if _, err := ioUringEnterBounded(task, ringFD, 1, 1, 0, defaultTestEnterTimeout); err != nil {
			return fmt.Errorf("enter FIXED_FD_INSTALL with personality: %w", err)
		}
		cqe, err := getUserCQE(task, ringsAddr, params, 0)
		if err != nil {
			return err
		}
		if cqe.UserData != 7901 || cqe.Res != -int32(linuxerr.EPERM.Errno()) {
			return fmt.Errorf("cqe = %+v, want UserData=7901 Res=-EPERM", cqe)
		}
		return nil
	})
}

func TestIOUringReadvBufferSelect(t *testing.T) {
	h := bootIOUringTestTask(t, "iouring-readv-bufsel")
	h.run(t, func(task *kernel.Task) error {
		ringFD, params, ringsAddr, sqesAddr, err := setupRingForTask(
			task, h.scratch, 8, linux.IORING_SETUP_NO_SQARRAY, 0,
		)
		if err != nil {
			return err
		}
		if err := pipe2(task, h.scratch+0x400, 0); err != nil {
			return err
		}
		var pBuf [8]byte
		if _, err := task.CopyInBytes(h.scratch+0x400, pBuf[:]); err != nil {
			return err
		}
		rFD := int32(hostarch.ByteOrder.Uint32(pBuf[0:4]))
		wFD := int32(hostarch.ByteOrder.Uint32(pBuf[4:8]))
		defer task.FDTable().Remove(task, rFD)
		defer task.FDTable().Remove(task, wFD)

		// Provide 1 buffer of 16 bytes in group 3.
		pbufAddr := h.scratch + 0x500
		if err := putUserSQE(task, sqesAddr, 0, linux.IOUringSqe{
			Opcode:           linux.IORING_OP_PROVIDE_BUFFERS,
			AddrOrSpliceOff:  uint64(pbufAddr),
			Len:              16,
			Fd:               1,
			BufIndexOrGroup:  3,
			OffOrAddrOrCmdOp: 7,
			UserData:         8001,
		}); err != nil {
			return err
		}
		if err := putUserU32(task, ringsAddr+hostarch.Addr(params.SqOff.Tail), 1); err != nil {
			return err
		}
		if _, err := ioUringEnterBounded(task, ringFD, 1, 1, 0, defaultTestEnterTimeout); err != nil {
			return fmt.Errorf("PROVIDE_BUFFERS: %w", err)
		}
		cqe0, err := getUserCQE(task, ringsAddr, params, 0)
		if err != nil || cqe0.Res != 0 {
			return fmt.Errorf("PROVIDE_BUFFERS cqe = (%+v, %v)", cqe0, err)
		}

		wFile := task.GetFile(wFD)
		defer wFile.DecRef(task)
		if _, err := wFile.Write(task, usermem.BytesIOSequence([]byte("vecbuf")), vfs.WriteOptions{}); err != nil {
			return err
		}

		// READV with IOSQE_BUFFER_SELECT, iov_base=NULL, iov_len=16, nr_vecs=1.
		iovAddr := h.scratch + 0x540
		var iovBuf [16]byte
		hostarch.ByteOrder.PutUint64(iovBuf[0:8], 0)
		hostarch.ByteOrder.PutUint64(iovBuf[8:16], 16)
		if _, err := task.CopyOutBytes(iovAddr, iovBuf[:]); err != nil {
			return err
		}
		if err := putUserSQE(task, sqesAddr, 1, linux.IOUringSqe{
			Opcode:          linux.IORING_OP_READV,
			Flags:           linux.IOSQE_BUFFER_SELECT,
			Fd:              rFD,
			AddrOrSpliceOff: uint64(iovAddr),
			Len:             1,
			BufIndexOrGroup: 3,
			UserData:        8002,
		}); err != nil {
			return err
		}
		if err := putUserU32(task, ringsAddr+hostarch.Addr(params.SqOff.Tail), 2); err != nil {
			return err
		}
		if _, err := ioUringEnterBounded(task, ringFD, 1, 2, 0, defaultTestEnterTimeout); err != nil {
			return fmt.Errorf("READV buf select: %w", err)
		}
		cqe1, err := getUserCQE(task, ringsAddr, params, 1)
		if err != nil {
			return err
		}
		if cqe1.UserData != 8002 || cqe1.Res != 6 || cqe1.Flags&linux.IORING_CQE_F_BUFFER == 0 || (cqe1.Flags>>linux.IORING_CQE_BUFFER_SHIFT) != 7 {
			return fmt.Errorf("READV buf select cqe = %+v, want Res=6 F_BUFFER bid=7", cqe1)
		}
		got := make([]byte, 6)
		if _, err := task.CopyInBytes(pbufAddr, got); err != nil {
			return err
		}
		if string(got) != "vecbuf" {
			return fmt.Errorf("read data = %q, want %q", got, "vecbuf")
		}
		return nil
	})
}

// TestIOUringKnownNonEngineDivergencesPlainSyscalls proves with plain Linux
// syscalls (no io_uring) that the guest behaviors causing liburing poll (#12)
// and connect-rep to fail live outside io_uring.
func TestIOUringKnownNonEngineDivergencesPlainSyscalls(t *testing.T) {
	h := bootIOUringTestTask(t, "iouring-plain-syscall-proof")
	h.run(t, func(task *kernel.Task) error {
		// 1. Plain AF_UNIX SOCK_STREAM SO_SNDBUF=1 + 2-byte send + poll(POLLOUT):
		//    pkg/sentry/socket/unix/transport/unix.go clamps SO_SNDBUF to 4096
		//    with payload-only accounting, so POLLOUT remains set (Linux clears
		//    POLLOUT via sk_buff truesize overhead).
		svAddr := h.scratch + 0x400
		if _, _, err := SocketPair(task, 0, arch.SyscallArguments{
			{Value: linux.AF_UNIX},
			{Value: uintptr(linux.SOCK_STREAM)},
			{Value: 0},
			{Value: uintptr(svAddr)},
		}); err != nil {
			return fmt.Errorf("socketpair: %w", err)
		}
		var svBuf [8]byte
		if _, err := task.CopyInBytes(svAddr, svBuf[:]); err != nil {
			return err
		}
		sp0 := int32(hostarch.ByteOrder.Uint32(svBuf[0:4]))
		sp1 := int32(hostarch.ByteOrder.Uint32(svBuf[4:8]))
		defer func() {
			if f := task.FDTable().Remove(task, sp0); f != nil {
				f.DecRef(task)
			}
			if f := task.FDTable().Remove(task, sp1); f != nil {
				f.DecRef(task)
			}
		}()

		optAddr := h.scratch + 0x410
		if err := putUserU32(task, optAddr, 1); err != nil {
			return err
		}
		if _, _, err := SetSockOpt(task, 0, arch.SyscallArguments{
			{Value: uintptr(sp0)},
			{Value: linux.SOL_SOCKET},
			{Value: linux.SO_SNDBUF},
			{Value: uintptr(optAddr)},
			{Value: 4},
		}); err != nil {
			return fmt.Errorf("setsockopt(SO_SNDBUF=1): %w", err)
		}
		payloadAddr := h.scratch + 0x420
		if _, err := task.CopyOutBytes(payloadAddr, []byte{0x41, 0x42}); err != nil {
			return err
		}
		if n, _, err := SendTo(task, 0, arch.SyscallArguments{
			{Value: uintptr(sp0)},
			{Value: uintptr(payloadAddr)},
			{Value: 2},
			{Value: 0},
			{Value: 0},
			{Value: 0},
		}); err != nil || n != 2 {
			return fmt.Errorf("send(2 bytes) = (%d, %w), want (2, nil)", n, err)
		}
		pfdAddr := h.scratch + 0x430
		var pfd [8]byte
		hostarch.ByteOrder.PutUint32(pfd[0:4], uint32(sp0))
		hostarch.ByteOrder.PutUint16(pfd[4:6], uint16(linux.POLLIN|linux.POLLOUT))
		if _, err := task.CopyOutBytes(pfdAddr, pfd[:]); err != nil {
			return err
		}
		if n, _, err := Poll(task, 0, arch.SyscallArguments{
			{Value: uintptr(pfdAddr)},
			{Value: 1},
			{Value: 0},
		}); err != nil || n != 1 {
			return fmt.Errorf("plain poll(sp0) = (%d, %w), want (1, nil)", n, err)
		}
		if _, err := task.CopyInBytes(pfdAddr, pfd[:]); err != nil {
			return err
		}
		revents := hostarch.ByteOrder.Uint16(pfd[6:8])
		if revents&linux.POLLOUT == 0 {
			return fmt.Errorf("plain poll(sp0) revents = %#x, expected POLLOUT set due to 4096-byte payload-only unix transport queue", revents)
		}
		return nil
	})
}

// TestIOUringCancelAllReturnsTrueCountAcrossFutexWaitidAndWorker pins the
// Section 11.7 contract that IORING_ASYNC_CANCEL_ALL returns the exact count N
// of cancelled requests across futex, waitid, and worker targets (and in
// IORING_REGISTER_SYNC_CANCEL).
func TestIOUringCancelAllReturnsTrueCountAcrossFutexWaitidAndWorker(t *testing.T) {
	h := bootIOUringTestTask(t, "iouring-cancel-all-counts")
	var childPctx *ioUringTestPlatformContext
	h.run(t, func(task *kernel.Task) error {
		ringFD, params, ringsAddr, sqesAddr, err := setupRingForTask(
			task, h.scratch, 16, linux.IORING_SETUP_NO_SQARRAY, 32,
		)
		if err != nil {
			return err
		}
		var sq, cq uint32
		putCancel := func(udTarget, udSelf uint64, flags uint32) error {
			sqe := linux.IOUringSqe{
				Opcode:          linux.IORING_OP_ASYNC_CANCEL,
				AddrOrSpliceOff: udTarget,
				UserData:        udSelf,
			}
			var raw [64]byte
			sqe.MarshalBytes(raw[:])
			hostarch.ByteOrder.PutUint32(raw[28:32], flags)
			_, err := task.CopyOutBytes(sqesAddr+hostarch.Addr((sq&(params.SqEntries-1))*64), raw[:])
			return err
		}
		submitN := func(n uint32, minComp uint32) error {
			if err := putUserU32(task, ringsAddr+hostarch.Addr(params.SqOff.Tail), sq); err != nil {
				return err
			}
			_, err := enterWithTimeout(task, ringFD, h.scratch+1024, n, minComp, 5*time.Second)
			return err
		}
		drainCQEs := func(n uint32) ([]linux.IOUringCqe, error) {
			out := make([]linux.IOUringCqe, n)
			for i := range n {
				c, err := getUserCQEByMask(task, ringsAddr, params, cq)
				if err != nil {
					return nil, err
				}
				out[i] = c
				cq++
			}
			if err := putUserU32(task, ringsAddr+hostarch.Addr(params.CqOff.Head), cq); err != nil {
				return nil, err
			}
			return out, nil
		}

		// 1. Two parked FUTEX_WAIT requests -> ASYNC_CANCEL_ALL returns Res=2.
		futexAddr := h.scratch + 512
		if err := putUserU32(task, futexAddr, 9); err != nil {
			return err
		}
		for range 2 {
			if err := putUserFutexSQE(task, sqesAddr, sq&(params.SqEntries-1), linux.IOUringSqe{
				Opcode:           linux.IORING_OP_FUTEX_WAIT,
				Fd:               int32(linux.FUTEX2_SIZE_U32 | linux.FUTEX2_PRIVATE),
				AddrOrSpliceOff:  uint64(futexAddr),
				OffOrAddrOrCmdOp: 9,
				UserData:         8100,
			}, linux.FUTEX_BITSET_MATCH_ANY); err != nil {
				return err
			}
			sq++
		}
		if err := putCancel(8100, 8101, linux.IORING_ASYNC_CANCEL_ALL); err != nil {
			return err
		}
		sq++
		if err := submitN(3, 3); err != nil {
			return fmt.Errorf("futex CANCEL_ALL: %w", err)
		}
		cqes, err := drainCQEs(3)
		if err != nil {
			return err
		}
		var cancelRes int32 = -1
		var cancelled int
		for _, c := range cqes {
			switch c.UserData {
			case 8101:
				cancelRes = c.Res
			case 8100:
				if c.Res == -int32(linuxerr.ECANCELED.Errno()) {
					cancelled++
				}
			}
		}
		if cancelRes != 2 || cancelled != 2 {
			return fmt.Errorf("futex CANCEL_ALL: cancelRes=%d cancelled=%d, want 2/2 (cqes=%+v)", cancelRes, cancelled, cqes)
		}

		// 2. Two parked FUTEX_WAIT requests -> REGISTER_SYNC_CANCEL(ALL) returns 2.
		for range 2 {
			if err := putUserFutexSQE(task, sqesAddr, sq&(params.SqEntries-1), linux.IOUringSqe{
				Opcode:           linux.IORING_OP_FUTEX_WAIT,
				Fd:               int32(linux.FUTEX2_SIZE_U32 | linux.FUTEX2_PRIVATE),
				AddrOrSpliceOff:  uint64(futexAddr),
				OffOrAddrOrCmdOp: 9,
				UserData:         8150,
			}, linux.FUTEX_BITSET_MATCH_ANY); err != nil {
				return err
			}
			sq++
		}
		if err := submitN(2, 0); err != nil {
			return fmt.Errorf("submit futex for SYNC_CANCEL: %w", err)
		}
		scReg := linux.IOUringSyncCancelReg{
			Addr:    8150,
			Flags:   linux.IORING_ASYNC_CANCEL_ALL,
			Timeout: linux.Timespec{Sec: -1, Nsec: -1},
		}
		var scBuf [64]byte
		scReg.MarshalBytes(scBuf[:])
		scAddr := h.scratch + 640
		if _, err := task.CopyOutBytes(scAddr, scBuf[:]); err != nil {
			return err
		}
		scRet, _, err := ioUringRegisterXplat(task, ioUringRegisterNo, arch.SyscallArguments{
			{Value: uintptr(ringFD)}, {Value: linux.IORING_REGISTER_SYNC_CANCEL}, {Value: uintptr(scAddr)}, {Value: 1},
		})
		if err != nil || scRet != 2 {
			return fmt.Errorf("SYNC_CANCEL(ALL, 2 futex) = (%d, %v), want (2, nil)", scRet, err)
		}
		if _, err := drainCQEs(2); err != nil {
			return err
		}

		// 3. Two parked WAITID requests -> ASYNC_CANCEL_ALL returns Res=2.
		var childPID int32
		childPID, childPctx, err = forkTestChild(task)
		if err != nil {
			return err
		}
		sigAddr := h.scratch + 768
		for range 2 {
			if err := putUserWaitidSQE(task, sqesAddr, sq&(params.SqEntries-1), linux.IOUringSqe{
				Opcode:           linux.IORING_OP_WAITID,
				Fd:               childPID,
				Len:              linux.P_PID,
				OffOrAddrOrCmdOp: uint64(sigAddr),
				UserData:         8200,
			}, linux.WEXITED); err != nil {
				return err
			}
			sq++
		}
		if err := putCancel(8200, 8201, linux.IORING_ASYNC_CANCEL_ALL); err != nil {
			return err
		}
		sq++
		if err := submitN(3, 3); err != nil {
			return fmt.Errorf("waitid CANCEL_ALL: %w", err)
		}
		cqes, err = drainCQEs(3)
		if err != nil {
			return err
		}
		cancelRes = -1
		cancelled = 0
		for _, c := range cqes {
			switch c.UserData {
			case 8201:
				cancelRes = c.Res
			case 8200:
				if c.Res == -int32(linuxerr.ECANCELED.Errno()) {
					cancelled++
				}
			}
		}
		if cancelRes != 2 || cancelled != 2 {
			return fmt.Errorf("waitid CANCEL_ALL: cancelRes=%d cancelled=%d, want 2/2 (cqes=%+v)", cancelRes, cancelled, cqes)
		}

		// 4. Two parked worker/poll READs on a pipe -> ASYNC_CANCEL_ALL returns Res=2.
		rfd, _, rFile, wFile, err := makePipeFDs(task, h.scratch+900)
		if err != nil {
			return err
		}
		defer rFile.DecRef(task)
		defer wFile.DecRef(task)
		for range 2 {
			if err := putUserSQE(task, sqesAddr, sq&(params.SqEntries-1), linux.IOUringSqe{
				Opcode:          linux.IORING_OP_READ,
				Flags:           linux.IOSQE_ASYNC,
				Fd:              rfd,
				AddrOrSpliceOff: uint64(h.scratch + 960),
				Len:             8,
				UserData:        8300,
			}); err != nil {
				return err
			}
			sq++
		}
		if err := putCancel(8300, 8301, linux.IORING_ASYNC_CANCEL_ALL); err != nil {
			return err
		}
		sq++
		if err := submitN(3, 3); err != nil {
			return fmt.Errorf("worker read CANCEL_ALL: %w", err)
		}
		cqes, err = drainCQEs(3)
		if err != nil {
			return err
		}
		cancelRes = -1
		cancelled = 0
		for _, c := range cqes {
			switch c.UserData {
			case 8301:
				cancelRes = c.Res
			case 8300:
				if c.Res == -int32(linuxerr.ECANCELED.Errno()) {
					cancelled++
				}
			}
		}
		if cancelRes != 2 || cancelled != 2 {
			return fmt.Errorf("worker read CANCEL_ALL: cancelRes=%d cancelled=%d, want 2/2 (cqes=%+v)", cancelRes, cancelled, cqes)
		}
		return nil
	})
	_ = childPctx
}

// TestIOUringRegisterChecksOpcodeBeforeFD verifies the order of the checks in
// Linux v6.18 io_uring/register.c:io_uring_register. An opcode at or above
// IORING_REGISTER_LAST returns EINVAL before the fd is looked up, and every
// fd == -1 call goes to io_uring_register_blind, which returns EINVAL for an
// opcode other than SEND_MSG_RING or QUERY.
func TestIOUringRegisterChecksOpcodeBeforeFD(t *testing.T) {
	h := bootIOUringTestTask(t, "iouring-register-order")
	h.run(t, func(task *kernel.Task) error {
		cases := []struct {
			name string
			fd   int32
			op   uint32
		}{
			{"unknown opcode on a bad fd", 9999, linux.IORING_REGISTER_LAST},
			{"unknown opcode on fd -1", -1, linux.IORING_REGISTER_LAST + 1},
			{"ring opcode on fd -1", -1, linux.IORING_REGISTER_PROBE},
			{"ring opcode on fd -1 with USE_REGISTERED_RING", -1, linux.IORING_REGISTER_PROBE | linux.IORING_REGISTER_USE_REGISTERED_RING},
			{"unimplemented QUERY on fd -1", -1, linux.IORING_REGISTER_QUERY},
		}
		for _, c := range cases {
			_, _, err := ioUringRegisterXplat(task, ioUringRegisterNo, arch.SyscallArguments{
				{Value: uintptr(c.fd)}, {Value: uintptr(c.op)}, {Value: 0}, {Value: 0},
			})
			if !linuxerr.Equals(linuxerr.EINVAL, err) {
				return fmt.Errorf("%s: io_uring_register(%d, %#x) err = %w, want EINVAL", c.name, c.fd, c.op, err)
			}
		}
		return nil
	})
}
