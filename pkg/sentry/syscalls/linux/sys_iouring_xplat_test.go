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
func ioUringEnterBounded(task *kernel.Task, ringFD int32, toSubmit, minComplete, flags uint32) (uintptr, error) {
	const d = defaultTestEnterTimeout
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

func bootIOUringTestTask(t *testing.T, name string) *ioUringTaskHarness {
	t.Helper()
	ensureIOUringTestEnv()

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
	if err := k.Init(kernel.InitKernelArgs{
		FeatureSet:        cpuid.HostFeatureSet(),
		Timekeeper:        tk,
		RootUserNamespace: userNS,
		ApplicationCores:  1,
		Vdso:              vdso,
		VdsoParams:        vdsoParams,
		RootUTSNamespace:  kernel.NewUTSNamespace("host", "domain", userNS),
		RootIPCNamespace:  kernel.NewIPCNamespace(userNS),
		RootPIDNamespace:  kernel.NewRootPIDNamespace(userNS),
		MaxFDLimit:        kernel.MaxFdLimit,
		Cgroup2FSInit:     cgroup2fs.NewFilesystem,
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
		rval, err = ioUringEnterBounded(task, ringFD, 2, 2, 0)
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
		rval, err := ioUringEnterBounded(task, ringFD, 1, 2, 0)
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
		if _, err := ioUringEnterBounded(task, ringFD, 0, 3, 0); err != nil {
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
		if _, err := ioUringEnterBounded(task, ringFD, 0, 1, 0); err != nil {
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
		if _, err := ioUringEnterBounded(task, ringFD, 2, 2, 0); err != nil {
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
	if _, err := ioUringEnterBounded(task, r.ringFD, 1, 1, 0); err != nil {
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
