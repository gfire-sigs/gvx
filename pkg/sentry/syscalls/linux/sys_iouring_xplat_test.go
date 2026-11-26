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
	"sync"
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
	intrCh chan struct{}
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

func (c *ioUringTestPlatformContext) Switch(_ context.Context, _ platform.MemoryManager, _ *arch.Context64, _ int32) (*linux.SignalInfo, hostarch.AccessType, error) {
	<-c.intrCh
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
	<-done
	if panicVal != nil {
		t.Fatalf("task goroutine panicked: %v", panicVal)
	}
	if runErr != nil {
		t.Fatal(runErr)
	}
}

func bootIOUringTestTask(t *testing.T, name string) *ioUringTaskHarness {
	t.Helper()
	ensureIOUringTestEnv()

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
	t.Cleanup(func() {
		k.Kill(linux.WaitStatusExit(0))
		k.WaitExited()
	})

	h := &ioUringTaskHarness{
		k:    k,
		task: tg.Leader(),
		pctx: pctx,
	}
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

	file := task.GetFile(ringFD)
	if file == nil {
		return 0, params, 0, 0, fmt.Errorf("GetFile(%d) returned nil", ringFD)
	}
	defer file.DecRef(task)

	ringsOpts := memmap.MMapOpts{
		Length:   uint64(hostarch.PageSize),
		Offset:   linux.IORING_OFF_SQ_RING,
		Perms:    hostarch.ReadWrite,
		MaxPerms: hostarch.ReadWrite,
	}
	if err := file.ConfigureMMap(task, &ringsOpts); err != nil {
		return 0, params, 0, 0, fmt.Errorf("ConfigureMMap(SQ_RING): %w", err)
	}
	ringsAddr, err := task.MemoryManager().MMap(task, ringsOpts)
	if ringsOpts.MappingIdentity != nil {
		ringsOpts.MappingIdentity.DecRef(task)
	}
	if err != nil {
		return 0, params, 0, 0, fmt.Errorf("MMap(SQ_RING): %w", err)
	}

	sqesOpts := memmap.MMapOpts{
		Length:   uint64(hostarch.PageSize),
		Offset:   linux.IORING_OFF_SQES,
		Perms:    hostarch.ReadWrite,
		MaxPerms: hostarch.ReadWrite,
	}
	if err := file.ConfigureMMap(task, &sqesOpts); err != nil {
		return 0, params, 0, 0, fmt.Errorf("ConfigureMMap(SQES): %w", err)
	}
	sqesAddr, err := task.MemoryManager().MMap(task, sqesOpts)
	if sqesOpts.MappingIdentity != nil {
		sqesOpts.MappingIdentity.DecRef(task)
	}
	if err != nil {
		return 0, params, 0, 0, fmt.Errorf("MMap(SQES): %w", err)
	}
	return ringFD, params, ringsAddr, sqesAddr, nil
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
			return fmt.Errorf("enter without GETEVENTS = (%d, %v), want (1, nil)", rval, err)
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
		rval, _, err = ioUringEnterXplat(task, ioUringEnterNo, arch.SyscallArguments{
			{Value: uintptr(ringFD)},
			{Value: 2},
			{Value: 2},
			{Value: linux.IORING_ENTER_GETEVENTS},
			{Value: 0},
			{Value: 0},
		})
		if err != nil || rval != 1 {
			return fmt.Errorf("short submit with GETEVENTS = (%d, %v), want (1, nil)", rval, err)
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
			return fmt.Errorf("positive submit with bad ext_arg = (%d, %v), want (1, nil)", rval, err)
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
			return fmt.Errorf("wait with 0 CQEs err = %v, want ETIME", err)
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
			return fmt.Errorf("submit 1 NOP = (%d, %v), want (1, nil)", n, err)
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
			return fmt.Errorf("wait with 1 CQE on timeout = (%d, %v), want (0, nil)", rval, err)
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
			return fmt.Errorf("interrupted enter err = %v, want ERESTART_RESTARTBLOCK", err)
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
			return fmt.Errorf("rb.Restart err = %v, want ERESTART_RESTARTBLOCK", err)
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
			return fmt.Errorf("rb.Restart after close err = %v, want EBADF", err)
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

		readEventFD := func() (uint64, error) {
			var buf [8]byte
			_, err := efdFile.Read(task, usermem.BytesIOSequence(buf[:]), vfs.ReadOptions{})
			if err != nil {
				return 0, err
			}
			return hostarch.ByteOrder.Uint64(buf[:]), nil
		}

		// Unregistering before any registration returns ENXIO.
		if _, _, err := ioUringRegisterXplat(task, ioUringRegisterNo, arch.SyscallArguments{
			{Value: uintptr(ringFD)}, {Value: linux.IORING_UNREGISTER_EVENTFD}, {Value: 0}, {Value: 0},
		}); !linuxerr.Equals(linuxerr.ENXIO, err) {
			return fmt.Errorf("UNREGISTER_EVENTFD without registration err = %v, want ENXIO", err)
		}

		// Register synchronous eventfd.
		fdArgAddr := h.scratch + 256
		if err := putUserU32(task, fdArgAddr, uint32(efdFD)); err != nil {
			return err
		}
		if _, _, err := ioUringRegisterXplat(task, ioUringRegisterNo, arch.SyscallArguments{
			{Value: uintptr(ringFD)}, {Value: linux.IORING_REGISTER_EVENTFD}, {Value: uintptr(fdArgAddr)}, {Value: 1},
		}); err != nil {
			return fmt.Errorf("REGISTER_EVENTFD: %w", err)
		}

		// Fill all 4 CQ slots; CQ tail advances and signals eventfd once.
		for i := range uint32(4) {
			if err := putUserSQE(task, sqesAddr, i, linux.IOUringSqe{Opcode: linux.IORING_OP_NOP, UserData: uint64(i)}); err != nil {
				return err
			}
		}
		if err := putUserU32(task, ringsAddr+hostarch.Addr(params.SqOff.Tail), 4); err != nil {
			return err
		}
		if n, _, err := ioUringEnterXplat(task, ioUringEnterNo, arch.SyscallArguments{
			{Value: uintptr(ringFD)}, {Value: 4},
		}); err != nil || n != 4 {
			return fmt.Errorf("submit 4 = (%d, %v), want (4, nil)", n, err)
		}
		if v, err := readEventFD(); err != nil || v != 1 {
			return fmt.Errorf("eventfd after CQ fill = (%d, %v), want (1, nil)", v, err)
		}

		// Overflow-only batch leaves CQ tail unchanged and does not signal eventfd.
		if err := putUserSQE(task, sqesAddr, 0, linux.IOUringSqe{Opcode: linux.IORING_OP_NOP, UserData: 99}); err != nil {
			return err
		}
		if err := putUserU32(task, ringsAddr+hostarch.Addr(params.SqOff.Tail), 5); err != nil {
			return err
		}
		if n, _, err := ioUringEnterXplat(task, ioUringEnterNo, arch.SyscallArguments{
			{Value: uintptr(ringFD)}, {Value: 1},
		}); err != nil || n != 1 {
			return fmt.Errorf("submit overflow = (%d, %v), want (1, nil)", n, err)
		}
		if v, err := readEventFD(); !linuxerr.Equals(linuxerr.ErrWouldBlock, err) {
			return fmt.Errorf("eventfd after overflow-only batch = (%d, %v), want ErrWouldBlock", v, err)
		}

		// Switch to IORING_REGISTER_EVENTFD_ASYNC; inline flush and inline NOP
		// must not signal the async eventfd.
		if _, _, err := ioUringRegisterXplat(task, ioUringRegisterNo, arch.SyscallArguments{
			{Value: uintptr(ringFD)}, {Value: linux.IORING_UNREGISTER_EVENTFD}, {Value: 0}, {Value: 0},
		}); err != nil {
			return fmt.Errorf("UNREGISTER_EVENTFD: %w", err)
		}
		if _, _, err := ioUringRegisterXplat(task, ioUringRegisterNo, arch.SyscallArguments{
			{Value: uintptr(ringFD)}, {Value: linux.IORING_REGISTER_EVENTFD_ASYNC}, {Value: uintptr(fdArgAddr)}, {Value: 1},
		}); err != nil {
			return fmt.Errorf("REGISTER_EVENTFD_ASYNC: %w", err)
		}

		if err := putUserU32(task, ringsAddr+hostarch.Addr(params.CqOff.Head), 4); err != nil {
			return err
		}
		if err := putUserSQE(task, sqesAddr, 1, linux.IOUringSqe{Opcode: linux.IORING_OP_NOP, UserData: 100}); err != nil {
			return err
		}
		if err := putUserU32(task, ringsAddr+hostarch.Addr(params.SqOff.Tail), 6); err != nil {
			return err
		}
		if n, _, err := ioUringEnterXplat(task, ioUringEnterNo, arch.SyscallArguments{
			{Value: uintptr(ringFD)}, {Value: 1},
		}); err != nil || n != 1 {
			return fmt.Errorf("inline submit with EVENTFD_ASYNC = (%d, %v), want (1, nil)", n, err)
		}
		if v, err := readEventFD(); !linuxerr.Equals(linuxerr.ErrWouldBlock, err) {
			return fmt.Errorf("EVENTFD_ASYNC signaled on inline completion/flush: (%d, %v), want ErrWouldBlock", v, err)
		}
		return nil
	})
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
			return fmt.Errorf("PROBE(arg=0) err = %v, want EINVAL", err)
		}

		// nr_args > 256 returns EINVAL.
		probeAddr := h.scratch + 512
		if _, _, err := ioUringRegisterXplat(task, ioUringRegisterNo, arch.SyscallArguments{
			{Value: uintptr(ringFD)}, {Value: linux.IORING_REGISTER_PROBE}, {Value: uintptr(probeAddr)}, {Value: 257},
		}); !linuxerr.Equals(linuxerr.EINVAL, err) {
			return fmt.Errorf("PROBE(nr_args=257) err = %v, want EINVAL", err)
		}

		// Non-zero user memory returns EINVAL.
		if _, err := task.CopyOutBytes(probeAddr+4, []byte{1}); err != nil {
			return fmt.Errorf("CopyOutBytes: %w", err)
		}
		if _, _, err := ioUringRegisterXplat(task, ioUringRegisterNo, arch.SyscallArguments{
			{Value: uintptr(ringFD)}, {Value: linux.IORING_REGISTER_PROBE}, {Value: uintptr(probeAddr)}, {Value: 8},
		}); !linuxerr.Equals(linuxerr.EINVAL, err) {
			return fmt.Errorf("PROBE(nonzero buf) err = %v, want EINVAL", err)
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
			return fmt.Errorf("enter(non-ring fd) err = %v, want EOPNOTSUPP", err)
		}
		if _, _, err := ioUringRegisterXplat(task, ioUringRegisterNo, arch.SyscallArguments{
			{Value: uintptr(nonRingFD)}, {Value: linux.IORING_REGISTER_ENABLE_RINGS},
		}); !linuxerr.Equals(linuxerr.EOPNOTSUPP, err) {
			return fmt.Errorf("register(non-ring fd) err = %v, want EOPNOTSUPP", err)
		}

		// Closed or invalid fd stays EBADF.
		if _, _, err := ioUringEnterXplat(task, ioUringEnterNo, arch.SyscallArguments{
			{Value: 999},
		}); !linuxerr.Equals(linuxerr.EBADF, err) {
			return fmt.Errorf("enter(bad fd) err = %v, want EBADF", err)
		}
		if _, _, err := ioUringRegisterXplat(task, ioUringRegisterNo, arch.SyscallArguments{
			{Value: 999}, {Value: linux.IORING_REGISTER_ENABLE_RINGS},
		}); !linuxerr.Equals(linuxerr.EBADF, err) {
			return fmt.Errorf("register(bad fd) err = %v, want EBADF", err)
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
			return fmt.Errorf("second ENABLE_RINGS err = %v, want EBADFD", err)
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
			return fmt.Errorf("MRemap in-place growth err = %v, want EFAULT", err)
		}
		// Moving growth must fail with EFAULT.
		if _, err := task.MemoryManager().MRemap(task, ringsAddr, page, 2*page, mm.MRemapOpts{Move: mm.MRemapMayMove}); !linuxerr.Equals(linuxerr.EFAULT, err) {
			return fmt.Errorf("MRemap moving growth err = %v, want EFAULT", err)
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
		for i := range uint32(6) {
			if err := putUserSQE(task, sqesAddr, i&3, linux.IOUringSqe{Opcode: linux.IORING_OP_NOP, UserData: uint64(100 + i)}); err != nil {
				return err
			}
			if err := putUserU32(task, ringsAddr+hostarch.Addr(params.SqOff.Tail), i+1); err != nil {
				return err
			}
			if n, _, err := ioUringEnterXplat(task, ioUringEnterNo, arch.SyscallArguments{
				{Value: uintptr(ringFD)}, {Value: 1},
			}); err != nil || n != 1 {
				return fmt.Errorf("submit %d = (%d, %v), want (1, nil)", i, n, err)
			}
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
			return fmt.Errorf("enter(to_submit=0, flags=0) = (%d, %v), want (0, nil)", rval, err)
		}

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
		sqFlags, err = getUserU32(task, ringsAddr+hostarch.Addr(params.SqOff.Flags))
		if err != nil {
			return err
		}
		if sqFlags&linux.IORING_SQ_CQ_OVERFLOW != 0 {
			return fmt.Errorf("sq.flags after flush = %#x, want IORING_SQ_CQ_OVERFLOW cleared", sqFlags)
		}
		return nil
	})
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
		rval, _, err := ioUringEnterXplat(task, ioUringEnterNo, arch.SyscallArguments{
			{Value: uintptr(ringFD)},
			{Value: 1},
			{Value: 2},
			{Value: linux.IORING_ENTER_GETEVENTS},
		})
		if err != nil || rval != 1 {
			return fmt.Errorf("enter(to_submit=1) with pending interrupt = (%d, %v), want (1, nil)", rval, err)
		}
		cqe0, err := getUserCQE(task, ringsAddr, params, 0)
		if err != nil {
			return err
		}
		if cqe0.UserData != 51 || cqe0.Res != 0 {
			return fmt.Errorf("cqe[0] = %+v, want UserData=51 Res=0", cqe0)
		}

		// 2. For a multi-SQE batch with a pending interrupt, the first SQE
		// runs and the inter-SQE interruption point returns the short count 1.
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
		if err != nil || rval != 1 {
			return fmt.Errorf("enter(to_submit=3) with pending interrupt = (%d, %v), want (1, nil)", rval, err)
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
			return fmt.Errorf("ConfigureMMap(MAP_PRIVATE) err = %v, want EINVAL", err)
		}

		// PROT_EXEC must return EPERM.
		execOpts := memmap.MMapOpts{
			Length:   page,
			Offset:   linux.IORING_OFF_SQ_RING,
			Perms:    hostarch.AccessType{Read: true, Execute: true},
			MaxPerms: hostarch.AnyAccess,
		}
		if err := file.ConfigureMMap(task, &execOpts); !linuxerr.Equals(linuxerr.EPERM, err) {
			return fmt.Errorf("ConfigureMMap(PROT_EXEC) err = %v, want EPERM", err)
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
			return fmt.Errorf("MProtect(PROT_READ|PROT_EXEC) err = %v, want EACCES", err)
		}
		return nil
	})
}
