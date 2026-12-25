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

package gvx

import (
	"bytes"
	"debug/elf"
	"encoding/binary"
	"fmt"
	"io"
	"math"
	"os"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"z.gfire.dev/gvx/pkg/abi/linux"
	gvcontext "z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/cpuid"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/fspath"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/memutil"
	"z.gfire.dev/gvx/pkg/sentry/arch"
	"z.gfire.dev/gvx/pkg/sentry/checkpoint"
	"z.gfire.dev/gvx/pkg/sentry/fsimpl/cgroup2fs"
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
	"z.gfire.dev/gvx/pkg/sentry/state/stateio"
	slinux "z.gfire.dev/gvx/pkg/sentry/syscalls/linux"
	sentrytime "z.gfire.dev/gvx/pkg/sentry/time"
	"z.gfire.dev/gvx/pkg/sentry/usage"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
	"z.gfire.dev/gvx/pkg/usermem"
)

type ckptTestTaskWork func(*kernel.Task)

func (f ckptTestTaskWork) TaskWork(t *kernel.Task) { f(t) }

type ckptTestPlatform struct {
	platform.NoCPUPreemptionDetection
	platform.NoCPUNumbers
	mu       sync.Mutex
	contexts []*ckptTestPlatformContext
}

func (*ckptTestPlatform) SupportsAddressSpaceIO() bool  { return false }
func (*ckptTestPlatform) HaveGlobalMemoryBarrier() bool { return false }
func (*ckptTestPlatform) GlobalMemoryBarrier() error    { return nil }
func (*ckptTestPlatform) MinUserAddress() hostarch.Addr { return hostarch.Addr(hostarch.PageSize) }
func (*ckptTestPlatform) MaxUserAddress() hostarch.Addr { return 0x0000_7fff_ffff_f000 }
func (*ckptTestPlatform) MapUnit() uint64               { return 0 }
func (*ckptTestPlatform) ConcurrencyCount() int         { return math.MaxInt }
func (*ckptTestPlatform) SeccompInfo() platform.SeccompInfo {
	return platform.StaticSeccompInfo{PlatformName: "test"}
}

func (p *ckptTestPlatform) NewContext(gvcontext.Context) platform.Context {
	c := &ckptTestPlatformContext{intrCh: make(chan struct{}, 1), syscallCh: make(chan func(*arch.Context64))}
	p.mu.Lock()
	p.contexts = append(p.contexts, c)
	p.mu.Unlock()
	return c
}

func (*ckptTestPlatform) NewAddressSpace(platform.AddressSpaceOptions) (platform.AddressSpace, error) {
	return ckptTestAddressSpace{}, nil
}

type ckptTestPlatformContext struct {
	platform.NoCPUNumbers
	intrCh chan struct{}
	// syscallCh injects a guest system call: Switch loads the registers and
	// returns as if the application executed a syscall instruction, so the
	// kernel runs the call through doSyscall and the task run-state machine.
	syscallCh chan func(*arch.Context64)
	// onPrepareExecve, when set, runs inside PrepareExecve, after execve
	// replaced the file table and before it switches the task image.
	onPrepareExecve atomic.Pointer[func()]
}

func (*ckptTestPlatformContext) Release()                     {}
func (*ckptTestPlatformContext) FullStateChanged()            {}
func (*ckptTestPlatformContext) Preempt()                     {}
func (*ckptTestPlatformContext) PrepareSleep()                {}
func (*ckptTestPlatformContext) PrepareUninterruptibleSleep() {}
func (*ckptTestPlatformContext) PrepareStop()                 {}
func (*ckptTestPlatformContext) PrepareExit()                 {}

func (c *ckptTestPlatformContext) PrepareExecve() {
	if fn := c.onPrepareExecve.Load(); fn != nil && *fn != nil {
		(*fn)()
	}
}

func (*ckptTestPlatformContext) PullFullState(platform.AddressSpace, *arch.Context64) error {
	return nil
}

func (c *ckptTestPlatformContext) Interrupt() {
	select {
	case c.intrCh <- struct{}{}:
	default:
	}
}

func (c *ckptTestPlatformContext) Switch(_ gvcontext.Context, _ platform.MemoryManager, ac *arch.Context64, _ int32) (*linux.SignalInfo, hostarch.AccessType, error) {
	select {
	case <-c.intrCh:
		return nil, hostarch.NoAccess, platform.ErrContextInterrupt
	case load := <-c.syscallCh:
		load(ac)
		return nil, hostarch.NoAccess, nil
	}
}

type ckptTestAddressSpace struct{ platform.NoAddressSpaceIO }

func (ckptTestAddressSpace) MapFile(hostarch.Addr, memmap.File, memmap.FileRange, hostarch.AccessType, bool) error {
	return nil
}
func (ckptTestAddressSpace) Unmap(hostarch.Addr, uint64) {}
func (ckptTestAddressSpace) Release()                    {}
func (ckptTestAddressSpace) PreFork()                    {}
func (ckptTestAddressSpace) PostFork()                   {}
func (ckptTestAddressSpace) PrepareForPtrace(gvcontext.Context, platform.MemoryManager) error {
	return nil
}

func (ckptTestAddressSpace) UserModifiedGS(gvcontext.Context, platform.MemoryManager) error {
	return nil
}

func minimalCkptTestELF64() []byte {
	const loadAddr = 0x400000
	const totalSize = 64 + 56
	var hdr elf.Header64
	copy(hdr.Ident[:], []byte{0x7f, 'E', 'L', 'F', byte(elf.ELFCLASS64), byte(elf.ELFDATA2LSB), byte(elf.EV_CURRENT)})
	hdr.Type = uint16(elf.ET_EXEC)
	if arch.Host == arch.ARM64 {
		hdr.Machine = uint16(elf.EM_AARCH64)
	} else {
		hdr.Machine = uint16(elf.EM_X86_64)
	}
	hdr.Version = uint32(elf.EV_CURRENT)
	hdr.Entry = loadAddr + totalSize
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

type ckptTaskHarness struct {
	k       *kernel.Kernel
	task    *kernel.Task
	pctx    *ckptTestPlatformContext
	scratch hostarch.Addr
}

func (h *ckptTaskHarness) run(t *testing.T, fn func(*kernel.Task) error) {
	t.Helper()
	var (
		runErr   error
		panicVal any
	)
	done := make(chan struct{})
	h.task.RegisterWork(ckptTestTaskWork(func(task *kernel.Task) {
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
		t.Fatal("ckptTaskHarness.run timed out")
	}
	if panicVal != nil {
		t.Fatalf("task panicked: %v", panicVal)
	}
	if runErr != nil {
		t.Fatal(runErr)
	}
}

func ckptInvokeSyscall(task *kernel.Task, sysno uintptr, args arch.SyscallArguments) (uintptr, error) {
	tbl := slinux.AMD64
	if arch.Host == arch.ARM64 {
		tbl = slinux.ARM64
	}
	fn := tbl.Lookup(sysno)
	if fn == nil {
		return 0, fmt.Errorf("syscall %d not found", sysno)
	}
	rval, _, err := fn(task, sysno, args)
	return rval, err
}

func bootCkptIOUringKernel(t *testing.T, name string) *ckptTaskHarness {
	t.Helper()
	initRuntimeGlobals()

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

	plat := &ckptTestPlatform{}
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
	if _, err := initFD.Write(sctx, usermem.BytesIOSequence(minimalCkptTestELF64()), vfs.WriteOptions{}); err != nil {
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
		k.Pause()
		iouring.Shutdown(k.SupervisorContext(), k)
	})

	h := &ckptTaskHarness{k: k, task: tg.Leader(), pctx: pctx}
	h.run(t, func(task *kernel.Task) error {
		addr, err := task.MemoryManager().MMap(task, memmap.MMapOpts{
			Length:   4 * uint64(hostarch.PageSize),
			Private:  true,
			Perms:    hostarch.ReadWrite,
			MaxPerms: hostarch.ReadWrite,
		})
		if err != nil {
			return err
		}
		h.scratch = addr
		return nil
	})
	return h
}

func spawnCkptPeerTask(t *testing.T, h *ckptTaskHarness) *ckptTaskHarness {
	t.Helper()
	k := h.k
	sctx := k.SupervisorContext()
	plat := k.Platform.(*ckptTestPlatform)

	ls, err := limits.NewLinuxLimitSet()
	if err != nil {
		t.Fatalf("NewLinuxLimitSet: %v", err)
	}
	ls.SetUnchecked(limits.AS, limits.Limit{Cur: limits.Infinity, Max: limits.Infinity})
	mntns := h.task.MountNamespace()
	mntns.IncRef()
	fdTable := k.NewFDTable()
	defer fdTable.DecRef(sctx)

	tg, tid, err := k.CreateProcess(kernel.CreateProcessArgs{
		Filename:             "/init",
		Argv:                 []string{"/init"},
		WorkingDirectory:     "/",
		Credentials:          h.task.Credentials(),
		FDTable:              fdTable,
		MountNamespace:       mntns,
		Limits:               ls,
		MaxSymlinkTraversals: linux.MaxSymlinkTraversals,
		UTSNamespace:         k.RootUTSNamespace(),
		IPCNamespace:         k.RootIPCNamespace(),
		PIDNamespace:         k.RootPIDNamespace(),
		Origin:               kernel.OriginExec,
	})
	if err != nil {
		t.Fatalf("CreateProcess(peer): %v", err)
	}
	plat.mu.Lock()
	pctx := plat.contexts[len(plat.contexts)-1]
	plat.mu.Unlock()
	tg.Leader().Start(tid)

	peer := &ckptTaskHarness{k: k, task: tg.Leader(), pctx: pctx}
	peer.run(t, func(task *kernel.Task) error {
		addr, err := task.MemoryManager().MMap(task, memmap.MMapOpts{
			Length:   4 * uint64(hostarch.PageSize),
			Private:  true,
			Perms:    hostarch.ReadWrite,
			MaxPerms: hostarch.ReadWrite,
		})
		if err != nil {
			return err
		}
		peer.scratch = addr
		return nil
	})
	return peer
}

type ckptBytesReaderAt struct{ *bytes.Reader }

func (ckptBytesReaderAt) Close() error { return nil }

func restoreCkptTestKernel(t *testing.T, name string, stateBytes, pagesMetaBytes, pagesBytes []byte) *ckptTaskHarness {
	t.Helper()
	memFD, err := memutil.CreateMemFD(name+"-restored", 0)
	if err != nil {
		t.Fatalf("CreateMemFD: %v", err)
	}
	f := os.NewFile(uintptr(memFD), name+"-restored")
	mf, err := pgalloc.NewMemoryFile(f, pgalloc.MemoryFileOpts{
		DisableIMAWorkAround: true,
		Accounting:           usage.NewMemoryLocked(),
	})
	if err != nil {
		_ = f.Close()
		t.Fatalf("NewMemoryFile: %v", err)
	}
	t.Cleanup(mf.Destroy)

	plat := &ckptTestPlatform{}
	rk := &kernel.Kernel{Platform: plat}
	rk.SetMemoryFile(mf)

	loadCtx := rk.SupervisorContext()
	mfMap := make(map[checkpoint.ResourceID]*pgalloc.MemoryFile)
	loadCtx = gvcontext.WithValue(loadCtx, pgalloc.CtxMemoryFileMap, mfMap)

	pagesMetaReader := stateio.NewBufioReadCloser(io.NopCloser(bytes.NewReader(pagesMetaBytes)))
	pagesAsyncReader := stateio.NewIOReader(ckptBytesReaderAt{bytes.NewReader(pagesBytes)}, 4<<20, 1024, 4)
	asyncLoader := kernel.NewAsyncMFLoader(pagesMetaReader, pagesAsyncReader, mf, nil, pgalloc.AsyncPagesFileLoadOpts{})
	asyncLoader.KickoffPrivate(loadCtx, mfMap)

	stateReader := stateio.NewBufioReadCloser(io.NopCloser(bytes.NewReader(stateBytes)))
	loadErr := rk.LoadFrom(loadCtx, stateReader, asyncLoader, nil, nil, sentrytime.NewCalibratedClocks(false), &vfs.CompleteRestoreOptions{}, nil)
	_ = stateReader.Close()
	waitErr := asyncLoader.Wait()
	if loadErr != nil || waitErr != nil {
		if tk := rk.Timekeeper(); tk != nil {
			tk.Destroy()
		}
		t.Fatalf("LoadFrom/Wait failed: load=%v wait=%v", loadErr, waitErr)
	}
	t.Cleanup(func() {
		if tk := rk.Timekeeper(); tk != nil {
			tk.Destroy()
		}
	})

	if err := iouring.PrepareAfterRestore(loadCtx, rk); err != nil {
		t.Fatalf("PrepareAfterRestore: %v", err)
	}
	rk.Pause()
	if err := rk.Start(); err != nil {
		rk.Unpause()
		t.Fatalf("restored Kernel.Start: %v", err)
	}
	if err := iouring.StartAfterRestore(loadCtx, rk); err != nil {
		rk.Unpause()
		t.Fatalf("StartAfterRestore: %v", err)
	}
	rk.Unpause()

	t.Cleanup(func() {
		rk.Kill(linux.WaitStatusExit(0))
		rk.WaitExited()
		rk.Pause()
		iouring.Shutdown(rk.SupervisorContext(), rk)
	})

	tg := rk.GlobalInit()
	if tg == nil {
		t.Fatal("restored kernel has no GlobalInit")
	}
	plat.mu.Lock()
	var pctx *ckptTestPlatformContext
	if len(plat.contexts) > 0 {
		pctx = plat.contexts[0]
	}
	plat.mu.Unlock()
	if pctx == nil {
		t.Fatal("restored kernel created no platform contexts")
	}
	return &ckptTaskHarness{k: rk, task: tg.Leader(), pctx: pctx}
}

func ckptSetupRing(task *kernel.Task, scratch hostarch.Addr, entries, flags uint32) (int32, linux.IOUringParams, hostarch.Addr, hostarch.Addr, error) {
	p := linux.IOUringParams{Flags: flags}
	if _, err := p.CopyOut(task, scratch); err != nil {
		return 0, linux.IOUringParams{}, 0, 0, err
	}
	rval, err := ckptInvokeSyscall(task, 425, arch.SyscallArguments{{Value: uintptr(entries)}, {Value: uintptr(scratch)}})
	if err != nil {
		return 0, linux.IOUringParams{}, 0, 0, fmt.Errorf("io_uring_setup: %w", err)
	}
	if _, err := p.CopyIn(task, scratch); err != nil {
		return 0, linux.IOUringParams{}, 0, 0, err
	}
	ringFD := int32(rval)
	file := task.GetFile(ringFD)
	if file == nil {
		return 0, linux.IOUringParams{}, 0, 0, fmt.Errorf("GetFile(ringFD=%d) nil", ringFD)
	}
	defer file.DecRef(task)
	page := uint64(hostarch.PageSize)
	ringsOpts := memmap.MMapOpts{
		Length:   page,
		Offset:   linux.IORING_OFF_SQ_RING,
		Perms:    hostarch.ReadWrite,
		MaxPerms: hostarch.ReadWrite,
	}
	if err := file.ConfigureMMap(task, &ringsOpts); err != nil {
		return 0, linux.IOUringParams{}, 0, 0, err
	}
	if ringsOpts.MappingIdentity != nil {
		defer ringsOpts.MappingIdentity.DecRef(task)
	}
	ringsAddr, err := task.MemoryManager().MMap(task, ringsOpts)
	if err != nil {
		return 0, linux.IOUringParams{}, 0, 0, err
	}
	sqesOpts := memmap.MMapOpts{
		Length:   page,
		Offset:   linux.IORING_OFF_SQES,
		Perms:    hostarch.ReadWrite,
		MaxPerms: hostarch.ReadWrite,
	}
	if err := file.ConfigureMMap(task, &sqesOpts); err != nil {
		return 0, linux.IOUringParams{}, 0, 0, err
	}
	if sqesOpts.MappingIdentity != nil {
		defer sqesOpts.MappingIdentity.DecRef(task)
	}
	sqesAddr, err := task.MemoryManager().MMap(task, sqesOpts)
	if err != nil {
		return 0, linux.IOUringParams{}, 0, 0, err
	}
	return ringFD, p, ringsAddr, sqesAddr, nil
}

func ckptPutSQE(task *kernel.Task, sqesAddr hostarch.Addr, idx uint32, sqe linux.IOUringSqe, specialFlags uint32) error {
	var buf [64]byte
	sqe.MarshalBytes(buf[:])
	if specialFlags != 0 {
		hostarch.ByteOrder.PutUint32(buf[28:32], specialFlags)
	}
	_, err := task.CopyOutBytes(sqesAddr+hostarch.Addr(idx)*64, buf[:])
	return err
}

// ckptPutSQEOpt is ckptPutSQE with bytes 44 to 47 (splice_fd_in, file_index,
// or optlen) set to spliceOrOpt.
func ckptPutSQEOpt(task *kernel.Task, sqesAddr hostarch.Addr, idx uint32, sqe linux.IOUringSqe, specialFlags, spliceOrOpt uint32) error {
	if err := ckptPutSQE(task, sqesAddr, idx, sqe, specialFlags); err != nil {
		return err
	}
	var b [4]byte
	hostarch.ByteOrder.PutUint32(b[:], spliceOrOpt)
	_, err := task.CopyOutBytes(sqesAddr+hostarch.Addr(idx)*64+44, b[:])
	return err
}

func ckptPutU32(task *kernel.Task, addr hostarch.Addr, v uint32) error {
	var b [4]byte
	hostarch.ByteOrder.PutUint32(b[:], v)
	_, err := task.CopyOutBytes(addr, b[:])
	return err
}

func ckptGetU32(task *kernel.Task, addr hostarch.Addr) (uint32, error) {
	var b [4]byte
	if _, err := task.CopyInBytes(addr, b[:]); err != nil {
		return 0, err
	}
	return hostarch.ByteOrder.Uint32(b[:]), nil
}

func ckptReapCQEs(task *kernel.Task, ringFD int32, params linux.IOUringParams, ringsAddr hostarch.Addr, want int) ([]linux.IOUringCqe, error) {
	var cqHead uint32
	out := make([]linux.IOUringCqe, 0, want)
	deadline := time.Now().Add(5 * time.Second)
	for len(out) < want {
		tail, err := ckptGetU32(task, ringsAddr+hostarch.Addr(params.CqOff.Tail))
		if err != nil {
			return out, err
		}
		for cqHead != tail && len(out) < want {
			slot := cqHead & (params.CqEntries - 1)
			var cqe linux.IOUringCqe
			if _, err := cqe.CopyIn(task, ringsAddr+hostarch.Addr(params.CqOff.Cqes)+hostarch.Addr(slot)*16); err != nil {
				return out, err
			}
			out = append(out, cqe)
			cqHead++
			if err := ckptPutU32(task, ringsAddr+hostarch.Addr(params.CqOff.Head), cqHead); err != nil {
				return out, err
			}
		}
		if len(out) >= want {
			break
		}
		if time.Now().After(deadline) {
			return out, fmt.Errorf("timed out reaping %d CQEs (got %d: %+v)", want, len(out), out)
		}
		_, err = ckptInvokeSyscall(task, 426, arch.SyscallArguments{
			{Value: uintptr(ringFD)}, {Value: 0}, {Value: uintptr(want - len(out))}, {Value: linux.IORING_ENTER_GETEVENTS},
		})
		if err != nil && !linuxerr.Equals(linuxerr.EINTR, err) && !linuxerr.Equals(linuxerr.ErrInterrupted, err) && !linuxerr.Equals(linuxerr.ERESTART_RESTARTBLOCK, err) {
			return out, err
		}
		runtime.Gosched()
	}
	return out, nil
}

func ckptMakePipeFDs(task *kernel.Task, addr hostarch.Addr) (int32, int32, *vfs.FileDescription, *vfs.FileDescription, error) {
	if _, _, err := slinux.Pipe2(task, 293, arch.SyscallArguments{{Value: uintptr(addr)}, {Value: 0}}); err != nil {
		return 0, 0, nil, nil, err
	}
	raw := make([]byte, 8)
	if _, err := task.CopyInBytes(addr, raw); err != nil {
		return 0, 0, nil, nil, err
	}
	rfd := int32(hostarch.ByteOrder.Uint32(raw[0:4]))
	wfd := int32(hostarch.ByteOrder.Uint32(raw[4:8]))
	return rfd, wfd, task.GetFile(rfd), task.GetFile(wfd), nil
}

// TestIOUringCheckpointRestoreReferenceAuditAndExitLeak covers Required Test 8:
// audits ring count, in-flight count, MM users, FDTable refs, and pipe file
// refs before save vs after restore on an L-1 survivor chain
// (TIMEOUT linked to READ via IOSQE_IO_LINK), then kills the restored process and
// verifies rings and MM users drop cleanly to zero.
func TestIOUringCheckpointRestoreReferenceAuditAndExitLeak(t *testing.T) {
	h := bootCkptIOUringKernel(t, "iouring-ref-audit")
	exiter := spawnCkptPeerTask(t, h)

	var (
		exiterTID kernel.ThreadID
		pipeFD    int32
	)

	exiter.run(t, func(task *kernel.Task) error {
		exiterTID = task.ThreadGroup().ID()
		ringFD, params, ringsAddr, sqesAddr, err := ckptSetupRing(task, exiter.scratch, 4, linux.IORING_SETUP_NO_SQARRAY)
		if err != nil {
			return err
		}
		bufPage, err := task.MemoryManager().MMap(task, memmap.MMapOpts{
			Length:   uint64(hostarch.PageSize),
			Private:  true,
			Perms:    hostarch.ReadWrite,
			MaxPerms: hostarch.ReadWrite,
		})
		if err != nil {
			return err
		}
		rfd, _, rFile, wFile, err := ckptMakePipeFDs(task, exiter.scratch+640)
		if err != nil {
			return err
		}
		pipeFD = rfd
		defer rFile.DecRef(task)
		defer wFile.DecRef(task)

		ts := linux.Timespec{Sec: 3600}
		if _, err := ts.CopyOut(task, bufPage); err != nil {
			return err
		}
		if err := ckptPutSQE(task, sqesAddr, 0, linux.IOUringSqe{
			Opcode:          linux.IORING_OP_TIMEOUT,
			Flags:           linux.IOSQE_IO_LINK,
			AddrOrSpliceOff: uint64(bufPage),
			Len:             1,
			UserData:        1,
		}, 0); err != nil {
			return err
		}
		if err := ckptPutSQE(task, sqesAddr, 1, linux.IOUringSqe{
			Opcode:          linux.IORING_OP_READ,
			Fd:              rfd,
			AddrOrSpliceOff: uint64(bufPage + 256),
			Len:             16,
			UserData:        2,
		}, 0); err != nil {
			return err
		}
		if err := ckptPutU32(task, ringsAddr+hostarch.Addr(params.SqOff.Tail), 2); err != nil {
			return err
		}
		if n, err := ckptInvokeSyscall(task, 426, arch.SyscallArguments{
			{Value: uintptr(ringFD)}, {Value: 2}, {Value: 0}, {Value: 0},
		}); err != nil || n != 2 {
			return fmt.Errorf("submit linked survivor chain = (%d, %w)", n, err)
		}
		return nil
	})

	sctx := h.k.SupervisorContext()
	h.k.Pause()
	if err := h.k.ReceiveTaskStatesChecked(); err != nil {
		h.k.Unpause()
		t.Fatalf("ReceiveTaskStatesChecked: %v", err)
	}
	if err := iouring.QuiesceForSave(sctx, h.k, time.Second); err != nil {
		h.k.Unpause()
		t.Fatalf("QuiesceForSave: %v", err)
	}

	before, err := takeCkptRefSnapshot(h.k, exiter.task, pipeFD)
	if err == nil && (before.stats.Rings != 1 || before.stats.Inflight != 2) {
		err = fmt.Errorf("beforeStats = %+v, want Rings=1 Inflight=2", before.stats)
	}
	if err != nil {
		h.k.Unpause()
		t.Fatalf("pre-save: %v", err)
	}

	var stateBuf, pagesMetaBuf, pagesBuf bufWriteCloser
	if err := h.k.SaveTo(
		sctx,
		&stateBuf,
		&pagesMetaBuf,
		stateio.NewIOWriter(&pagesBuf, 256<<10, 64, 4),
		true,
		true,
		nil,
		vfs.PrepareSaveOptions{},
		nil,
	); err != nil {
		h.k.Unpause()
		t.Fatalf("SaveTo: %v", err)
	}
	h.k.BeforeResume(sctx)
	iouring.ResumeAfterSave(h.k)
	h.k.Unpause()
	h.k.OnCheckpointAttempt(nil)

	restored := restoreCkptTestKernel(t, "iouring-ref-audit", stateBuf.Bytes(), pagesMetaBuf.Bytes(), pagesBuf.Bytes())

	restoredExiter := restored.k.TaskSet().Root.TaskWithID(exiterTID)
	if restoredExiter == nil {
		t.Fatalf("restored exiter task tid=%d not found", exiterTID)
	}
	restoredMM := restoredExiter.MemoryManager()

	after, err := takeCkptRefSnapshot(restored.k, restoredExiter, pipeFD)
	if err != nil {
		t.Fatalf("restored: %v", err)
	}
	if after != before {
		t.Fatalf("references after restore = %+v, want %+v", after, before)
	}

	// Kill the restored exiter process (L-1 survivor chain test after restore).
	if err := restored.k.SendExternalSignalThreadGroup(restoredExiter.ThreadGroup(), &linux.SignalInfo{Signo: int32(linux.SIGKILL)}); err != nil {
		t.Fatalf("SIGKILL restored exiter: %v", err)
	}
	restoredPlat := restored.k.Platform.(*ckptTestPlatform)
	restoredPlat.mu.Lock()
	for _, p := range restoredPlat.contexts {
		p.Interrupt()
	}
	restoredPlat.mu.Unlock()

	waitRingsAndMMReleased(t, restored.k, restoredMM)
}

// ckptRefSnapshot holds the reference counts that a save and restore must
// keep unchanged.
type ckptRefSnapshot struct {
	stats   iouring.Stats
	mmUsers int32
	fdtRefs int64
	// pipeRef excludes the reference that the snapshot itself takes.
	pipeRef int64
}

// takeCkptRefSnapshot reads the io_uring stats of k and the references of
// the memory manager, the FD table, and the file at pipeFD of task.
func takeCkptRefSnapshot(k *kernel.Kernel, task *kernel.Task, pipeFD int32) (ckptRefSnapshot, error) {
	snap := ckptRefSnapshot{
		stats:   iouring.SandboxStats(k),
		mmUsers: task.MemoryManager().UsersCount(),
		fdtRefs: task.FDTable().ReadRefs(),
	}
	pipeFile, _ := task.FDTable().Get(pipeFD)
	if pipeFile == nil {
		return snap, fmt.Errorf("pipe fd %d missing", pipeFD)
	}
	snap.pipeRef = pipeFile.ReadRefs() - 1
	pipeFile.DecRef(k.SupervisorContext())
	return snap, nil
}

// waitRingsAndMMReleased waits up to 5 s until k holds no ring, request, or
// worker and m has no users left.
func waitRingsAndMMReleased(t *testing.T, k *kernel.Kernel, m *mm.MemoryManager) {
	t.Helper()
	ctx := k.SupervisorContext()
	deadline := time.Now().Add(5 * time.Second)
	for {
		st := iouring.SandboxStats(k)
		mmDead := true
		if m.IncUsers() {
			m.DecUsers(ctx)
			mmDead = false
		}
		if st.Rings == 0 && st.Inflight == 0 && st.Workers == 0 && mmDead {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("restored L-1 survivor leaked after exit: stats=%+v mmDead=%v", st, mmDead)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// TestIOUringReadyBetweenQuiesceAndSaveAllArmedClasses covers Required Test 1
// (M-1 and M-2): socket RECV, pipe READ, POLL_ADD, multishot ACCEPT, and WAITID
// child exit all become ready AFTER QuiesceForSave begins and BEFORE SaveTo.
// Both LeaveRunning=true (ResumeAfterSave) and the restored kernel
// (StartAfterRestore) must deliver all 5 CQEs with zero further target events.
func TestIOUringReadyBetweenQuiesceAndSaveAllArmedClasses(t *testing.T) {
	h := bootCkptIOUringKernel(t, "iouring-ready-between-quiesce-save")

	var (
		ringFD        int32
		params        linux.IOUringParams
		ringsAddr     hostarch.Addr
		sqesAddr      hostarch.Addr
		recvBufAddr   hostarch.Addr
		pipeBufAddr   hostarch.Addr
		sigInfoAddr   hostarch.Addr
		svPeerFile    *vfs.FileDescription
		pReadWrFile   *vfs.FileDescription
		pPollWrFile   *vfs.FileDescription
		clientSockFD  int32
		sockAddrBytes []byte
		childPID      int32
		childPctx     *ckptTestPlatformContext
	)

	h.run(t, func(task *kernel.Task) error {
		var err error
		ringFD, params, ringsAddr, sqesAddr, err = ckptSetupRing(task, h.scratch, 16, linux.IORING_SETUP_NO_SQARRAY)
		if err != nil {
			return err
		}
		bufPage, err := task.MemoryManager().MMap(task, memmap.MMapOpts{
			Length:   uint64(hostarch.PageSize),
			Private:  true,
			Perms:    hostarch.ReadWrite,
			MaxPerms: hostarch.ReadWrite,
		})
		if err != nil {
			return err
		}
		recvBufAddr = bufPage
		pipeBufAddr = bufPage + 128
		sigInfoAddr = bufPage + 256

		// 1. AF_UNIX stream socketpair for RECV.
		svAddr := bufPage + 512
		if _, _, err := slinux.SocketPair(task, 53, arch.SyscallArguments{
			{Value: linux.AF_UNIX}, {Value: uintptr(linux.SOCK_STREAM)}, {Value: 0}, {Value: uintptr(svAddr)},
		}); err != nil {
			return fmt.Errorf("SocketPair: %w", err)
		}
		svRaw := make([]byte, 8)
		if _, err := task.CopyInBytes(svAddr, svRaw); err != nil {
			return err
		}
		sv0 := int32(hostarch.ByteOrder.Uint32(svRaw[0:4]))
		sv1 := int32(hostarch.ByteOrder.Uint32(svRaw[4:8]))
		svPeerFile = task.GetFile(sv1)

		// 2. Pipes for READ and POLL_ADD.
		pReadFD, _, pReadR, pReadW, err := ckptMakePipeFDs(task, bufPage+640)
		if err != nil {
			return err
		}
		pReadR.DecRef(task)
		pReadWrFile = pReadW

		pPollFD, _, pPollR, pPollW, err := ckptMakePipeFDs(task, bufPage+704)
		if err != nil {
			return err
		}
		pPollR.DecRef(task)
		pPollWrFile = pPollW

		// 3. Abstract AF_UNIX listener for multishot ACCEPT + client socket.
		lfdVal, _, err := slinux.Socket(task, 41, arch.SyscallArguments{
			{Value: linux.AF_UNIX}, {Value: uintptr(linux.SOCK_STREAM)}, {Value: 0},
		})
		if err != nil {
			return fmt.Errorf("Socket(listener): %w", err)
		}
		lfd := int32(lfdVal)
		const absName = "\x00iouring-ckpt-accept-ready"
		sockAddrBytes = make([]byte, 2+len(absName))
		hostarch.ByteOrder.PutUint16(sockAddrBytes[0:2], linux.AF_UNIX)
		copy(sockAddrBytes[2:], absName)
		saAddr := bufPage + 768
		if _, err := task.CopyOutBytes(saAddr, sockAddrBytes); err != nil {
			return err
		}
		if _, _, err := slinux.Bind(task, 49, arch.SyscallArguments{
			{Value: uintptr(lfd)}, {Value: uintptr(saAddr)}, {Value: uintptr(len(sockAddrBytes))},
		}); err != nil {
			return fmt.Errorf("Bind: %w", err)
		}
		if _, _, err := slinux.Listen(task, 50, arch.SyscallArguments{
			{Value: uintptr(lfd)}, {Value: 8},
		}); err != nil {
			return fmt.Errorf("Listen: %w", err)
		}
		cfdVal, _, err := slinux.Socket(task, 41, arch.SyscallArguments{
			{Value: linux.AF_UNIX}, {Value: uintptr(linux.SOCK_STREAM | linux.SOCK_NONBLOCK)}, {Value: 0},
		})
		if err != nil {
			return fmt.Errorf("Socket(client): %w", err)
		}
		clientSockFD = int32(cfdVal)

		// 4. Child process for WAITID.
		plat := task.Kernel().Platform.(*ckptTestPlatform)
		plat.mu.Lock()
		before := len(plat.contexts)
		plat.mu.Unlock()
		ntid, _, err := slinux.Fork(task, 57, arch.SyscallArguments{})
		if err != nil {
			return fmt.Errorf("Fork: %w", err)
		}
		childPID = int32(ntid)
		plat.mu.Lock()
		if len(plat.contexts) > before {
			childPctx = plat.contexts[len(plat.contexts)-1]
		}
		plat.mu.Unlock()

		// Submit all 5 armed SQEs.
		if err := ckptPutSQE(task, sqesAddr, 0, linux.IOUringSqe{
			Opcode:          linux.IORING_OP_RECV,
			Fd:              sv0,
			AddrOrSpliceOff: uint64(recvBufAddr),
			Len:             4,
			UserData:        1,
		}, 0); err != nil {
			return err
		}
		if err := ckptPutSQE(task, sqesAddr, 1, linux.IOUringSqe{
			Opcode:          linux.IORING_OP_READ,
			Fd:              pReadFD,
			AddrOrSpliceOff: uint64(pipeBufAddr),
			Len:             4,
			UserData:        2,
		}, 0); err != nil {
			return err
		}
		if err := ckptPutSQE(task, sqesAddr, 2, linux.IOUringSqe{
			Opcode:   linux.IORING_OP_POLL_ADD,
			Fd:       pPollFD,
			UserData: 3,
		}, linux.POLLIN); err != nil {
			return err
		}
		if err := ckptPutSQE(task, sqesAddr, 3, linux.IOUringSqe{
			Opcode:   linux.IORING_OP_ACCEPT,
			Fd:       lfd,
			IoPrio:   linux.IORING_ACCEPT_MULTISHOT,
			UserData: 4,
		}, 0); err != nil {
			return err
		}
		if err := ckptPutSQEOpt(task, sqesAddr, 4, linux.IOUringSqe{
			Opcode:           linux.IORING_OP_WAITID,
			Fd:               childPID,
			Len:              linux.P_PID,
			OffOrAddrOrCmdOp: uint64(sigInfoAddr),
			UserData:         5,
		}, 0, linux.WEXITED); err != nil {
			return err
		}
		if err := ckptPutU32(task, ringsAddr+hostarch.Addr(params.SqOff.Tail), 5); err != nil {
			return err
		}
		if n, err := ckptInvokeSyscall(task, 426, arch.SyscallArguments{
			{Value: uintptr(ringFD)}, {Value: 5}, {Value: 0}, {Value: 0},
		}); err != nil || n != 5 {
			return fmt.Errorf("submit 5 armed ops = (%d, %v)", n, err)
		}
		return nil
	})
	defer svPeerFile.DecRef(h.k.SupervisorContext())
	defer pReadWrFile.DecRef(h.k.SupervisorContext())
	defer pPollWrFile.DecRef(h.k.SupervisorContext())

	sctx := h.k.SupervisorContext()
	if err := iouring.QuiesceForSave(sctx, h.k, time.Second); err != nil {
		t.Fatalf("QuiesceForSave: %v", err)
	}

	// Make all 5 targets ready while quiesced BEFORE Kernel.SaveTo.
	if _, err := svPeerFile.Write(sctx, usermem.BytesIOSequence([]byte("RECV")), vfs.WriteOptions{}); err != nil {
		t.Fatalf("write svPeerFile: %v", err)
	}
	if _, err := pReadWrFile.Write(sctx, usermem.BytesIOSequence([]byte("PIPE")), vfs.WriteOptions{}); err != nil {
		t.Fatalf("write pReadWrFile: %v", err)
	}
	if _, err := pPollWrFile.Write(sctx, usermem.BytesIOSequence([]byte("P")), vfs.WriteOptions{}); err != nil {
		t.Fatalf("write pPollWrFile: %v", err)
	}
	h.run(t, func(task *kernel.Task) error {
		saAddr := recvBufAddr + 768
		if _, _, err := slinux.Connect(task, 42, arch.SyscallArguments{
			{Value: uintptr(clientSockFD)}, {Value: uintptr(saAddr)}, {Value: uintptr(len(sockAddrBytes))},
		}); err != nil {
			return fmt.Errorf("Connect while quiesced: %w", err)
		}
		return nil
	})
	childTask := h.k.TaskSet().Root.TaskWithID(kernel.ThreadID(childPID))
	if childTask == nil {
		t.Fatalf("child task pid=%d not found", childPID)
	}
	childTG := childTask.ThreadGroup()
	if err := h.k.SendExternalSignalThreadGroup(childTG, &linux.SignalInfo{Signo: int32(linux.SIGKILL)}); err != nil {
		t.Fatalf("SIGKILL child: %v", err)
	}
	if childPctx != nil {
		childPctx.Interrupt()
	}
	childTG.WaitExited()

	h.k.Pause()
	if err := h.k.ReceiveTaskStatesChecked(); err != nil {
		h.k.Unpause()
		t.Fatalf("ReceiveTaskStatesChecked: %v", err)
	}
	var stateBuf, pagesMetaBuf, pagesBuf bufWriteCloser
	if err := h.k.SaveTo(
		sctx,
		&stateBuf,
		&pagesMetaBuf,
		stateio.NewIOWriter(&pagesBuf, 256<<10, 64, 4),
		true,
		true,
		nil,
		vfs.PrepareSaveOptions{},
		nil,
	); err != nil {
		h.k.Unpause()
		t.Fatalf("SaveTo: %v", err)
	}

	// M-2: LeaveRunning=true resumes and delivers all 5 CQEs with no new event.
	h.k.BeforeResume(sctx)
	iouring.ResumeAfterSave(h.k)
	h.k.Unpause()
	h.k.OnCheckpointAttempt(nil)

	verifyAll5 := func(label string, target *ckptTaskHarness) {
		t.Helper()
		target.run(t, func(task *kernel.Task) error {
			cqes, err := ckptReapCQEs(task, ringFD, params, ringsAddr, 5)
			if err != nil {
				return fmt.Errorf("%s ckptReapCQEs(5): %w", label, err)
			}
			got := make(map[uint64]linux.IOUringCqe, len(cqes))
			for _, c := range cqes {
				got[c.UserData] = c
			}
			if c := got[1]; c.Res != 4 {
				return fmt.Errorf("%s RECV cqe = %+v, want Res=4", label, c)
			}
			var rbuf [4]byte
			if _, err := task.CopyInBytes(recvBufAddr, rbuf[:]); err != nil || string(rbuf[:]) != "RECV" {
				return fmt.Errorf("%s RECV data = %q (%v)", label, string(rbuf[:]), err)
			}
			if c := got[2]; c.Res != 4 {
				return fmt.Errorf("%s pipe READ cqe = %+v, want Res=4", label, c)
			}
			var pbuf [4]byte
			if _, err := task.CopyInBytes(pipeBufAddr, pbuf[:]); err != nil || string(pbuf[:]) != "PIPE" {
				return fmt.Errorf("%s pipe READ data = %q (%v)", label, string(pbuf[:]), err)
			}
			if c := got[3]; c.Res < 0 || uint32(c.Res)&linux.POLLIN == 0 {
				return fmt.Errorf("%s POLL_ADD cqe = %+v", label, c)
			}
			if c := got[4]; c.Res < 0 || c.Flags&linux.IORING_CQE_F_MORE == 0 {
				return fmt.Errorf("%s multishot ACCEPT cqe = %+v", label, c)
			}
			if c := got[5]; c.Res != 0 {
				return fmt.Errorf("%s WAITID cqe = %+v, want Res=0", label, c)
			}
			return nil
		})
	}

	verifyAll5("LeaveRunning=true (M-2)", h)

	// M-1: Restored kernel delivers all 5 CQEs with no further target event.
	restored := restoreCkptTestKernel(t, "iouring-ready-between-quiesce-save", stateBuf.Bytes(), pagesMetaBuf.Bytes(), pagesBuf.Bytes())
	verifyAll5("Restored (M-1)", restored)
}
