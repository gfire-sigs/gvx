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

package proc

import (
	"bytes"
	"debug/elf"
	"encoding/binary"
	"math"
	"os"
	"sync"
	"testing"

	"z.gfire.dev/gvx/pkg/abi"
	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/cpuid"
	"z.gfire.dev/gvx/pkg/fspath"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/memutil"
	"z.gfire.dev/gvx/pkg/sentry/arch"
	"z.gfire.dev/gvx/pkg/sentry/fsimpl/cgroup2fs"
	"z.gfire.dev/gvx/pkg/sentry/fsimpl/tmpfs"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/sentry/kernel/auth"
	"z.gfire.dev/gvx/pkg/sentry/limits"
	"z.gfire.dev/gvx/pkg/sentry/loader"
	"z.gfire.dev/gvx/pkg/sentry/memmap"
	"z.gfire.dev/gvx/pkg/sentry/pgalloc"
	"z.gfire.dev/gvx/pkg/sentry/platform"
	sentrytime "z.gfire.dev/gvx/pkg/sentry/time"
	"z.gfire.dev/gvx/pkg/sentry/usage"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
	"z.gfire.dev/gvx/pkg/usermem"
)

var pxInitOnce sync.Once

// pxEnsureEnv initializes the CPU features that the kernel reads. It also
// registers an empty Linux syscall table, because package proc does not
// register one in init and the loader needs a table to load the init file.
func pxEnsureEnv() {
	pxInitOnce.Do(func() {
		cpuid.Initialize()
		if _, ok := kernel.LookupSyscallTable(abi.Linux, arch.Host); !ok {
			kernel.RegisterSyscallTable(&kernel.SyscallTable{
				OS:   abi.Linux,
				Arch: arch.Host,
			})
		}
	})
}

type pxTaskWork func(*kernel.Task)

// TaskWork implements kernel.TaskWorker.TaskWork.
func (f pxTaskWork) TaskWork(t *kernel.Task) {
	f(t)
}

// pxPlatform is a platform whose contexts sleep until they are interrupted.
type pxPlatform struct {
	platform.NoCPUPreemptionDetection
	platform.NoCPUNumbers
	mu       sync.Mutex
	contexts []*pxPlatformContext
}

func (*pxPlatform) SupportsAddressSpaceIO() bool  { return false }
func (*pxPlatform) HaveGlobalMemoryBarrier() bool { return false }
func (*pxPlatform) GlobalMemoryBarrier() error    { return nil }
func (*pxPlatform) MinUserAddress() hostarch.Addr { return hostarch.Addr(hostarch.PageSize) }
func (*pxPlatform) MaxUserAddress() hostarch.Addr { return 0x0000_7fff_ffff_f000 }
func (*pxPlatform) MapUnit() uint64               { return 0 }
func (*pxPlatform) ConcurrencyCount() int         { return math.MaxInt }
func (*pxPlatform) SeccompInfo() platform.SeccompInfo {
	return platform.StaticSeccompInfo{PlatformName: "test"}
}

// NewContext implements platform.Platform.NewContext.
func (p *pxPlatform) NewContext(context.Context) platform.Context {
	c := &pxPlatformContext{
		intrCh: make(chan struct{}, 1),
	}
	p.mu.Lock()
	p.contexts = append(p.contexts, c)
	p.mu.Unlock()
	return c
}

// NewAddressSpace implements platform.Platform.NewAddressSpace.
func (*pxPlatform) NewAddressSpace(platform.AddressSpaceOptions) (platform.AddressSpace, error) {
	return pxAddressSpace{}, nil
}

type pxPlatformContext struct {
	platform.NoCPUNumbers
	intrCh chan struct{}
}

func (*pxPlatformContext) Release()                     {}
func (*pxPlatformContext) FullStateChanged()            {}
func (*pxPlatformContext) Preempt()                     {}
func (*pxPlatformContext) PrepareSleep()                {}
func (*pxPlatformContext) PrepareUninterruptibleSleep() {}
func (*pxPlatformContext) PrepareStop()                 {}
func (*pxPlatformContext) PrepareExecve()               {}
func (*pxPlatformContext) PrepareExit()                 {}
func (*pxPlatformContext) PullFullState(platform.AddressSpace, *arch.Context64) error {
	return nil
}

// Interrupt implements platform.Context.Interrupt.
func (c *pxPlatformContext) Interrupt() {
	select {
	case c.intrCh <- struct{}{}:
	default:
	}
}

// Switch implements platform.Context.Switch. It sleeps until an interrupt.
func (c *pxPlatformContext) Switch(_ context.Context, _ platform.MemoryManager, _ *arch.Context64, _ int32) (*linux.SignalInfo, hostarch.AccessType, error) {
	<-c.intrCh
	return nil, hostarch.NoAccess, platform.ErrContextInterrupt
}

type pxAddressSpace struct {
	platform.NoAddressSpaceIO
}

func (pxAddressSpace) Release()                    {}
func (pxAddressSpace) PreFork()                    {}
func (pxAddressSpace) PostFork()                   {}
func (pxAddressSpace) Unmap(hostarch.Addr, uint64) {}
func (pxAddressSpace) PrepareForPtrace(context.Context, platform.MemoryManager) error {
	return nil
}
func (pxAddressSpace) UserModifiedGS(context.Context, platform.MemoryManager) error { return nil }
func (pxAddressSpace) MapFile(hostarch.Addr, memmap.File, memmap.FileRange, hostarch.AccessType, bool) error {
	return nil
}

// pxMinimalELF64 returns a static ELF header that the loader accepts as /init.
func pxMinimalELF64() []byte {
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

// pxFixture is a kernel with a tmpfs root and two root worker processes, a
// and b. The init file is the minimal ELF of pxMinimalELF64, and each worker
// runs it with argv "/init".
type pxFixture struct {
	k     *kernel.Kernel
	plat  *pxPlatform
	sctx  context.Context
	creds *auth.Credentials
	mntns *vfs.MountNamespace
	// a and b are the two workers of each test.
	a, b *pxWorker
}

// pxWorker is one process of the fixture. Its task runs the calls of the test.
type pxWorker struct {
	tg   *kernel.ThreadGroup
	task *kernel.Task
	pctx *pxPlatformContext
}

// run runs fn on the task goroutine of the worker and waits for it.
func (w *pxWorker) run(fn func(*kernel.Task)) {
	done := make(chan struct{})
	w.task.RegisterWork(pxTaskWork(func(task *kernel.Task) {
		fn(task)
		close(done)
	}))
	w.pctx.Interrupt()
	<-done
}

// newPxFixture returns a started kernel with the root workers a and b. The
// test cleanup stops the kernel.
func newPxFixture(t *testing.T) *pxFixture {
	t.Helper()
	pxEnsureEnv()

	fd, err := memutil.CreateMemFD("px-test", 0)
	if err != nil {
		t.Fatalf("CreateMemFD: %v", err)
	}
	mf, err := pgalloc.NewMemoryFile(os.NewFile(uintptr(fd), "px-test"), pgalloc.MemoryFileOpts{
		Accounting: usage.NewMemoryLocked(),
	})
	if err != nil {
		t.Fatalf("NewMemoryFile: %v", err)
	}
	t.Cleanup(mf.Destroy)

	plat := &pxPlatform{}
	k := &kernel.Kernel{Platform: plat}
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
	if _, err := initFD.Write(sctx, usermem.BytesIOSequence(pxMinimalELF64()), vfs.WriteOptions{}); err != nil {
		initFD.DecRef(sctx)
		t.Fatalf("Write(/init): %v", err)
	}
	initFD.DecRef(sctx)

	f := &pxFixture{
		k:     k,
		plat:  plat,
		sctx:  sctx,
		creds: creds,
		mntns: mntns,
	}
	f.a = f.createWorker(t, creds)
	f.b = f.createWorker(t, creds)
	if err := k.Start(); err != nil {
		t.Fatalf("Kernel.Start: %v", err)
	}
	t.Cleanup(func() {
		k.Kill(linux.WaitStatusExit(0))
		k.WaitExited()
	})
	return f
}

// createWorker creates a process that runs /init as creds. If the kernel has
// already started, the caller must call kernel.StartProcess.
func (f *pxFixture) createWorker(t *testing.T, creds *auth.Credentials) *pxWorker {
	t.Helper()
	ls, err := limits.NewLinuxLimitSet()
	if err != nil {
		t.Fatalf("NewLinuxLimitSet: %v", err)
	}
	ls.SetUnchecked(limits.AS, limits.Limit{Cur: limits.Infinity, Max: limits.Infinity})
	fdTable := f.k.NewFDTable()
	f.mntns.IncRef()
	tg, _, err := f.k.CreateProcess(kernel.CreateProcessArgs{
		Filename:             "/init",
		Argv:                 []string{"/init"},
		WorkingDirectory:     "/",
		Credentials:          creds,
		FDTable:              fdTable,
		MountNamespace:       f.mntns,
		Limits:               ls,
		MaxSymlinkTraversals: linux.MaxSymlinkTraversals,
		UTSNamespace:         f.k.RootUTSNamespace(),
		IPCNamespace:         f.k.RootIPCNamespace(),
		PIDNamespace:         f.k.RootPIDNamespace(),
		Origin:               kernel.OriginExec,
	})
	fdTable.DecRef(f.sctx)
	if err != nil {
		t.Fatalf("CreateProcess: %v", err)
	}
	f.plat.mu.Lock()
	pctx := f.plat.contexts[len(f.plat.contexts)-1]
	f.plat.mu.Unlock()
	return &pxWorker{
		tg:   tg,
		task: tg.Leader(),
		pctx: pctx,
	}
}

// newUserWorker starts a new process whose effective UID is uid. The process
// has no capabilities.
func (f *pxFixture) newUserWorker(t *testing.T, uid uint32) *pxWorker {
	t.Helper()
	creds := auth.NewUserCredentials(auth.KUID(uid), auth.KGID(uid), nil, nil, f.creds.UserNamespace)
	w := f.createWorker(t, creds)
	f.k.StartProcess(w.tg)
	return w
}
