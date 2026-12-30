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

package netlink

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
	"z.gfire.dev/gvx/pkg/sentry/inet"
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

var nlInitOnce sync.Once

// nlEnsureEnv initializes the CPU features that the kernel reads. It also
// registers an empty Linux syscall table, because package netlink does not
// register one in init and the loader needs a table to load the init file.
func nlEnsureEnv() {
	nlInitOnce.Do(func() {
		cpuid.Initialize()
		if _, ok := kernel.LookupSyscallTable(abi.Linux, arch.Host); !ok {
			kernel.RegisterSyscallTable(&kernel.SyscallTable{
				OS:   abi.Linux,
				Arch: arch.Host,
			})
		}
	})
}

type nlTaskWork func(*kernel.Task)

// TaskWork implements kernel.TaskWorker.TaskWork.
func (f nlTaskWork) TaskWork(t *kernel.Task) {
	f(t)
}

// nlPlatform is a platform whose contexts sleep until they are interrupted.
type nlPlatform struct {
	platform.NoCPUPreemptionDetection
	platform.NoCPUNumbers
	mu       sync.Mutex
	contexts []*nlPlatformContext
}

func (*nlPlatform) SupportsAddressSpaceIO() bool  { return false }
func (*nlPlatform) HaveGlobalMemoryBarrier() bool { return false }
func (*nlPlatform) GlobalMemoryBarrier() error    { return nil }
func (*nlPlatform) MinUserAddress() hostarch.Addr { return hostarch.Addr(hostarch.PageSize) }
func (*nlPlatform) MaxUserAddress() hostarch.Addr { return 0x0000_7fff_ffff_f000 }
func (*nlPlatform) MapUnit() uint64               { return 0 }
func (*nlPlatform) ConcurrencyCount() int         { return math.MaxInt }
func (*nlPlatform) SeccompInfo() platform.SeccompInfo {
	return platform.StaticSeccompInfo{PlatformName: "test"}
}

// NewContext implements platform.Platform.NewContext.
func (p *nlPlatform) NewContext(context.Context) platform.Context {
	c := &nlPlatformContext{
		intrCh: make(chan struct{}, 1),
	}
	p.mu.Lock()
	p.contexts = append(p.contexts, c)
	p.mu.Unlock()
	return c
}

// NewAddressSpace implements platform.Platform.NewAddressSpace.
func (*nlPlatform) NewAddressSpace(platform.AddressSpaceOptions) (platform.AddressSpace, error) {
	return nlAddressSpace{}, nil
}

type nlPlatformContext struct {
	platform.NoCPUNumbers
	intrCh chan struct{}
}

func (*nlPlatformContext) Release()                     {}
func (*nlPlatformContext) FullStateChanged()            {}
func (*nlPlatformContext) Preempt()                     {}
func (*nlPlatformContext) PrepareSleep()                {}
func (*nlPlatformContext) PrepareUninterruptibleSleep() {}
func (*nlPlatformContext) PrepareStop()                 {}
func (*nlPlatformContext) PrepareExecve()               {}
func (*nlPlatformContext) PrepareExit()                 {}
func (*nlPlatformContext) PullFullState(platform.AddressSpace, *arch.Context64) error {
	return nil
}

// Interrupt implements platform.Context.Interrupt.
func (c *nlPlatformContext) Interrupt() {
	select {
	case c.intrCh <- struct{}{}:
	default:
	}
}

// Switch implements platform.Context.Switch. It sleeps until an interrupt.
func (c *nlPlatformContext) Switch(_ context.Context, _ platform.MemoryManager, _ *arch.Context64, _ int32) (*linux.SignalInfo, hostarch.AccessType, error) {
	<-c.intrCh
	return nil, hostarch.NoAccess, platform.ErrContextInterrupt
}

type nlAddressSpace struct {
	platform.NoAddressSpaceIO
}

func (nlAddressSpace) Release()                    {}
func (nlAddressSpace) PreFork()                    {}
func (nlAddressSpace) PostFork()                   {}
func (nlAddressSpace) Unmap(hostarch.Addr, uint64) {}
func (nlAddressSpace) PrepareForPtrace(context.Context, platform.MemoryManager) error {
	return nil
}
func (nlAddressSpace) UserModifiedGS(context.Context, platform.MemoryManager) error { return nil }
func (nlAddressSpace) MapFile(hostarch.Addr, memmap.File, memmap.FileRange, hostarch.AccessType, bool) error {
	return nil
}

// nlMinimalELF64 returns a static ELF header that the loader accepts as /init.
func nlMinimalELF64() []byte {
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

// nlEventStack is a test stack for the root network namespace. It implements
// inet.InterfaceEventPublisher, which a netlink socket needs for multicast
// groups. The stack sends no interface events.
type nlEventStack struct {
	*inet.TestStack
}

// AddInterfaceEventSubscriber implements inet.InterfaceEventPublisher.
func (*nlEventStack) AddInterfaceEventSubscriber(inet.InterfaceEventSubscriber) {}

// nlFixture is a started kernel with a tmpfs root and one worker process. The
// socket tests run their calls on the task of the worker.
type nlFixture struct {
	k     *kernel.Kernel
	plat  *nlPlatform
	mntns *vfs.MountNamespace
	// a is the worker of each test.
	a *nlWorker
}

// nlWorker is the process of the fixture. Its task runs the calls of the test.
type nlWorker struct {
	task *kernel.Task
	pctx *nlPlatformContext
}

// run runs fn on the task goroutine of the worker and waits for it.
func (w *nlWorker) run(fn func(*kernel.Task)) {
	done := make(chan struct{})
	w.task.RegisterWork(nlTaskWork(func(task *kernel.Task) {
		fn(task)
		close(done)
	}))
	w.pctx.Interrupt()
	<-done
}

// newNlFixture returns a started kernel with the worker a. If androidGuest is
// true, the kernel runs an Android guest. The test cleanup stops the kernel.
func newNlFixture(t *testing.T, androidGuest bool) *nlFixture {
	t.Helper()
	return newNlFixtureWithStack(t, androidGuest, &nlEventStack{TestStack: inet.NewTestStack()})
}

// NewNetfilterSocketTestFixture runs the real netfilter protocol on a task
// with the supplied stack. It is exposed to external tests to avoid an import cycle.
func NewNetfilterSocketTestFixture(t *testing.T, st inet.Stack) func(func(*kernel.Task)) {
	t.Helper()
	return newNlFixtureWithStack(t, false, st).a.run
}

func newNlFixtureWithStack(t *testing.T, androidGuest bool, st inet.Stack) *nlFixture {
	t.Helper()
	nlEnsureEnv()

	fd, err := memutil.CreateMemFD("nl-test", 0)
	if err != nil {
		t.Fatalf("CreateMemFD: %v", err)
	}
	mf, err := pgalloc.NewMemoryFile(os.NewFile(uintptr(fd), "nl-test"), pgalloc.MemoryFileOpts{
		Accounting: usage.NewMemoryLocked(),
	})
	if err != nil {
		t.Fatalf("NewMemoryFile: %v", err)
	}
	t.Cleanup(mf.Destroy)

	plat := &nlPlatform{}
	k := &kernel.Kernel{Platform: plat}
	if androidGuest {
		k.SetAndroidGuest()
	}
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
	rootNetns := inet.NewRootNamespace(st, nil, userNS)
	if err := k.Init(kernel.InitKernelArgs{
		FeatureSet:           cpuid.HostFeatureSet(),
		Timekeeper:           tk,
		RootUserNamespace:    userNS,
		RootNetworkNamespace: rootNetns,
		ApplicationCores:     1,
		Vdso:                 vdso,
		VdsoParams:           vdsoParams,
		RootUTSNamespace:     kernel.NewUTSNamespace("host", "domain", userNS),
		RootIPCNamespace:     kernel.NewIPCNamespace(userNS),
		RootPIDNamespace:     kernel.NewRootPIDNamespace(userNS),
		MaxFDLimit:           kernel.MaxFdLimit,
		Cgroup2FSInit:        cgroup2fs.NewFilesystem,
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
	if _, err := initFD.Write(sctx, usermem.BytesIOSequence(nlMinimalELF64()), vfs.WriteOptions{}); err != nil {
		initFD.DecRef(sctx)
		t.Fatalf("Write(/init): %v", err)
	}
	initFD.DecRef(sctx)

	f := &nlFixture{k: k, plat: plat, mntns: mntns}
	f.a = f.createWorker(t, creds)
	if err := k.Start(); err != nil {
		t.Fatalf("Kernel.Start: %v", err)
	}
	t.Cleanup(func() {
		k.Kill(linux.WaitStatusExit(0))
		k.WaitExited()
	})
	return f
}

// createWorker creates a process that runs as creds. The kernel must not have
// started yet.
func (f *nlFixture) createWorker(t *testing.T, creds *auth.Credentials) *nlWorker {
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
	fdTable.DecRef(f.k.SupervisorContext())
	if err != nil {
		t.Fatalf("CreateProcess: %v", err)
	}
	f.plat.mu.Lock()
	pctx := f.plat.contexts[len(f.plat.contexts)-1]
	f.plat.mu.Unlock()
	return &nlWorker{
		task: tg.Leader(),
		pctx: pctx,
	}
}
