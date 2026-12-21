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

package dmaheap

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

// dhScratchPages is the number of scratch pages that each worker maps.
const dhScratchPages = 4

var dhInitOnce sync.Once

// dhEnsureEnv registers the syscall table that the kernel needs.
func dhEnsureEnv() {
	dhInitOnce.Do(func() {
		cpuid.Initialize()
		if _, ok := kernel.LookupSyscallTable(abi.Linux, arch.Host); !ok {
			kernel.RegisterSyscallTable(&kernel.SyscallTable{
				OS:   abi.Linux,
				Arch: arch.Host,
			})
		}
	})
}

type dhTaskWork func(*kernel.Task)

// TaskWork implements kernel.TaskWorker.TaskWork.
func (f dhTaskWork) TaskWork(t *kernel.Task) {
	f(t)
}

// dhPlatform is a platform whose contexts sleep until they are interrupted.
type dhPlatform struct {
	platform.NoCPUPreemptionDetection
	platform.NoCPUNumbers
	mu       sync.Mutex
	contexts []*dhPlatformContext
}

func (*dhPlatform) SupportsAddressSpaceIO() bool  { return false }
func (*dhPlatform) HaveGlobalMemoryBarrier() bool { return false }
func (*dhPlatform) GlobalMemoryBarrier() error    { return nil }
func (*dhPlatform) MinUserAddress() hostarch.Addr { return hostarch.Addr(hostarch.PageSize) }
func (*dhPlatform) MaxUserAddress() hostarch.Addr { return 0x0000_7fff_ffff_f000 }
func (*dhPlatform) MapUnit() uint64               { return 0 }
func (*dhPlatform) ConcurrencyCount() int         { return math.MaxInt }
func (*dhPlatform) SeccompInfo() platform.SeccompInfo {
	return platform.StaticSeccompInfo{PlatformName: "test"}
}

// NewContext implements platform.Platform.NewContext.
func (p *dhPlatform) NewContext(context.Context) platform.Context {
	c := &dhPlatformContext{
		intrCh: make(chan struct{}, 1),
	}
	p.mu.Lock()
	p.contexts = append(p.contexts, c)
	p.mu.Unlock()
	return c
}

// NewAddressSpace implements platform.Platform.NewAddressSpace.
func (*dhPlatform) NewAddressSpace(platform.AddressSpaceOptions) (platform.AddressSpace, error) {
	return dhAddressSpace{}, nil
}

type dhPlatformContext struct {
	platform.NoCPUNumbers
	intrCh chan struct{}
}

func (*dhPlatformContext) Release()                     {}
func (*dhPlatformContext) FullStateChanged()            {}
func (*dhPlatformContext) Preempt()                     {}
func (*dhPlatformContext) PrepareSleep()                {}
func (*dhPlatformContext) PrepareUninterruptibleSleep() {}
func (*dhPlatformContext) PrepareStop()                 {}
func (*dhPlatformContext) PrepareExecve()               {}
func (*dhPlatformContext) PrepareExit()                 {}
func (*dhPlatformContext) PullFullState(platform.AddressSpace, *arch.Context64) error {
	return nil
}

// Interrupt implements platform.Context.Interrupt.
func (c *dhPlatformContext) Interrupt() {
	select {
	case c.intrCh <- struct{}{}:
	default:
	}
}

// Switch implements platform.Context.Switch. It sleeps until an interrupt.
func (c *dhPlatformContext) Switch(_ context.Context, _ platform.MemoryManager, _ *arch.Context64, _ int32) (*linux.SignalInfo, hostarch.AccessType, error) {
	<-c.intrCh
	return nil, hostarch.NoAccess, platform.ErrContextInterrupt
}

type dhAddressSpace struct {
	platform.NoAddressSpaceIO
}

func (dhAddressSpace) Release()                    {}
func (dhAddressSpace) PreFork()                    {}
func (dhAddressSpace) PostFork()                   {}
func (dhAddressSpace) Unmap(hostarch.Addr, uint64) {}
func (dhAddressSpace) PrepareForPtrace(context.Context, platform.MemoryManager) error {
	return nil
}
func (dhAddressSpace) UserModifiedGS(context.Context, platform.MemoryManager) error { return nil }
func (dhAddressSpace) MapFile(hostarch.Addr, memmap.File, memmap.FileRange, hostarch.AccessType, bool) error {
	return nil
}

// dhMinimalELF64 returns a static ELF header that the loader accepts as /init.
func dhMinimalELF64() []byte {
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

// dhFixture is a kernel with a tmpfs root and two worker processes. Each
// worker runs on its own task. Tests read and write guest memory through the
// workers.
type dhFixture struct {
	k      *kernel.Kernel
	plat   *dhPlatform
	mf     *pgalloc.MemoryFile
	sctx   context.Context
	creds  *auth.Credentials
	vfsObj *vfs.VirtualFilesystem
	mntns  *vfs.MountNamespace
	root   vfs.VirtualDentry
	// fds holds the file descriptions that the cleanup releases.
	fds []*vfs.FileDescription
	// a and b are the two workers of each test.
	a, b *dhWorker
}

// dhWorker is one process of the fixture. Its task runs the calls of the test.
type dhWorker struct {
	f       *dhFixture
	tg      *kernel.ThreadGroup
	task    *kernel.Task
	pctx    *dhPlatformContext
	scratch hostarch.Addr
}

// run runs fn on the task goroutine of the worker and waits for it.
func (w *dhWorker) run(fn func(*kernel.Task)) {
	done := make(chan struct{})
	w.task.RegisterWork(dhTaskWork(func(task *kernel.Task) {
		fn(task)
		close(done)
	}))
	w.pctx.Interrupt()
	<-done
}

// newDhFixture returns a started kernel with workers a and b. Both have
// scratch memory. The test cleanup releases the file descriptions first, then
// it stops the kernel.
func newDhFixture(t *testing.T) *dhFixture {
	t.Helper()
	dhEnsureEnv()

	fd, err := memutil.CreateMemFD("dmaheap-test", 0)
	if err != nil {
		t.Fatalf("CreateMemFD: %v", err)
	}
	mf, err := pgalloc.NewMemoryFile(os.NewFile(uintptr(fd), "dmaheap-test"), pgalloc.MemoryFileOpts{
		Accounting: usage.NewMemoryLocked(),
	})
	if err != nil {
		t.Fatalf("NewMemoryFile: %v", err)
	}
	t.Cleanup(mf.Destroy)

	plat := &dhPlatform{}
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
	if _, err := initFD.Write(sctx, usermem.BytesIOSequence(dhMinimalELF64()), vfs.WriteOptions{}); err != nil {
		initFD.DecRef(sctx)
		t.Fatalf("Write(/init): %v", err)
	}
	initFD.DecRef(sctx)

	f := &dhFixture{
		k:      k,
		plat:   plat,
		mf:     mf,
		sctx:   sctx,
		creds:  creds,
		vfsObj: vfsObj,
		mntns:  mntns,
		root:   root,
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
	// Registered last, so it runs first: the files go before the kernel stops.
	t.Cleanup(f.releaseAll)
	f.a.initMemory(t)
	f.b.initMemory(t)
	return f
}

// createWorker creates a process that runs as creds. If the kernel has already
// started, the caller must call kernel.StartProcess.
func (f *dhFixture) createWorker(t *testing.T, creds *auth.Credentials) *dhWorker {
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
	return &dhWorker{
		f:    f,
		tg:   tg,
		task: tg.Leader(),
		pctx: pctx,
	}
}

// newWorker starts a new process with the root credentials.
func (f *dhFixture) newWorker(t *testing.T) *dhWorker {
	t.Helper()
	return f.startWorker(t, f.creds)
}

// newUserWorker starts a new process whose effective UID is uid. The process
// has no capabilities.
func (f *dhFixture) newUserWorker(t *testing.T, uid uint32) *dhWorker {
	t.Helper()
	creds := auth.NewUserCredentials(auth.KUID(uid), auth.KGID(uid), nil, nil, f.creds.UserNamespace)
	return f.startWorker(t, creds)
}

// startWorker creates a process after the kernel has started, and it maps the
// scratch memory of the process.
func (f *dhFixture) startWorker(t *testing.T, creds *auth.Credentials) *dhWorker {
	t.Helper()
	w := f.createWorker(t, creds)
	f.k.StartProcess(w.tg)
	w.initMemory(t)
	return w
}

// initMemory maps the scratch pages of the worker and sets its stack after them.
func (w *dhWorker) initMemory(t *testing.T) {
	t.Helper()
	var mapErr error
	w.run(func(task *kernel.Task) {
		addr, err := task.MemoryManager().MMap(task, memmap.MMapOpts{
			Length:   dhScratchPages * uint64(hostarch.PageSize),
			Private:  true,
			Perms:    hostarch.ReadWrite,
			MaxPerms: hostarch.AnyAccess,
		})
		if err != nil {
			mapErr = err
			return
		}
		w.scratch = addr
		task.Arch().SetStack(uintptr(addr + dhScratchPages*hostarch.Addr(hostarch.PageSize)))
	})
	if mapErr != nil {
		t.Fatalf("MMap scratch: %v", mapErr)
	}
}

// track adds fd to the files that the cleanup releases, and it returns fd.
func (f *dhFixture) track(fd *vfs.FileDescription) *vfs.FileDescription {
	f.fds = append(f.fds, fd)
	return fd
}

// release drops the reference of fd now. The cleanup then skips fd.
func (f *dhFixture) release(fd *vfs.FileDescription) {
	for i, x := range f.fds {
		if x == fd {
			f.fds = append(f.fds[:i], f.fds[i+1:]...)
			fd.DecRef(f.sctx)
			return
		}
	}
	panic("dma heap test: release of a file description that is not tracked")
}

// releaseAll drops the references of every file description that is still tracked.
func (f *dhFixture) releaseAll() {
	for _, fd := range f.fds {
		fd.DecRef(f.sctx)
	}
	f.fds = nil
}

// open opens /dev/dma_heap/system for worker w with flags. The file description is
// released at the end of the test, unless the test releases it first.
func (f *dhFixture) open(t *testing.T, w *dhWorker, flags uint32) *vfs.FileDescription {
	t.Helper()
	var fd *vfs.FileDescription
	var err error
	w.run(func(task *kernel.Task) {
		fd, err = heapDevice{}.Open(task, f.root.Mount(), f.root.Dentry(), vfs.OpenOptions{Flags: flags})
	})
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	return f.track(fd)
}

// ioctl runs the ioctl cmd of fd on the task of the worker, with arg as the
// argument. It returns the error of the ioctl. Every ioctl of the device gives the
// result zero, so another result fails the test.
func (w *dhWorker) ioctl(t *testing.T, fd *vfs.FileDescription, cmd uint32, arg hostarch.Addr) error {
	t.Helper()
	var res uintptr
	var err error
	w.run(func(task *kernel.Task) {
		res, err = fd.Ioctl(task, task.MemoryManager(), 0, arch.SyscallArguments{
			{}, {Value: uintptr(cmd)}, {Value: uintptr(arg)},
		})
	})
	if res != 0 {
		t.Errorf("ioctl %#x gives the result %d, want 0", cmd, res)
	}
	return err
}

// put writes b to guest memory at addr.
func (w *dhWorker) put(t *testing.T, addr hostarch.Addr, b []byte) {
	t.Helper()
	var err error
	w.run(func(task *kernel.Task) {
		_, err = task.CopyOutBytes(addr, b)
	})
	if err != nil {
		t.Fatalf("write %d bytes at %#x: %v", len(b), addr, err)
	}
}

// get reads n bytes of guest memory at addr.
func (w *dhWorker) get(t *testing.T, addr hostarch.Addr, n int) []byte {
	t.Helper()
	b := make([]byte, n)
	var err error
	w.run(func(task *kernel.Task) {
		_, err = task.CopyInBytes(addr, b)
	})
	if err != nil {
		t.Fatalf("read %d bytes at %#x: %v", n, addr, err)
	}
	return b
}

// mmap maps length bytes of fd the way the mmap system call does. It returns
// the error of ConfigureMMap or of MMap. It does not fail the test, so it can
// run on any goroutine.
func (w *dhWorker) mmap(fd *vfs.FileDescription, length uint64, perms hostarch.AccessType, private bool) (hostarch.Addr, error) {
	var addr hostarch.Addr
	var err error
	w.run(func(task *kernel.Task) {
		opts := memmap.MMapOpts{
			Length:   length,
			Private:  private,
			Perms:    perms,
			MaxPerms: hostarch.AnyAccess,
		}
		defer func() {
			if opts.MappingIdentity != nil {
				opts.MappingIdentity.DecRef(task)
			}
		}()
		if err = fd.ConfigureMMap(task, &opts); err != nil {
			return
		}
		addr, err = task.MemoryManager().MMap(task, opts)
	})
	return addr, err
}

// munmap removes the mapping at addr.
func (w *dhWorker) munmap(t *testing.T, addr hostarch.Addr, length uint64) {
	t.Helper()
	var err error
	w.run(func(task *kernel.Task) {
		err = task.MemoryManager().MUnmap(task, addr, length)
	})
	if err != nil {
		t.Fatalf("munmap: %v", err)
	}
}

// mprotect changes the protection of the mapping at addr on the task.
func (w *dhWorker) mprotect(addr hostarch.Addr, length uint64, perms hostarch.AccessType) error {
	var err error
	w.run(func(task *kernel.Task) {
		err = task.MemoryManager().MProtect(addr, length, perms, false)
	})
	return err
}
