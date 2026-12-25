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

package input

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
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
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
	"z.gfire.dev/gvx/pkg/waiter"
)

// ipScratchPages is the number of scratch pages that each worker maps.
const ipScratchPages = 4

var ipInitOnce sync.Once

// ipEnsureEnv registers the syscall table that the kernel needs.
func ipEnsureEnv() {
	ipInitOnce.Do(func() {
		cpuid.Initialize()
		if _, ok := kernel.LookupSyscallTable(abi.Linux, arch.Host); !ok {
			kernel.RegisterSyscallTable(&kernel.SyscallTable{
				OS:   abi.Linux,
				Arch: arch.Host,
			})
		}
	})
}

type ipTaskWork func(*kernel.Task)

// TaskWork implements kernel.TaskWorker.TaskWork.
func (f ipTaskWork) TaskWork(t *kernel.Task) {
	f(t)
}

// ipPlatform is a platform whose contexts sleep until they are interrupted.
type ipPlatform struct {
	platform.NoCPUPreemptionDetection
	platform.NoCPUNumbers
	mu       sync.Mutex
	contexts []*ipPlatformContext
}

func (*ipPlatform) SupportsAddressSpaceIO() bool  { return false }
func (*ipPlatform) HaveGlobalMemoryBarrier() bool { return false }
func (*ipPlatform) GlobalMemoryBarrier() error    { return nil }
func (*ipPlatform) MinUserAddress() hostarch.Addr { return hostarch.Addr(hostarch.PageSize) }
func (*ipPlatform) MaxUserAddress() hostarch.Addr { return 0x0000_7fff_ffff_f000 }
func (*ipPlatform) MapUnit() uint64               { return 0 }
func (*ipPlatform) ConcurrencyCount() int         { return math.MaxInt }
func (*ipPlatform) SeccompInfo() platform.SeccompInfo {
	return platform.StaticSeccompInfo{PlatformName: "test"}
}

// NewContext implements platform.Platform.NewContext.
func (p *ipPlatform) NewContext(context.Context) platform.Context {
	c := &ipPlatformContext{
		intrCh: make(chan struct{}, 1),
	}
	p.mu.Lock()
	p.contexts = append(p.contexts, c)
	p.mu.Unlock()
	return c
}

// NewAddressSpace implements platform.Platform.NewAddressSpace.
func (*ipPlatform) NewAddressSpace(platform.AddressSpaceOptions) (platform.AddressSpace, error) {
	return ipAddressSpace{}, nil
}

type ipPlatformContext struct {
	platform.NoCPUNumbers
	intrCh chan struct{}
}

func (*ipPlatformContext) Release()                     {}
func (*ipPlatformContext) FullStateChanged()            {}
func (*ipPlatformContext) Preempt()                     {}
func (*ipPlatformContext) PrepareSleep()                {}
func (*ipPlatformContext) PrepareUninterruptibleSleep() {}
func (*ipPlatformContext) PrepareStop()                 {}
func (*ipPlatformContext) PrepareExecve()               {}
func (*ipPlatformContext) PrepareExit()                 {}
func (*ipPlatformContext) PullFullState(platform.AddressSpace, *arch.Context64) error {
	return nil
}

// Interrupt implements platform.Context.Interrupt.
func (c *ipPlatformContext) Interrupt() {
	select {
	case c.intrCh <- struct{}{}:
	default:
	}
}

// Switch implements platform.Context.Switch. It sleeps until an interrupt.
func (c *ipPlatformContext) Switch(_ context.Context, _ platform.MemoryManager, _ *arch.Context64, _ int32) (*linux.SignalInfo, hostarch.AccessType, error) {
	<-c.intrCh
	return nil, hostarch.NoAccess, platform.ErrContextInterrupt
}

type ipAddressSpace struct {
	platform.NoAddressSpaceIO
}

func (ipAddressSpace) Release()                    {}
func (ipAddressSpace) PreFork()                    {}
func (ipAddressSpace) PostFork()                   {}
func (ipAddressSpace) Unmap(hostarch.Addr, uint64) {}
func (ipAddressSpace) PrepareForPtrace(context.Context, platform.MemoryManager) error {
	return nil
}
func (ipAddressSpace) UserModifiedGS(context.Context, platform.MemoryManager) error { return nil }
func (ipAddressSpace) MapFile(hostarch.Addr, memmap.File, memmap.FileRange, hostarch.AccessType, bool) error {
	return nil
}

// ipMinimalELF64 returns a static ELF header that the loader accepts as /init.
func ipMinimalELF64() []byte {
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

// ipFixture is a kernel with a tmpfs root and two worker processes. Each
// worker runs on its own task. Tests read and write guest memory through the
// workers.
type ipFixture struct {
	k      *kernel.Kernel
	plat   *ipPlatform
	mf     *pgalloc.MemoryFile
	sctx   context.Context
	creds  *auth.Credentials
	vfsObj *vfs.VirtualFilesystem
	mntns  *vfs.MountNamespace
	root   vfs.VirtualDentry
	// fds holds the file descriptions that the cleanup releases.
	fds []*vfs.FileDescription
	// a and b are the two workers of each test.
	a, b *ipWorker
}

// ipWorker is one process of the fixture. Its task runs the calls of the test.
type ipWorker struct {
	f       *ipFixture
	tg      *kernel.ThreadGroup
	task    *kernel.Task
	pctx    *ipPlatformContext
	scratch hostarch.Addr
}

// run runs fn on the task goroutine of the worker and waits for it.
func (w *ipWorker) run(fn func(*kernel.Task)) {
	done := make(chan struct{})
	w.task.RegisterWork(ipTaskWork(func(task *kernel.Task) {
		fn(task)
		close(done)
	}))
	w.pctx.Interrupt()
	<-done
}

// newIpFixture returns a started kernel with workers a and b. Both have
// scratch memory. The test cleanup releases the file descriptions first, then
// it stops the kernel.
func newIpFixture(t *testing.T) *ipFixture {
	t.Helper()
	ipEnsureEnv()

	fd, err := memutil.CreateMemFD("input-test", 0)
	if err != nil {
		t.Fatalf("CreateMemFD: %v", err)
	}
	mf, err := pgalloc.NewMemoryFile(os.NewFile(uintptr(fd), "input-test"), pgalloc.MemoryFileOpts{
		Accounting: usage.NewMemoryLocked(),
	})
	if err != nil {
		t.Fatalf("NewMemoryFile: %v", err)
	}
	t.Cleanup(mf.Destroy)

	plat := &ipPlatform{}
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
	if _, err := initFD.Write(sctx, usermem.BytesIOSequence(ipMinimalELF64()), vfs.WriteOptions{}); err != nil {
		initFD.DecRef(sctx)
		t.Fatalf("Write(/init): %v", err)
	}
	initFD.DecRef(sctx)

	f := &ipFixture{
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
func (f *ipFixture) createWorker(t *testing.T, creds *auth.Credentials) *ipWorker {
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
	return &ipWorker{
		f:    f,
		tg:   tg,
		task: tg.Leader(),
		pctx: pctx,
	}
}

// initMemory maps the scratch pages of the worker and sets its stack after them.
func (w *ipWorker) initMemory(t *testing.T) {
	t.Helper()
	var mapErr error
	w.run(func(task *kernel.Task) {
		addr, err := task.MemoryManager().MMap(task, memmap.MMapOpts{
			Length:   ipScratchPages * uint64(hostarch.PageSize),
			Private:  true,
			Perms:    hostarch.ReadWrite,
			MaxPerms: hostarch.AnyAccess,
		})
		if err != nil {
			mapErr = err
			return
		}
		w.scratch = addr
		task.Arch().SetStack(uintptr(addr + ipScratchPages*hostarch.Addr(hostarch.PageSize)))
	})
	if mapErr != nil {
		t.Fatalf("MMap scratch: %v", mapErr)
	}
}

// track adds fd to the files that the cleanup releases, and it returns fd.
func (f *ipFixture) track(fd *vfs.FileDescription) *vfs.FileDescription {
	f.fds = append(f.fds, fd)
	return fd
}

// release drops the reference of fd now. The cleanup then skips fd.
func (f *ipFixture) release(fd *vfs.FileDescription) {
	for i, x := range f.fds {
		if x == fd {
			f.fds = append(f.fds[:i], f.fds[i+1:]...)
			fd.DecRef(f.sctx)
			return
		}
	}
	panic("input test: release of a file description that is not tracked")
}

// releaseAll drops the references of every file description that is still tracked.
func (f *ipFixture) releaseAll() {
	for _, fd := range f.fds {
		fd.DecRef(f.sctx)
	}
	f.fds = nil
}

// ioctl runs the ioctl cmd of fd on the task of the worker, with arg as the
// argument. It returns the result of the ioctl and its error.
func (w *ipWorker) ioctl(fd *vfs.FileDescription, cmd uint32, arg hostarch.Addr) (uintptr, error) {
	var res uintptr
	var err error
	w.run(func(task *kernel.Task) {
		res, err = fd.Ioctl(task, task.MemoryManager(), 0, arch.SyscallArguments{
			{}, {Value: uintptr(cmd)}, {Value: uintptr(arg)},
		})
	})
	return res, err
}

// put writes b to guest memory at addr.
func (w *ipWorker) put(t *testing.T, addr hostarch.Addr, b []byte) {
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
func (w *ipWorker) get(t *testing.T, addr hostarch.Addr, n int) []byte {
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

// The numbers of the input devices of a Linux kernel. The tests
// write them as literals, so a wrong constant of the package fails a test.
const (
	// majorInput is the major number of the event files.
	majorInput = 13
	// minorEvent0 is the minor number of event0.
	minorEvent0 = 64
)

// newInputFixture returns a started kernel whose VFS has the 32 event minors, and
// the table of that VFS.
func newInputFixture(t *testing.T) (*ipFixture, *Registry) {
	t.Helper()
	f := newIpFixture(t)
	if err := Register(f.vfsObj); err != nil {
		t.Fatalf("Register: %v", err)
	}
	return f, Of(f.vfsObj)
}

// openEvent opens the character device (majorInput, minor) the way the open
// system call does, on the task of worker w. A file description that opens is
// released at the end of the test, unless the test releases it first.
func (f *ipFixture) openEvent(w *ipWorker, minor, flags uint32) (*vfs.FileDescription, error) {
	var fd *vfs.FileDescription
	var err error
	w.run(func(task *kernel.Task) {
		fd, err = f.vfsObj.OpenDeviceSpecialFile(task, f.root.Mount(), f.root.Dentry(), vfs.CharDevice, majorInput, minor, &vfs.OpenOptions{Flags: flags})
	})
	if err != nil {
		return nil, err
	}
	return f.track(fd), nil
}

// mustOpen is openEvent for a test that expects the open to work.
func (f *ipFixture) mustOpen(t *testing.T, w *ipWorker, minor, flags uint32) *vfs.FileDescription {
	t.Helper()
	fd, err := f.openEvent(w, minor, flags)
	if err != nil {
		t.Fatalf("open of the minor %d: %v", minor, err)
	}
	return fd
}

// read reads at most n bytes from fd into guest memory at addr, the way one
// call of the read system call does before it blocks.
func (w *ipWorker) read(fd *vfs.FileDescription, addr hostarch.Addr, n int) (int64, error) {
	var got int64
	var err error
	w.run(func(task *kernel.Task) {
		got, err = readOnce(task, fd, addr, n)
	})
	return got, err
}

// readOnce is one call of fd.Read on the task.
func readOnce(task *kernel.Task, fd *vfs.FileDescription, addr hostarch.Addr, n int) (int64, error) {
	dst, err := task.SingleIOSequence(addr, n, usermem.IOOpts{})
	if err != nil {
		return 0, err
	}
	return fd.Read(task, dst, vfs.ReadOptions{})
}

// readBlocking reads like the read system call of a blocking file. It registers
// a waiter, and it blocks the task until the file is readable again. The mask
// of the waiter is the mask of that system call.
func (w *ipWorker) readBlocking(fd *vfs.FileDescription, addr hostarch.Addr, n int) (int64, error) {
	var got int64
	var err error
	w.run(func(task *kernel.Task) {
		got, err = readOnce(task, fd, addr, n)
		if !linuxerr.Equals(linuxerr.ErrWouldBlock, err) {
			return
		}
		entry, ch := waiter.NewChannelEntry(waiter.EventRdNorm | waiter.EventIn | waiter.EventHUp | waiter.EventErr | waiter.EventRdHUp)
		if err = fd.EventRegister(&entry); err != nil {
			return
		}
		defer fd.EventUnregister(&entry)
		for {
			got, err = readOnce(task, fd, addr, n)
			if !linuxerr.Equals(linuxerr.ErrWouldBlock, err) {
				return
			}
			if err = task.Block(ch); err != nil {
				return
			}
		}
	})
	return got, err
}

// guardedEnd maps two pages of guest memory on the task of the worker and unmaps
// the second page. It returns the address of the end of the first page, so the
// byte at the returned address is in an unmapped page. A copy of more bytes than
// a test expects, which ends after that address, faults. Call it once for each
// worker in a test, because a later mapping can fill the hole.
func (w *ipWorker) guardedEnd(t *testing.T) hostarch.Addr {
	t.Helper()
	pageSize := uint64(hostarch.PageSize)
	var end hostarch.Addr
	var err error
	w.run(func(task *kernel.Task) {
		addr, mapErr := task.MemoryManager().MMap(task, memmap.MMapOpts{
			Length:   2 * pageSize,
			Private:  true,
			Perms:    hostarch.ReadWrite,
			MaxPerms: hostarch.AnyAccess,
		})
		if mapErr != nil {
			err = mapErr
			return
		}
		end = addr + hostarch.Addr(pageSize)
		err = task.MemoryManager().MUnmap(task, end, pageSize)
	})
	if err != nil {
		t.Fatalf("guarded buffer: %v", err)
	}
	return end
}
