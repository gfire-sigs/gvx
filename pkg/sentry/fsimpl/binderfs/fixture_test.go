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

package binderfs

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
	"z.gfire.dev/gvx/pkg/fspath"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/memutil"
	"z.gfire.dev/gvx/pkg/sentry/arch"
	"z.gfire.dev/gvx/pkg/sentry/devices/binder"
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

// bfMapLen is the length of the buffer mapping that libbinder asks for.
const bfMapLen = 1<<20 - 8<<10

// bfScratchPages is the number of scratch pages of each worker.
const bfScratchPages = 16

var bfInitOnce sync.Once

// bfEnsureEnv registers the syscall table that the kernel needs.
func bfEnsureEnv() {
	bfInitOnce.Do(func() {
		cpuid.Initialize()
		if _, ok := kernel.LookupSyscallTable(abi.Linux, arch.Host); !ok {
			kernel.RegisterSyscallTable(&kernel.SyscallTable{
				OS:   abi.Linux,
				Arch: arch.Host,
			})
		}
	})
}

type bfTaskWork func(*kernel.Task)

// TaskWork implements kernel.TaskWorker.TaskWork.
func (f bfTaskWork) TaskWork(t *kernel.Task) {
	f(t)
}

// bfPlatform is a platform whose contexts sleep until they are interrupted.
type bfPlatform struct {
	platform.NoCPUPreemptionDetection
	platform.NoCPUNumbers
	mu       sync.Mutex
	contexts []*bfPlatformContext
}

func (*bfPlatform) SupportsAddressSpaceIO() bool  { return false }
func (*bfPlatform) HaveGlobalMemoryBarrier() bool { return false }
func (*bfPlatform) GlobalMemoryBarrier() error    { return nil }
func (*bfPlatform) MinUserAddress() hostarch.Addr { return hostarch.Addr(hostarch.PageSize) }
func (*bfPlatform) MaxUserAddress() hostarch.Addr { return 0x0000_7fff_ffff_f000 }
func (*bfPlatform) MapUnit() uint64               { return 0 }
func (*bfPlatform) ConcurrencyCount() int         { return math.MaxInt }
func (*bfPlatform) SeccompInfo() platform.SeccompInfo {
	return platform.StaticSeccompInfo{PlatformName: "test"}
}

// NewContext implements platform.Platform.NewContext.
func (p *bfPlatform) NewContext(context.Context) platform.Context {
	c := &bfPlatformContext{
		intrCh: make(chan struct{}, 1),
	}
	p.mu.Lock()
	p.contexts = append(p.contexts, c)
	p.mu.Unlock()
	return c
}

// NewAddressSpace implements platform.Platform.NewAddressSpace.
func (*bfPlatform) NewAddressSpace(platform.AddressSpaceOptions) (platform.AddressSpace, error) {
	return bfAddressSpace{}, nil
}

type bfPlatformContext struct {
	platform.NoCPUNumbers
	intrCh chan struct{}
}

func (*bfPlatformContext) Release()                     {}
func (*bfPlatformContext) FullStateChanged()            {}
func (*bfPlatformContext) Preempt()                     {}
func (*bfPlatformContext) PrepareSleep()                {}
func (*bfPlatformContext) PrepareUninterruptibleSleep() {}
func (*bfPlatformContext) PrepareStop()                 {}
func (*bfPlatformContext) PrepareExecve()               {}
func (*bfPlatformContext) PrepareExit()                 {}
func (*bfPlatformContext) PullFullState(platform.AddressSpace, *arch.Context64) error {
	return nil
}

// Interrupt implements platform.Context.Interrupt.
func (c *bfPlatformContext) Interrupt() {
	select {
	case c.intrCh <- struct{}{}:
	default:
	}
}

// Switch implements platform.Context.Switch. It sleeps until an interrupt.
func (c *bfPlatformContext) Switch(_ context.Context, _ platform.MemoryManager, _ *arch.Context64, _ int32) (*linux.SignalInfo, hostarch.AccessType, error) {
	<-c.intrCh
	return nil, hostarch.NoAccess, platform.ErrContextInterrupt
}

type bfAddressSpace struct {
	platform.NoAddressSpaceIO
}

func (bfAddressSpace) Release()                    {}
func (bfAddressSpace) PreFork()                    {}
func (bfAddressSpace) PostFork()                   {}
func (bfAddressSpace) Unmap(hostarch.Addr, uint64) {}
func (bfAddressSpace) PrepareForPtrace(context.Context, platform.MemoryManager) error {
	return nil
}
func (bfAddressSpace) UserModifiedGS(context.Context, platform.MemoryManager) error { return nil }
func (bfAddressSpace) MapFile(hostarch.Addr, memmap.File, memmap.FileRange, hostarch.AccessType, bool) error {
	return nil
}

// bfMinimalELF64 returns a static ELF header that the loader accepts as /init.
func bfMinimalELF64() []byte {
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

// bfFixture is a kernel with a tmpfs root and two worker processes. Each
// worker runs on its own task. Tests read and write guest memory through
// the workers.
type bfFixture struct {
	k      *kernel.Kernel
	plat   *bfPlatform
	mf     *pgalloc.MemoryFile
	sctx   context.Context
	creds  *auth.Credentials
	vfsObj *vfs.VirtualFilesystem
	mntns  *vfs.MountNamespace
	root   vfs.VirtualDentry
	// fds holds the file descriptions that the cleanup releases.
	fds []*vfs.FileDescription
	// a and b are the two workers of each test.
	a, b *bfWorker
}

// bfWorker is one process of the fixture. Its task runs the calls of the test.
type bfWorker struct {
	f       *bfFixture
	tg      *kernel.ThreadGroup
	task    *kernel.Task
	pctx    *bfPlatformContext
	scratch hostarch.Addr
}

// run runs fn on the task goroutine of the worker and waits for it.
func (w *bfWorker) run(fn func(*kernel.Task)) {
	done := make(chan struct{})
	w.task.RegisterWork(bfTaskWork(func(task *kernel.Task) {
		fn(task)
		close(done)
	}))
	w.pctx.Interrupt()
	<-done
}

// newBFFixture returns a started kernel with workers a and b. Both have
// scratch memory. The test cleanup releases the file descriptions first, then
// it stops the kernel.
func newBFFixture(t *testing.T) *bfFixture {
	t.Helper()
	bfEnsureEnv()

	fd, err := memutil.CreateMemFD("binderfs-test", 0)
	if err != nil {
		t.Fatalf("CreateMemFD: %v", err)
	}
	mf, err := pgalloc.NewMemoryFile(os.NewFile(uintptr(fd), "binderfs-test"), pgalloc.MemoryFileOpts{
		Accounting: usage.NewMemoryLocked(),
	})
	if err != nil {
		t.Fatalf("NewMemoryFile: %v", err)
	}
	t.Cleanup(mf.Destroy)

	plat := &bfPlatform{}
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
	vfsObj.MustRegisterFilesystemType(Name, FilesystemType{}, &vfs.RegisterFilesystemTypeOptions{AllowUserMount: true, AllowUserList: true})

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
	if _, err := initFD.Write(sctx, usermem.BytesIOSequence(bfMinimalELF64()), vfs.WriteOptions{}); err != nil {
		initFD.DecRef(sctx)
		t.Fatalf("Write(/init): %v", err)
	}
	initFD.DecRef(sctx)

	f := &bfFixture{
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

// createWorker creates a process that runs as creds. If the kernel has
// already started, the caller must call kernel.StartProcess.
func (f *bfFixture) createWorker(t *testing.T, creds *auth.Credentials) *bfWorker {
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
	return &bfWorker{
		f:    f,
		tg:   tg,
		task: tg.Leader(),
		pctx: pctx,
	}
}

// newWorker starts a new process with the root credentials.
func (f *bfFixture) newWorker(t *testing.T) *bfWorker {
	t.Helper()
	return f.startWorker(t, f.creds)
}

// newUserWorker starts a new process whose effective UID is uid.
func (f *bfFixture) newUserWorker(t *testing.T, uid uint32) *bfWorker {
	t.Helper()
	creds := auth.NewUserCredentials(auth.KUID(uid), auth.KGID(uid), nil, nil, f.creds.UserNamespace)
	return f.startWorker(t, creds)
}

// startWorker creates a process after the kernel has started, and it maps the
// scratch memory of the process.
func (f *bfFixture) startWorker(t *testing.T, creds *auth.Credentials) *bfWorker {
	t.Helper()
	w := f.createWorker(t, creds)
	f.k.StartProcess(w.tg)
	w.initMemory(t)
	return w
}

// initMemory maps the scratch pages of the worker and sets its stack after them.
func (w *bfWorker) initMemory(t *testing.T) {
	t.Helper()
	var mapErr error
	w.run(func(task *kernel.Task) {
		addr, err := task.MemoryManager().MMap(task, memmap.MMapOpts{
			Length:   bfScratchPages * uint64(hostarch.PageSize),
			Private:  true,
			Perms:    hostarch.ReadWrite,
			MaxPerms: hostarch.AnyAccess,
		})
		if err != nil {
			mapErr = err
			return
		}
		w.scratch = addr
		task.Arch().SetStack(uintptr(addr + bfScratchPages*hostarch.Addr(hostarch.PageSize)))
	})
	if mapErr != nil {
		t.Fatalf("MMap scratch: %v", mapErr)
	}
}

// track adds fd to the files that the cleanup releases, and it returns fd.
func (f *bfFixture) track(fd *vfs.FileDescription) *vfs.FileDescription {
	f.fds = append(f.fds, fd)
	return fd
}

// release drops the reference of fd now. The cleanup then skips fd.
func (f *bfFixture) release(fd *vfs.FileDescription) {
	for i, x := range f.fds {
		if x == fd {
			f.fds = append(f.fds[:i], f.fds[i+1:]...)
			fd.DecRef(f.sctx)
			return
		}
	}
	panic("binder test: release of a file description that is not tracked")
}

// releaseAll drops the references of every file description that is still tracked.
func (f *bfFixture) releaseAll() {
	for _, fd := range f.fds {
		fd.DecRef(f.sctx)
	}
	f.fds = nil
}

// open opens the device for the worker, and it tracks the file description.
func (w *bfWorker) open(t *testing.T, dev *binder.Device, flags uint32) *vfs.FileDescription {
	t.Helper()
	var fd *vfs.FileDescription
	var err error
	w.run(func(task *kernel.Task) {
		fd, err = dev.OpenFile(task, w.f.root.Mount(), w.f.root.Dentry(), flags)
	})
	if err != nil {
		t.Fatalf("OpenFile: %v", err)
	}
	return w.f.track(fd)
}

// ioctl runs the ioctl cmd of fd on the task of the worker, with arg as the argument.
func (w *bfWorker) ioctl(fd *vfs.FileDescription, cmd uint32, arg hostarch.Addr) error {
	var err error
	w.run(func(task *kernel.Task) {
		_, err = fd.Ioctl(task, task.MemoryManager(), 0, arch.SyscallArguments{
			{}, {Value: uintptr(cmd)}, {Value: uintptr(arg)},
		})
	})
	return err
}

// put writes b to guest memory at addr.
func (w *bfWorker) put(t *testing.T, addr hostarch.Addr, b []byte) {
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
func (w *bfWorker) get(t *testing.T, addr hostarch.Addr, n int) []byte {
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

// mmap maps fd the way the mmap system call does. It returns the error of
// ConfigureMMap or of MMap.
func (w *bfWorker) mmap(t *testing.T, fd *vfs.FileDescription, length uint64, perms hostarch.AccessType, private bool) (hostarch.Addr, error) {
	t.Helper()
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
func (w *bfWorker) munmap(t *testing.T, addr hostarch.Addr, length uint64) {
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
func (w *bfWorker) mprotect(addr hostarch.Addr, length uint64, perms hostarch.AccessType) error {
	var err error
	w.run(func(task *kernel.Task) {
		err = task.MemoryManager().MProtect(addr, length, perms, false)
	})
	return err
}

// tid returns the thread ID of the task in the root PID namespace.
func (w *bfWorker) tid() int32 {
	return int32(w.task.Kernel().RootPIDNamespace().IDOfTask(w.task))
}

// pid returns the thread-group ID of the worker in the root PID namespace.
func (w *bfWorker) pid() int32 {
	return int32(w.task.TGIDInRoot())
}

// addThread creates a second thread in the process of the worker. It returns a
// worker for that thread. The new thread has its own thread ID, which differs
// from the thread-group ID.
func (w *bfWorker) addThread(t *testing.T) *bfWorker {
	t.Helper()
	var tid kernel.ThreadID
	var err error
	w.run(func(task *kernel.Task) {
		tid, _, err = task.Clone(&linux.CloneArgs{
			Flags: linux.CLONE_VM | linux.CLONE_FS | linux.CLONE_FILES |
				linux.CLONE_SIGHAND | linux.CLONE_THREAD | linux.CLONE_SYSVSEM,
		})
	})
	if err != nil {
		t.Fatalf("Clone: %v", err)
	}
	nt := w.f.k.RootPIDNamespace().TaskWithID(tid)
	if nt == nil {
		t.Fatalf("Clone: no task with thread ID %d", tid)
	}
	w.f.plat.mu.Lock()
	pctx := w.f.plat.contexts[len(w.f.plat.contexts)-1]
	w.f.plat.mu.Unlock()
	return &bfWorker{f: w.f, tg: w.tg, task: nt, pctx: pctx, scratch: w.scratch}
}

// bfCtlSize is the size of struct binderfs_device, the argument of BINDER_CTL_ADD.
const bfCtlSize = 264

// Offsets in the scratch memory of a worker. Each region is at most 32 KiB.
const (
	bfOffCmd  = 0x0000
	bfOffData = 0x1000
	bfOffBWR  = 0x3000
	bfOffRead = 0x4000
	bfOffCtl  = 0xc000
)

// bfFS returns the binderfs filesystem of a mount.
func bfFS(mnt *vfs.Mount) *filesystem {
	return mnt.Filesystem().Impl().(*filesystem)
}

// bfLE32 returns the little-endian bytes of v.
func bfLE32(v uint32) []byte {
	return binary.LittleEndian.AppendUint32(nil, v)
}

// pop returns the path operation of path in the fixture root.
func (f *bfFixture) pop(path string) *vfs.PathOperation {
	return &vfs.PathOperation{Root: f.root, Start: f.root, Path: fspath.Parse(path)}
}

// mount creates the directory path in the fixture root, and it mounts binderfs
// on that directory with data.
func (f *bfFixture) mount(t *testing.T, path, data string) *vfs.Mount {
	t.Helper()
	if err := f.vfsObj.MkdirAt(f.sctx, f.creds, f.pop(path), &vfs.MkdirOptions{Mode: 0o755}); err != nil {
		t.Fatalf("mkdir %s: %v", path, err)
	}
	ctx := vfs.WithMountNamespace(f.sctx, f.mntns)
	mnt, err := f.vfsObj.MountAt(ctx, f.creds, "binder", f.pop(path), Name, &vfs.MountOptions{
		GetFilesystemOptions: vfs.GetFilesystemOptions{Data: data},
	})
	if err != nil {
		t.Fatalf("mount binderfs on %s with %q: %v", path, data, err)
	}
	return mnt
}

// openAs opens path read-write for worker w. The open runs on the task of w, so
// that a device can open a process of its own.
func (f *bfFixture) openAs(w *bfWorker, path string) (*vfs.FileDescription, error) {
	var fd *vfs.FileDescription
	var err error
	w.run(func(task *kernel.Task) {
		fd, err = f.vfsObj.OpenAt(task, task.Credentials(), f.pop(path), &vfs.OpenOptions{Flags: linux.O_RDWR})
	})
	if err != nil {
		return nil, err
	}
	return f.track(fd), nil
}

// mustOpen is openAs that fails the test on an error.
func (f *bfFixture) mustOpen(t *testing.T, w *bfWorker, path string) *vfs.FileDescription {
	t.Helper()
	fd, err := f.openAs(w, path)
	if err != nil {
		t.Fatalf("open %s: %v", path, err)
	}
	return fd
}

// stat returns the metadata of path in the fixture root.
func (f *bfFixture) stat(path string) (linux.Statx, error) {
	return f.vfsObj.StatAt(f.sctx, f.creds, f.pop(path), &vfs.StatOptions{Mask: linux.STATX_BASIC_STATS})
}

// mustStat is stat that fails the test on an error.
func (f *bfFixture) mustStat(t *testing.T, path string) linux.Statx {
	t.Helper()
	st, err := f.stat(path)
	if err != nil {
		t.Fatalf("stat %s: %v", path, err)
	}
	return st
}

// list returns the names of the entries of the directory at path.
func (f *bfFixture) list(t *testing.T, path string) []string {
	t.Helper()
	fd, err := f.vfsObj.OpenAt(f.sctx, f.creds, f.pop(path), &vfs.OpenOptions{Flags: linux.O_RDONLY | linux.O_DIRECTORY})
	if err != nil {
		t.Fatalf("open directory %s: %v", path, err)
	}
	defer fd.DecRef(f.sctx)
	var names []string
	err = fd.IterDirents(f.sctx, vfs.IterDirentsCallbackFunc(func(d vfs.Dirent) error {
		if d.Name != "." && d.Name != ".." {
			names = append(names, d.Name)
		}
		return nil
	}))
	if err != nil {
		t.Fatalf("list %s: %v", path, err)
	}
	return names
}

// device returns the device inode of the entry name in the root of fs.
func (f *bfFixture) device(t *testing.T, fs *filesystem, name string) *deviceInode {
	t.Helper()
	child, err := fs.root.OrderedChildren.Lookup(f.sctx, name)
	if err != nil {
		t.Fatalf("lookup %s: %v", name, err)
	}
	defer child.DecRef(f.sctx)
	d, ok := child.(*deviceInode)
	if !ok {
		t.Fatalf("%s is %T, want a device", name, child)
	}
	return d
}

// ctlAdd runs BINDER_CTL_ADD for name on the task of w. It returns the major and
// minor numbers that the call wrote back, and the error of the call.
func (f *bfFixture) ctlAdd(t *testing.T, w *bfWorker, ctl *vfs.FileDescription, name string) (uint32, uint32, error) {
	t.Helper()
	var b [bfCtlSize]byte
	copy(b[:], name)
	w.put(t, w.scratch+bfOffCtl, b[:])
	err := w.ioctl(ctl, linux.BINDER_CTL_ADD, w.scratch+bfOffCtl)
	out := w.get(t, w.scratch+bfOffCtl, bfCtlSize)
	return binary.LittleEndian.Uint32(out[256:]), binary.LittleEndian.Uint32(out[260:]), err
}

// mapPage maps one read and write page in worker w and returns its address.
func (w *bfWorker) mapPage(t *testing.T) hostarch.Addr {
	t.Helper()
	var addr hostarch.Addr
	var err error
	w.run(func(task *kernel.Task) {
		addr, err = task.MemoryManager().MMap(task, memmap.MMapOpts{
			Length:   uint64(hostarch.PageSize),
			Private:  true,
			Perms:    hostarch.ReadWrite,
			MaxPerms: hostarch.AnyAccess,
		})
	})
	if err != nil {
		t.Fatalf("MMap page: %v", err)
	}
	return addr
}

// txn returns a command of code bc that sends data to handle 0 with code 7.
// The data is copied to the scratch memory of w.
func (w *bfWorker) txn(t *testing.T, bc uint32, data []byte) []byte {
	t.Helper()
	le := binary.LittleEndian
	var td [64]byte
	le.PutUint32(td[16:], 7)
	le.PutUint64(td[32:], uint64(len(data)))
	if len(data) > 0 {
		w.put(t, w.scratch+bfOffData, data)
		le.PutUint64(td[48:], uint64(w.scratch+bfOffData))
	}
	return append(bfLE32(bc), td[:]...)
}

// prepare stores the write half cmds and the structure of BINDER_WRITE_READ in
// the scratch memory of w. The read half has readSize bytes. It returns the
// address of the structure.
func (w *bfWorker) prepare(t *testing.T, cmds []byte, readSize uint64) hostarch.Addr {
	t.Helper()
	le := binary.LittleEndian
	var b [48]byte
	le.PutUint64(b[24:], readSize)
	le.PutUint64(b[40:], uint64(w.scratch+bfOffRead))
	if len(cmds) > 0 {
		w.put(t, w.scratch+bfOffCmd, cmds)
		le.PutUint64(b[0:], uint64(len(cmds)))
		le.PutUint64(b[16:], uint64(w.scratch+bfOffCmd))
	}
	w.put(t, w.scratch+bfOffBWR, b[:])
	return w.scratch + bfOffBWR
}

// output returns the bytes that the read of the structure at addr wrote.
func (w *bfWorker) output(t *testing.T, addr hostarch.Addr) []byte {
	t.Helper()
	b := w.get(t, addr, 48)
	return w.get(t, w.scratch+bfOffRead, int(binary.LittleEndian.Uint64(b[32:])))
}

// writeRead runs BINDER_WRITE_READ of fd on the task of w, and it waits for the
// call. It returns the bytes that the read wrote, and the error of the call.
func (w *bfWorker) writeRead(t *testing.T, fd *vfs.FileDescription, cmds []byte, readSize uint64) ([]byte, error) {
	t.Helper()
	addr := w.prepare(t, cmds, readSize)
	errc := make(chan error, 1)
	go func() { errc <- w.ioctl(fd, linux.BINDER_WRITE_READ, addr) }()
	err := bfWait(t, errc)
	return w.output(t, addr), err
}

// bfWait returns the result of a call that may block. It fails the test when
// the call does not return in ten seconds.
func bfWait(t *testing.T, errc <-chan error) error {
	t.Helper()
	select {
	case err := <-errc:
		return err
	case <-time.After(10 * time.Second):
		t.Fatal("the blocked BINDER_WRITE_READ did not return")
		return nil
	}
}

// bfCommands splits return bytes into commands. The payload size of a command
// comes from bits 16 to 29 of its code.
func bfCommands(b []byte) [][]byte {
	var out [][]byte
	for len(b) >= 4 {
		n := min(4+int((binary.LittleEndian.Uint32(b)>>16)&0x3fff), len(b))
		out = append(out, b[:n])
		b = b[n:]
	}
	return out
}

// bfWantCodes checks the command codes of the return bytes b.
func bfWantCodes(t *testing.T, what string, b []byte, want ...uint32) {
	t.Helper()
	var got []uint32
	for _, c := range bfCommands(b) {
		got = append(got, binary.LittleEndian.Uint32(c))
	}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("%s: codes %x, want %x", what, got, want)
	}
}

// bfRequireFreed fails the test when fr still has a reference. DecRef panics
// when a range has no reference, so a panic means that fr was freed.
func bfRequireFreed(t *testing.T, mf *pgalloc.MemoryFile, fr memmap.FileRange) {
	t.Helper()
	dropped := func() (ok bool) {
		defer func() {
			if recover() != nil {
				ok = false
			}
		}()
		mf.DecRef(fr)
		return true
	}()
	if dropped {
		t.Fatalf("range %v still had a reference, so it was not freed", fr)
	}
}
