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

package ext4ro

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"debug/elf"
	"encoding/binary"
	"encoding/hex"
	"io"
	"math"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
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
)

// exImageDir holds the test images of the image package.
const exImageDir = "image/testdata"

// exWorkerTask is the task that runs the calls of a test.
type exWorkerTask func(*kernel.Task)

// TaskWork implements kernel.TaskWorker.TaskWork.
func (f exWorkerTask) TaskWork(t *kernel.Task) {
	f(t)
}

var exInitOnce sync.Once

// exEnsureEnv registers the syscall table that the kernel needs.
func exEnsureEnv() {
	exInitOnce.Do(func() {
		cpuid.Initialize()
		if _, ok := kernel.LookupSyscallTable(abi.Linux, arch.Host); !ok {
			kernel.RegisterSyscallTable(&kernel.SyscallTable{
				OS:   abi.Linux,
				Arch: arch.Host,
			})
		}
	})
}

// exPlatform is a platform whose contexts sleep until they are interrupted.
type exPlatform struct {
	platform.NoCPUPreemptionDetection
	platform.NoCPUNumbers
	mu       sync.Mutex
	contexts []*exPlatformContext
}

func (*exPlatform) SupportsAddressSpaceIO() bool  { return false }
func (*exPlatform) HaveGlobalMemoryBarrier() bool { return false }
func (*exPlatform) GlobalMemoryBarrier() error    { return nil }
func (*exPlatform) MinUserAddress() hostarch.Addr { return hostarch.Addr(hostarch.PageSize) }
func (*exPlatform) MaxUserAddress() hostarch.Addr { return 0x0000_7fff_ffff_f000 }
func (*exPlatform) MapUnit() uint64               { return 0 }
func (*exPlatform) ConcurrencyCount() int         { return math.MaxInt }
func (*exPlatform) SeccompInfo() platform.SeccompInfo {
	return platform.StaticSeccompInfo{PlatformName: "test"}
}

// NewContext implements platform.Platform.NewContext.
func (p *exPlatform) NewContext(context.Context) platform.Context {
	c := &exPlatformContext{
		intrCh: make(chan struct{}, 1),
	}
	p.mu.Lock()
	p.contexts = append(p.contexts, c)
	p.mu.Unlock()
	return c
}

// NewAddressSpace implements platform.Platform.NewAddressSpace.
func (*exPlatform) NewAddressSpace(platform.AddressSpaceOptions) (platform.AddressSpace, error) {
	return exAddressSpace{}, nil
}

type exPlatformContext struct {
	platform.NoCPUNumbers
	intrCh chan struct{}
}

func (*exPlatformContext) Release()                     {}
func (*exPlatformContext) FullStateChanged()            {}
func (*exPlatformContext) Preempt()                     {}
func (*exPlatformContext) PrepareSleep()                {}
func (*exPlatformContext) PrepareUninterruptibleSleep() {}
func (*exPlatformContext) PrepareStop()                 {}
func (*exPlatformContext) PrepareExecve()               {}
func (*exPlatformContext) PrepareExit()                 {}
func (*exPlatformContext) PullFullState(platform.AddressSpace, *arch.Context64) error {
	return nil
}

// Interrupt implements platform.Context.Interrupt.
func (c *exPlatformContext) Interrupt() {
	select {
	case c.intrCh <- struct{}{}:
	default:
	}
}

// Switch implements platform.Context.Switch. It sleeps until an interrupt.
func (c *exPlatformContext) Switch(_ context.Context, _ platform.MemoryManager, _ *arch.Context64, _ int32) (*linux.SignalInfo, hostarch.AccessType, error) {
	<-c.intrCh
	return nil, hostarch.NoAccess, platform.ErrContextInterrupt
}

type exAddressSpace struct {
	platform.NoAddressSpaceIO
}

func (exAddressSpace) Release()                    {}
func (exAddressSpace) PreFork()                    {}
func (exAddressSpace) PostFork()                   {}
func (exAddressSpace) Unmap(hostarch.Addr, uint64) {}
func (exAddressSpace) PrepareForPtrace(context.Context, platform.MemoryManager) error {
	return nil
}
func (exAddressSpace) UserModifiedGS(context.Context, platform.MemoryManager) error { return nil }
func (exAddressSpace) MapFile(hostarch.Addr, memmap.File, memmap.FileRange, hostarch.AccessType, bool) error {
	return nil
}

// exMinimalELF64 returns a static ELF header that the loader accepts as /init.
func exMinimalELF64() []byte {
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

// exFixture is a kernel with a tmpfs root and one worker process. Tests run
// the calls that need a task on the worker.
type exFixture struct {
	k      *kernel.Kernel
	plat   *exPlatform
	mf     *pgalloc.MemoryFile
	sctx   context.Context
	creds  *auth.Credentials
	vfsObj *vfs.VirtualFilesystem
	mntns  *vfs.MountNamespace
	root   vfs.VirtualDentry
	w      *exWorker
}

// exWorker is one process of the fixture.
type exWorker struct {
	f    *exFixture
	task *kernel.Task
	pctx *exPlatformContext
}

// run runs fn on the task goroutine of the worker and waits for it.
func (w *exWorker) run(fn func(*kernel.Task)) {
	done := make(chan struct{})
	w.task.RegisterWork(exWorkerTask(func(task *kernel.Task) {
		fn(task)
		close(done)
	}))
	w.pctx.Interrupt()
	<-done
}

// newExFixture returns a started kernel with one worker. The cleanup releases
// the mounts and the file descriptions of the test first, then it stops the kernel.
func newExFixture(t *testing.T) *exFixture {
	t.Helper()
	exEnsureEnv()

	fd, err := memutil.CreateMemFD("ext4ro-test", 0)
	if err != nil {
		t.Fatalf("CreateMemFD: %v", err)
	}
	mf, err := pgalloc.NewMemoryFile(os.NewFile(uintptr(fd), "ext4ro-test"), pgalloc.MemoryFileOpts{
		Accounting: usage.NewMemoryLocked(),
	})
	if err != nil {
		t.Fatalf("NewMemoryFile: %v", err)
	}
	t.Cleanup(mf.Destroy)

	plat := &exPlatform{}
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
	if _, err := initFD.Write(sctx, usermem.BytesIOSequence(exMinimalELF64()), vfs.WriteOptions{}); err != nil {
		initFD.DecRef(sctx)
		t.Fatalf("Write(/init): %v", err)
	}
	initFD.DecRef(sctx)

	f := &exFixture{
		k:      k,
		plat:   plat,
		mf:     mf,
		sctx:   sctx,
		creds:  creds,
		vfsObj: vfsObj,
		mntns:  mntns,
		root:   root,
	}
	f.w = f.createWorker(t)
	if err := k.Start(); err != nil {
		t.Fatalf("Kernel.Start: %v", err)
	}
	t.Cleanup(func() {
		k.Kill(linux.WaitStatusExit(0))
		k.WaitExited()
	})
	return f
}

// createWorker creates a process with the root credentials. It must run before
// the kernel starts.
func (f *exFixture) createWorker(t *testing.T) *exWorker {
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
		Credentials:          f.creds,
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
	return &exWorker{f: f, task: tg.Leader(), pctx: pctx}
}

// exMount is one mounted image of a test.
type exMount struct {
	f    *exFixture
	mnt  *vfs.Mount
	root vfs.VirtualDentry
}

// mount mounts the image of b with NewFilesystem. The test cleanup drops the
// mount, which releases b.
func (f *exFixture) mount(t *testing.T, b Backing) *exMount {
	t.Helper()
	fs, root, err := NewFilesystem(f.sctx, f.vfsObj, f.creds, exFsType{}, b)
	if err != nil {
		t.Fatalf("NewFilesystem: %v", err)
	}
	return f.attach(t, fs, root)
}

// mountLimits mounts the image of b with the tree limits lim. The test cleanup
// drops the mount, which releases b.
func (f *exFixture) mountLimits(t *testing.T, b Backing, lim treeLimits) *exMount {
	t.Helper()
	fs, root, err := newFilesystem(f.sctx, f.vfsObj, exFsType{}, b, lim)
	if err != nil {
		t.Fatalf("newFilesystem: %v", err)
	}
	return f.attach(t, fs, root)
}

// attach makes a disconnected mount of fs and root, and it drops the references
// of the caller.
func (f *exFixture) attach(t *testing.T, fs *vfs.Filesystem, root *vfs.Dentry) *exMount {
	t.Helper()
	mnt := f.vfsObj.NewDisconnectedMount(fs, root, &vfs.MountOptions{})
	vd := vfs.MakeVirtualDentry(mnt, root)
	fs.DecRef(f.sctx)
	root.DecRef(f.sctx)
	t.Cleanup(func() { mnt.DecRef(f.sctx) })
	return &exMount{f: f, mnt: mnt, root: vd}
}

// pop returns the path operation of path in the mount.
func (m *exMount) pop(path string) *vfs.PathOperation {
	return &vfs.PathOperation{Root: m.root, Start: m.root, Path: fspath.Parse(path)}
}

// open opens path of the mount with flags for the root credentials.
func (m *exMount) open(path string, flags uint32) (*vfs.FileDescription, error) {
	return m.f.vfsObj.OpenAt(m.f.sctx, m.f.creds, m.pop(path), &vfs.OpenOptions{Flags: flags})
}

// exFsType is the file system type of the test mounts. The tests mount without a
// name, so the type does not create a file system.
type exFsType struct{}

// Name implements vfs.FilesystemType.Name.
func (exFsType) Name() string { return "ext4ro-test" }

// Release implements vfs.FilesystemType.Release.
func (exFsType) Release(context.Context) {}

// GetFilesystem implements vfs.FilesystemType.GetFilesystem. The tests do not
// mount the type by name.
func (exFsType) GetFilesystem(context.Context, *vfs.VirtualFilesystem, *auth.Credentials, string, vfs.GetFilesystemOptions) (*vfs.Filesystem, *vfs.Dentry, error) {
	return nil, nil, linuxerr.ENODEV
}

// exBacking is a Backing over a byte slice. It counts the bytes that the image
// reads. It can fail one read on request, and it counts the releases.
type exBacking struct {
	data     []byte
	bytes    atomic.Int64
	releases atomic.Int64
	failNext atomic.Bool
	// failWith is the error of the failed read. Nil means errExBackingFail.
	failWith error
}

// errExBackingFail is the error of a read that the test fails on request.
var errExBackingFail = linuxerr.EIO

// ReadAt implements image.Source.ReadAt.
func (b *exBacking) ReadAt(p []byte, off int64) (int, error) {
	if b.failNext.CompareAndSwap(true, false) {
		if b.failWith != nil {
			return 0, b.failWith
		}
		return 0, errExBackingFail
	}
	if off < 0 || off >= int64(len(b.data)) {
		return 0, io.EOF
	}
	n := copy(p, b.data[off:])
	b.bytes.Add(int64(n))
	if n < len(p) {
		return n, io.EOF
	}
	return n, nil
}

// Size implements Backing.Size.
func (b *exBacking) Size() int64 {
	return int64(len(b.data))
}

// Release implements Backing.Release.
func (b *exBacking) Release(context.Context) {
	b.releases.Add(1)
}

// exImages caches the decompressed test images. The tests never write to them.
var exImages sync.Map

// exLoadImage returns the decompressed image name of the image package.
func exLoadImage(t *testing.T, name string) []byte {
	t.Helper()
	if v, ok := exImages.Load(name); ok {
		return v.([]byte)
	}
	f, err := os.Open(filepath.Join(exImageDir, name+".img.gz"))
	if err != nil {
		t.Fatalf("open image %s: %v", name, err)
	}
	defer f.Close()
	zr, err := gzip.NewReader(f)
	if err != nil {
		t.Fatalf("gzip image %s: %v", name, err)
	}
	data, err := io.ReadAll(zr)
	if err != nil {
		t.Fatalf("read image %s: %v", name, err)
	}
	exImages.Store(name, data)
	return data
}

// exListEntry is one row of the listing of an image.
type exListEntry struct {
	typ    string
	perm   uint16
	uid    uint32
	gid    uint32
	size   uint64
	links  uint32
	sum    string
	target string
}

// exLoadListing parses the listing of image name. The listing has one line for
// each path. Its fields are the path, the type, the mode in octal, the owner,
// the group, the size, the link count, the SHA-256 or "-", and the target of a
// symbolic link.
func exLoadListing(t *testing.T, name string) map[string]exListEntry {
	t.Helper()
	f, err := os.Open(filepath.Join(exImageDir, name+".list.gz"))
	if err != nil {
		t.Fatalf("open listing %s: %v", name, err)
	}
	defer f.Close()
	zr, err := gzip.NewReader(f)
	if err != nil {
		t.Fatalf("gzip listing %s: %v", name, err)
	}
	raw, err := io.ReadAll(zr)
	if err != nil {
		t.Fatalf("read listing %s: %v", name, err)
	}
	out := make(map[string]exListEntry)
	for line := range strings.SplitSeq(strings.TrimSuffix(string(raw), "\n"), "\n") {
		fields := strings.Split(line, "\t")
		if len(fields) < 8 {
			t.Fatalf("listing %s: short line %q", name, line)
		}
		perm, err := strconv.ParseUint(fields[2], 8, 16)
		if err != nil {
			t.Fatalf("listing %s: mode of %s: %v", name, fields[0], err)
		}
		uid, _ := strconv.ParseUint(fields[3], 10, 32)
		gid, _ := strconv.ParseUint(fields[4], 10, 32)
		size, _ := strconv.ParseUint(fields[5], 10, 64)
		links, _ := strconv.ParseUint(fields[6], 10, 32)
		e := exListEntry{
			typ:   fields[1],
			perm:  uint16(perm),
			uid:   uint32(uid),
			gid:   uint32(gid),
			size:  size,
			links: uint32(links),
		}
		switch e.typ {
		case "regular":
			e.sum = fields[7]
		case "symlink":
			e.target = fields[7]
		}
		out[fields[0]] = e
	}
	return out
}

// exWalked is one path of a mounted tree, as the VFS reports it.
type exWalked struct {
	typ    string
	ino    uint64
	perm   uint16
	uid    uint32
	gid    uint32
	size   uint64
	links  uint32
	sum    string
	target string
}

// exTypeName returns the listing name of a file type.
func exTypeName(mode uint16) string {
	switch linux.FileMode(mode).FileType() {
	case linux.ModeDirectory:
		return "directory"
	case linux.ModeRegular:
		return "regular"
	case linux.ModeSymlink:
		return "symlink"
	case linux.ModeNamedPipe:
		return "fifo"
	case linux.ModeCharacterDevice:
		return "chardev"
	case linux.ModeBlockDevice:
		return "blockdev"
	case linux.ModeSocket:
		return "socket"
	}
	return "unknown"
}

// exWalkTree walks the mount from its root through the VFS. It reads each
// regular file and each symbolic link. It returns the paths with their metadata.
func (m *exMount) walkTree(t *testing.T) map[string]exWalked {
	t.Helper()
	out := make(map[string]exWalked)
	m.walkDir(t, "/", out)
	return out
}

// walkDir adds the entries of the directory dir to out, and it recurses into
// the subdirectories.
func (m *exMount) walkDir(t *testing.T, dir string, out map[string]exWalked) {
	t.Helper()
	fd, err := m.open(dir, linux.O_RDONLY|linux.O_DIRECTORY)
	if err != nil {
		t.Fatalf("open directory %s: %v", dir, err)
	}
	var names []string
	err = fd.IterDirents(m.f.sctx, vfs.IterDirentsCallbackFunc(func(d vfs.Dirent) error {
		if d.Name != "." && d.Name != ".." {
			names = append(names, d.Name)
		}
		return nil
	}))
	fd.DecRef(m.f.sctx)
	if err != nil {
		t.Fatalf("IterDirents %s: %v", dir, err)
	}
	for _, name := range names {
		path := filepath.ToSlash(filepath.Join(dir, name))
		st, err := m.f.vfsObj.StatAt(m.f.sctx, m.f.creds, m.pop(path), &vfs.StatOptions{Mask: linux.STATX_BASIC_STATS})
		if err != nil {
			t.Fatalf("stat %s: %v", path, err)
		}
		w := exWalked{
			typ:   exTypeName(st.Mode),
			ino:   st.Ino,
			perm:  st.Mode & 0o7777,
			uid:   st.UID,
			gid:   st.GID,
			size:  st.Size,
			links: st.Nlink,
		}
		switch w.typ {
		case "directory":
			m.walkDir(t, path, out)
		case "regular":
			w.sum = m.sha(t, path)
		case "symlink":
			target, err := m.f.vfsObj.ReadlinkAt(m.f.sctx, m.f.creds, m.pop(path))
			if err != nil {
				t.Fatalf("readlink %s: %v", path, err)
			}
			w.target = target
		}
		out[path] = w
	}
}

// sha returns the SHA-256 of the content of path, read through the VFS.
func (m *exMount) sha(t *testing.T, path string) string {
	t.Helper()
	fd, err := m.open(path, linux.O_RDONLY)
	if err != nil {
		t.Fatalf("open %s: %v", path, err)
	}
	defer fd.DecRef(m.f.sctx)
	h := sha256.New()
	buf := make([]byte, 4096)
	var off int64
	for {
		n, err := fd.PRead(m.f.sctx, usermem.BytesIOSequence(buf), off, vfs.ReadOptions{})
		h.Write(buf[:n])
		off += n
		if err == io.EOF || n == 0 {
			break
		}
		if err != nil {
			t.Fatalf("read %s: %v", path, err)
		}
	}
	return hex.EncodeToString(h.Sum(nil))
}

// mmapFile maps length bytes of fd the way the mmap system call does. It runs
// on the task of the worker, and it returns the address and the error of the mapping.
func (w *exWorker) mmapFile(fd *vfs.FileDescription, length uint64, perms hostarch.AccessType, private bool) (hostarch.Addr, error) {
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

// put writes b to the guest memory of the worker at addr.
func (w *exWorker) put(t *testing.T, addr hostarch.Addr, b []byte) {
	t.Helper()
	var err error
	w.run(func(task *kernel.Task) {
		_, err = task.CopyOutBytes(addr, b)
	})
	if err != nil {
		t.Fatalf("write %d bytes at %#x: %v", len(b), addr, err)
	}
}

// get reads n bytes of the guest memory of the worker at addr.
func (w *exWorker) get(t *testing.T, addr hostarch.Addr, n int) []byte {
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

// mmapFileAt maps length bytes of fd from offset the way the mmap system call does.
// It runs on the task of the worker, and it returns the address and the error of the mapping.
func (w *exWorker) mmapFileAt(fd *vfs.FileDescription, offset, length uint64, perms hostarch.AccessType, private bool) (hostarch.Addr, error) {
	var addr hostarch.Addr
	var err error
	w.run(func(task *kernel.Task) {
		opts := memmap.MMapOpts{
			Length:   length,
			Offset:   offset,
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
