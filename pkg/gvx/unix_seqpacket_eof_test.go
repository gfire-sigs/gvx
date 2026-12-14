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
	"math"
	"os"
	"runtime"
	"sync"
	"testing"
	"time"

	"z.gfire.dev/gvx/pkg/abi/linux"
	gvcontext "z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/cpuid"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/fspath"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/marshal/primitive"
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
	_ "z.gfire.dev/gvx/pkg/sentry/socket/unix"
	sentrylinux "z.gfire.dev/gvx/pkg/sentry/syscalls/linux"
	sentrytime "z.gfire.dev/gvx/pkg/sentry/time"
	"z.gfire.dev/gvx/pkg/sentry/usage"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
	"z.gfire.dev/gvx/pkg/usermem"
)

type unixSyscallWorkFunc func(*kernel.Task)

func (f unixSyscallWorkFunc) TaskWork(t *kernel.Task) { f(t) }

type unixTestPlatform struct {
	platform.NoCPUPreemptionDetection
	platform.NoCPUNumbers
	mu       sync.Mutex
	contexts []*unixTestPlatformContext
}

func (*unixTestPlatform) SupportsAddressSpaceIO() bool  { return false }
func (*unixTestPlatform) HaveGlobalMemoryBarrier() bool { return false }
func (*unixTestPlatform) GlobalMemoryBarrier() error    { return nil }
func (*unixTestPlatform) MinUserAddress() hostarch.Addr { return hostarch.Addr(hostarch.PageSize) }
func (*unixTestPlatform) MaxUserAddress() hostarch.Addr { return 0x0000_7fff_ffff_f000 }
func (*unixTestPlatform) MapUnit() uint64               { return 0 }
func (*unixTestPlatform) ConcurrencyCount() int         { return math.MaxInt }
func (*unixTestPlatform) SeccompInfo() platform.SeccompInfo {
	return platform.StaticSeccompInfo{PlatformName: "test"}
}
func (p *unixTestPlatform) NewContext(gvcontext.Context) platform.Context {
	c := &unixTestPlatformContext{intrCh: make(chan struct{}, 1)}
	p.mu.Lock()
	p.contexts = append(p.contexts, c)
	p.mu.Unlock()
	return c
}
func (*unixTestPlatform) NewAddressSpace(platform.AddressSpaceOptions) (platform.AddressSpace, error) {
	return unixTestAddressSpace{}, nil
}

type unixTestPlatformContext struct {
	platform.NoCPUNumbers
	intrCh chan struct{}
}

func (*unixTestPlatformContext) Release()                     {}
func (*unixTestPlatformContext) FullStateChanged()            {}
func (*unixTestPlatformContext) Preempt()                     {}
func (*unixTestPlatformContext) PrepareSleep()                {}
func (*unixTestPlatformContext) PrepareUninterruptibleSleep() {}
func (*unixTestPlatformContext) PrepareStop()                 {}
func (*unixTestPlatformContext) PrepareExecve()               {}
func (*unixTestPlatformContext) PrepareExit()                 {}
func (*unixTestPlatformContext) PullFullState(platform.AddressSpace, *arch.Context64) error {
	return nil
}
func (c *unixTestPlatformContext) Interrupt() {
	select {
	case c.intrCh <- struct{}{}:
	default:
	}
}
func (c *unixTestPlatformContext) Switch(_ gvcontext.Context, _ platform.MemoryManager, _ *arch.Context64, _ int32) (*linux.SignalInfo, hostarch.AccessType, error) {
	<-c.intrCh
	return nil, hostarch.NoAccess, platform.ErrContextInterrupt
}

type unixTestAddressSpace struct{ platform.NoAddressSpaceIO }

func (unixTestAddressSpace) Release()                    {}
func (unixTestAddressSpace) PreFork()                    {}
func (unixTestAddressSpace) PostFork()                   {}
func (unixTestAddressSpace) Unmap(hostarch.Addr, uint64) {}
func (unixTestAddressSpace) PrepareForPtrace(gvcontext.Context, platform.MemoryManager) error {
	return nil
}
func (unixTestAddressSpace) UserModifiedGS(gvcontext.Context, platform.MemoryManager) error {
	return nil
}
func (unixTestAddressSpace) MapFile(hostarch.Addr, memmap.File, memmap.FileRange, hostarch.AccessType, bool) error {
	return nil
}

func minimalUnixTestELF64(t *testing.T) []byte {
	t.Helper()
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
	if err := binary.Write(&buf, binary.LittleEndian, &hdr); err != nil {
		t.Fatalf("binary.Write(ELF header): %v", err)
	}
	if err := binary.Write(&buf, binary.LittleEndian, &phdr); err != nil {
		t.Fatalf("binary.Write(ELF phdr): %v", err)
	}
	return buf.Bytes()
}

type unixTaskWorker struct {
	task    *kernel.Task
	pctx    *unixTestPlatformContext
	scratch hostarch.Addr
	table   *kernel.SyscallTable
	recvNo  uintptr
	recvmNo uintptr
}

func (w *unixTaskWorker) run(fn func(*kernel.Task)) {
	done := make(chan struct{})
	w.task.RegisterWork(unixSyscallWorkFunc(func(task *kernel.Task) {
		fn(task)
		close(done)
	}))
	w.pctx.Interrupt()
	<-done
}

func waitTaskBlocked(t *testing.T, task *kernel.Task) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if task.TaskGoroutineState() == kernel.TaskGoroutineBlockedInterruptible {
			return
		}
		runtime.Gosched()
	}
	t.Fatalf("task did not enter BlockedInterruptible state (got %v)", task.TaskGoroutineState())
}

type unixSyscallFixture struct {
	k     *kernel.Kernel
	sctx  gvcontext.Context
	creds *auth.Credentials
	w1    *unixTaskWorker
	w2    *unixTaskWorker
}

func newUnixSyscallFixture(t *testing.T) *unixSyscallFixture {
	t.Helper()
	cpuid.Initialize()

	fd, err := memutil.CreateMemFD("gvx-unix-seqpacket-test", 0)
	if err != nil {
		t.Fatalf("CreateMemFD: %v", err)
	}
	memFile := os.NewFile(uintptr(fd), "gvx-unix-seqpacket-test")
	mf, err := pgalloc.NewMemoryFile(memFile, pgalloc.MemoryFileOpts{
		Accounting: usage.NewMemoryLocked(),
	})
	if err != nil {
		_ = memFile.Close()
		t.Fatalf("NewMemoryFile: %v", err)
	}
	t.Cleanup(mf.Destroy)

	plat := &unixTestPlatform{}
	k := &kernel.Kernel{Platform: plat}
	k.SetMemoryFile(mf)

	vdso, err := loader.PrepareVDSO(mf)
	if err != nil {
		t.Fatalf("PrepareVDSO: %v", err)
	}
	tk := kernel.NewTimekeeper()
	vdsoParams := kernel.NewVDSOParamPage(mf, vdso.ParamsFileRange())
	tk.SetClocks(sentrytime.NewCalibratedClocks(false), vdsoParams)
	t.Cleanup(tk.Destroy)

	userNS := auth.NewRootUserNamespace()
	creds := auth.NewRootCredentials(userNS)
	if err := k.Init(kernel.InitKernelArgs{
		FeatureSet:           cpuid.HostFeatureSet(),
		Timekeeper:           tk,
		RootUserNamespace:    userNS,
		RootNetworkNamespace: inet.NewRootNamespace(nil, nil, userNS),
		ApplicationCores:     2,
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
	root := mntns.Root(sctx)

	initPop := &vfs.PathOperation{Root: root, Start: root, Path: fspath.Parse("/init")}
	initFD, err := vfsObj.OpenAt(sctx, creds, initPop, &vfs.OpenOptions{Flags: linux.O_CREAT | linux.O_WRONLY, Mode: 0o755})
	if err != nil {
		root.DecRef(sctx)
		mntns.DecRef(sctx)
		t.Fatalf("OpenAt(/init): %v", err)
	}
	if _, err := initFD.Write(sctx, usermem.BytesIOSequence(minimalUnixTestELF64(t)), vfs.WriteOptions{}); err != nil {
		initFD.DecRef(sctx)
		root.DecRef(sctx)
		mntns.DecRef(sctx)
		t.Fatalf("Write(/init): %v", err)
	}
	initFD.DecRef(sctx)

	wantTable := sentrylinux.ARM64
	recvNo := uintptr(212)
	recvmNo := uintptr(243)
	if arch.Host == arch.AMD64 {
		wantTable = sentrylinux.AMD64
		recvNo = 47
		recvmNo = 299
	}

	makeWorker := func(workerCreds *auth.Credentials) *unixTaskWorker {
		t.Helper()
		ls, err := limits.NewLinuxLimitSet()
		if err != nil {
			t.Fatalf("NewLinuxLimitSet: %v", err)
		}
		ls.SetUnchecked(limits.AS, limits.Limit{Cur: limits.Infinity, Max: limits.Infinity})
		fdt := k.NewFDTable()
		mntns.IncRef()
		tg, _, err := k.CreateProcess(kernel.CreateProcessArgs{
			Filename:             "/init",
			Argv:                 []string{"/init"},
			WorkingDirectory:     "/",
			Credentials:          workerCreds,
			FDTable:              fdt,
			MountNamespace:       mntns,
			Limits:               ls,
			MaxSymlinkTraversals: linux.MaxSymlinkTraversals,
			UTSNamespace:         k.RootUTSNamespace(),
			IPCNamespace:         k.RootIPCNamespace(),
			PIDNamespace:         k.RootPIDNamespace(),
			Origin:               kernel.OriginExec,
		})
		fdt.DecRef(sctx)
		if err != nil {
			t.Fatalf("CreateProcess: %v", err)
		}
		plat.mu.Lock()
		pctx := plat.contexts[len(plat.contexts)-1]
		plat.mu.Unlock()
		leader := tg.Leader()
		if leader.SyscallTable() != wantTable {
			t.Fatalf("task SyscallTable = %v, want %v", leader.SyscallTable(), wantTable)
		}
		return &unixTaskWorker{
			task:    leader,
			pctx:    pctx,
			table:   leader.SyscallTable(),
			recvNo:  recvNo,
			recvmNo: recvmNo,
		}
	}

	peerCreds := auth.NewUserCredentials(1000, 2000, nil, nil, userNS)
	w1 := makeWorker(creds)
	w2 := makeWorker(peerCreds)

	if err := k.Start(); err != nil {
		root.DecRef(sctx)
		mntns.DecRef(sctx)
		t.Fatalf("Kernel.Start: %v", err)
	}
	t.Cleanup(func() {
		k.Kill(linux.WaitStatusExit(0))
		k.WaitExited()
		root.DecRef(sctx)
		mntns.DecRef(sctx)
		vfsObj.Release(sctx)
		k.RootNetworkNamespace().DecRef(sctx)
	})

	for _, w := range []*unixTaskWorker{w1, w2} {
		var mapErr error
		w.run(func(task *kernel.Task) {
			addr, err := task.MemoryManager().MMap(task, memmap.MMapOpts{
				Length:   4 * uint64(hostarch.PageSize),
				Private:  true,
				Perms:    hostarch.ReadWrite,
				MaxPerms: hostarch.AnyAccess,
			})
			if err != nil {
				mapErr = err
				return
			}
			w.scratch = addr
			task.Arch().SetStack(uintptr(addr + 4*hostarch.Addr(hostarch.PageSize)))
		})
		if mapErr != nil {
			t.Fatalf("MMap worker scratch: %v", mapErr)
		}
	}

	return &unixSyscallFixture{k: k, sctx: sctx, creds: creds, w1: w1, w2: w2}
}

type recvMsgResult struct {
	n       int
	payload []byte
	ctrl    []byte
	ctrlLen uint64
	name    []byte
	nameLen uint32
	flags   int32
	err     error
}

type cmsgParsed struct {
	level uint32
	typ   uint32
	data  []byte
}

func parseCmsgs(raw []byte) []cmsgParsed {
	hdrLen := linux.SizeOfControlMessageHeader
	var out []cmsgParsed
	off := 0
	for off+hdrLen <= len(raw) {
		cmsgLen := int(binary.LittleEndian.Uint64(raw[off : off+8]))
		level := binary.LittleEndian.Uint32(raw[off+8 : off+12])
		typ := binary.LittleEndian.Uint32(raw[off+12 : off+16])
		if cmsgLen < hdrLen || off+cmsgLen > len(raw) {
			break
		}
		out = append(out, cmsgParsed{
			level: level,
			typ:   typ,
			data:  append([]byte(nil), raw[off+hdrLen:off+cmsgLen]...),
		})
		step := (cmsgLen + 7) &^ 7
		if step == 0 {
			break
		}
		off += step
	}
	return out
}

func socketPairInTask(t *testing.T, w *unixTaskWorker, stype int32) (int32, int32) {
	t.Helper()
	var fds [2]int32
	var serr error
	w.run(func(task *kernel.Task) {
		svAddr := w.scratch
		_, _, serr = sentrylinux.SocketPair(task, 0, arch.SyscallArguments{
			{Value: linux.AF_UNIX},
			{Value: uintptr(stype)},
			{Value: 0},
			{Value: uintptr(svAddr)},
		})
		if serr == nil {
			var buf [8]byte
			_, serr = task.CopyInBytes(svAddr, buf[:])
			fds[0] = int32(binary.LittleEndian.Uint32(buf[0:4]))
			fds[1] = int32(binary.LittleEndian.Uint32(buf[4:8]))
		}
	})
	if serr != nil {
		t.Fatalf("SocketPair(%d): %v", stype, serr)
	}
	return fds[0], fds[1]
}

func socketInTask(t *testing.T, w *unixTaskWorker, stype int32) int32 {
	t.Helper()
	var fd uintptr
	var serr error
	w.run(func(task *kernel.Task) {
		fd, _, serr = sentrylinux.Socket(task, 0, arch.SyscallArguments{
			{Value: linux.AF_UNIX},
			{Value: uintptr(stype)},
			{Value: 0},
		})
	})
	if serr != nil {
		t.Fatalf("Socket(%d): %v", stype, serr)
	}
	return int32(fd)
}

func bindAbstractInTask(t *testing.T, w *unixTaskWorker, fd int32, name string) []byte {
	t.Helper()
	addrBytes := make([]byte, 2+1+len(name))
	binary.LittleEndian.PutUint16(addrBytes[0:2], linux.AF_UNIX)
	addrBytes[2] = 0
	copy(addrBytes[3:], name)

	var serr error
	w.run(func(task *kernel.Task) {
		addr := w.scratch + 0x800
		if _, serr = task.CopyOutBytes(addr, addrBytes); serr != nil {
			return
		}
		_, _, serr = sentrylinux.Bind(task, 0, arch.SyscallArguments{
			{Value: uintptr(fd)},
			{Value: uintptr(addr)},
			{Value: uintptr(len(addrBytes))},
		})
	})
	if serr != nil {
		t.Fatalf("Bind(%q): %v", name, serr)
	}
	return addrBytes
}

func connectAbstractInTask(t *testing.T, w *unixTaskWorker, fd int32, addrBytes []byte) {
	t.Helper()
	var serr error
	w.run(func(task *kernel.Task) {
		addr := w.scratch + 0x800
		if _, serr = task.CopyOutBytes(addr, addrBytes); serr != nil {
			return
		}
		_, _, serr = sentrylinux.Connect(task, 0, arch.SyscallArguments{
			{Value: uintptr(fd)},
			{Value: uintptr(addr)},
			{Value: uintptr(len(addrBytes))},
		})
	})
	if serr != nil {
		t.Fatalf("Connect: %v", serr)
	}
}

func setPassCredInTask(t *testing.T, w *unixTaskWorker, fd int32, on bool) {
	t.Helper()
	var serr error
	w.run(func(task *kernel.Task) {
		optAddr := w.scratch
		val := int32(0)
		if on {
			val = 1
		}
		if _, serr = primitive.CopyInt32Out(task, optAddr, val); serr != nil {
			return
		}
		_, _, serr = sentrylinux.SetSockOpt(task, 0, arch.SyscallArguments{
			{Value: uintptr(fd)},
			{Value: linux.SOL_SOCKET},
			{Value: linux.SO_PASSCRED},
			{Value: uintptr(optAddr)},
			{Value: 4},
		})
	})
	if serr != nil {
		t.Fatalf("SetSockOpt(SO_PASSCRED): %v", serr)
	}
}

func getFDFlagsInTask(t *testing.T, w *unixTaskWorker, fd int32) int32 {
	t.Helper()
	var flags uintptr
	var serr error
	w.run(func(task *kernel.Task) {
		flags, _, serr = sentrylinux.Fcntl(task, 0, arch.SyscallArguments{
			{Value: uintptr(fd)},
			{Value: linux.F_GETFD},
		})
	})
	if serr != nil {
		t.Fatalf("Fcntl(F_GETFD, %d): %v", fd, serr)
	}
	return int32(flags)
}

func sendMsgInTask(t *testing.T, w *unixTaskWorker, fd int32, payload []byte, rightsFDs ...int32) {
	t.Helper()
	var serr error
	w.run(func(task *kernel.Task) {
		base := w.scratch + 0x1000
		dataAddr := base
		iovAddr := base + 0x200
		ctrlAddr := base + 0x300
		msgAddr := base + 0x500

		if len(payload) > 0 {
			if _, serr = task.CopyOutBytes(dataAddr, payload); serr != nil {
				return
			}
		}
		var iov [16]byte
		binary.LittleEndian.PutUint64(iov[0:8], uint64(dataAddr))
		binary.LittleEndian.PutUint64(iov[8:16], uint64(len(payload)))
		if _, serr = task.CopyOutBytes(iovAddr, iov[:]); serr != nil {
			return
		}

		var ctrlLen uint64
		if len(rightsFDs) > 0 {
			hdrLen := linux.SizeOfControlMessageHeader
			rightLen := linux.SizeOfControlMessageRight
			cmsgLen := hdrLen + len(rightsFDs)*rightLen
			padded := (cmsgLen + 7) &^ 7
			cmsg := make([]byte, padded)
			binary.LittleEndian.PutUint64(cmsg[0:8], uint64(cmsgLen))
			binary.LittleEndian.PutUint32(cmsg[8:12], linux.SOL_SOCKET)
			binary.LittleEndian.PutUint32(cmsg[12:16], linux.SCM_RIGHTS)
			for i, rfd := range rightsFDs {
				off := hdrLen + i*rightLen
				binary.LittleEndian.PutUint32(cmsg[off:off+rightLen], uint32(rfd))
			}
			if _, serr = task.CopyOutBytes(ctrlAddr, cmsg); serr != nil {
				return
			}
			ctrlLen = uint64(len(cmsg))
		}

		msg := sentrylinux.MessageHeader64{
			Iov:        uint64(iovAddr),
			IovLen:     1,
			Control:    uint64(ctrlAddr),
			ControlLen: ctrlLen,
		}
		if _, serr = msg.CopyOut(task, msgAddr); serr != nil {
			return
		}
		_, _, serr = sentrylinux.SendMsg(task, 0, arch.SyscallArguments{
			{Value: uintptr(fd)},
			{Value: uintptr(msgAddr)},
			{Value: 0},
		})
	})
	if serr != nil {
		t.Fatalf("SendMsg: %v", serr)
	}
}

func closeFDInTask(t *testing.T, w *unixTaskWorker, fd int32) {
	t.Helper()
	var serr error
	w.run(func(task *kernel.Task) {
		_, _, serr = sentrylinux.Close(task, 0, arch.SyscallArguments{{Value: uintptr(fd)}})
	})
	if serr != nil {
		t.Fatalf("Close(%d): %v", fd, serr)
	}
}

func shutdownFDInTask(t *testing.T, w *unixTaskWorker, fd int32, how int32) {
	t.Helper()
	var serr error
	w.run(func(task *kernel.Task) {
		_, _, serr = sentrylinux.Shutdown(task, 0, arch.SyscallArguments{
			{Value: uintptr(fd)},
			{Value: uintptr(how)},
		})
	})
	if serr != nil {
		t.Fatalf("Shutdown(%d, %d): %v", fd, how, serr)
	}
}

func recvMsgViaTable(t *testing.T, w *unixTaskWorker, fd int32, bufLen int, ctrlLen uint64, nameLen uint32, flags int32, zeroIov bool) recvMsgResult {
	t.Helper()
	var res recvMsgResult
	w.run(func(task *kernel.Task) {
		base := w.scratch + 0x2000
		dataAddr := base
		iovAddr := base + 0x200
		ctrlAddr := base + 0x300
		nameAddr := base + 0x500
		msgAddr := base + 0x600

		var iovLen uint64
		if !zeroIov {
			var iov [16]byte
			binary.LittleEndian.PutUint64(iov[0:8], uint64(dataAddr))
			binary.LittleEndian.PutUint64(iov[8:16], uint64(bufLen))
			if _, err := task.CopyOutBytes(iovAddr, iov[:]); err != nil {
				res.err = err
				return
			}
			iovLen = 1
		}
		if ctrlLen > 0 && ctrlLen <= 256 {
			if _, err := task.CopyOutBytes(ctrlAddr, bytes.Repeat([]byte{0xaa}, int(ctrlLen))); err != nil {
				res.err = err
				return
			}
		}

		msg := sentrylinux.MessageHeader64{
			Name:       uint64(nameAddr),
			NameLen:    nameLen,
			Iov:        uint64(iovAddr),
			IovLen:     iovLen,
			Control:    uint64(ctrlAddr),
			ControlLen: ctrlLen,
			Flags:      0x1234, // pre-seed non-zero flags to verify kernel clears them
		}
		if _, err := msg.CopyOut(task, msgAddr); err != nil {
			res.err = err
			return
		}

		fn := w.table.Lookup(w.recvNo)
		n, _, err := fn(task, w.recvNo, arch.SyscallArguments{
			{Value: uintptr(fd)},
			{Value: uintptr(msgAddr)},
			{Value: uintptr(flags)},
		})
		res.n = int(n)
		res.err = err
		if err != nil {
			return
		}

		var outMsg sentrylinux.MessageHeader64
		if _, err := outMsg.CopyIn(task, msgAddr); err != nil {
			res.err = err
			return
		}
		res.ctrlLen = outMsg.ControlLen
		res.nameLen = outMsg.NameLen
		res.flags = outMsg.Flags
		if res.n > 0 && bufLen > 0 {
			copyN := min(res.n, bufLen)
			res.payload = make([]byte, copyN)
			if _, err := task.CopyInBytes(dataAddr, res.payload); err != nil {
				res.err = err
				return
			}
		}
		if outMsg.ControlLen > 0 {
			res.ctrl = make([]byte, outMsg.ControlLen)
			if _, err := task.CopyInBytes(ctrlAddr, res.ctrl); err != nil {
				res.err = err
				return
			}
		}
		if outMsg.NameLen > 0 && nameLen > 0 {
			copyN := min(outMsg.NameLen, nameLen)
			res.name = make([]byte, copyN)
			if _, err := task.CopyInBytes(nameAddr, res.name); err != nil {
				res.err = err
				return
			}
		}
	})
	return res
}

type recvMMsgSlot struct {
	hdr     sentrylinux.MessageHeader64
	msgLen  uint32
	payload []byte
	ctrl    []byte
}

func recvMMsgViaTable(t *testing.T, w *unixTaskWorker, fd int32, vlen uint32, ctrlLen uint64, flags int32, timeout *linux.Timespec) (int, []recvMMsgSlot, error) {
	t.Helper()
	var count uintptr
	var slots []recvMMsgSlot
	var serr error
	w.run(func(task *kernel.Task) {
		base := w.scratch + 0x2000
		dataBase := base
		iovBase := base + 0x100
		ctrlBase := base + 0x200
		mmsgAddr := base + 0x400
		toAddr := hostarch.Addr(0)

		if timeout != nil {
			toAddr = base + 0x380
			if _, err := timeout.CopyOut(task, toAddr); err != nil {
				serr = err
				return
			}
		}

		hdrSize := uint64((*sentrylinux.MessageHeader64)(nil).SizeBytes())
		elemSize := hdrSize + 8
		for i := uint32(0); i < vlen; i++ {
			dataAddr := dataBase + hostarch.Addr(i*0x40)
			iovAddr := iovBase + hostarch.Addr(i*0x20)
			ctrlAddr := ctrlBase + hostarch.Addr(i*0x80)
			var iov [16]byte
			binary.LittleEndian.PutUint64(iov[0:8], uint64(dataAddr))
			binary.LittleEndian.PutUint64(iov[8:16], 32)
			if _, err := task.CopyOutBytes(iovAddr, iov[:]); err != nil {
				serr = err
				return
			}
			hdr := sentrylinux.MessageHeader64{
				Iov:        uint64(iovAddr),
				IovLen:     1,
				Control:    uint64(ctrlAddr),
				ControlLen: ctrlLen,
				Flags:      0x55,
			}
			if _, err := hdr.CopyOut(task, mmsgAddr+hostarch.Addr(uint64(i)*elemSize)); err != nil {
				serr = err
				return
			}
		}

		fn := w.table.Lookup(w.recvmNo)
		count, _, serr = fn(task, w.recvmNo, arch.SyscallArguments{
			{Value: uintptr(fd)},
			{Value: uintptr(mmsgAddr)},
			{Value: uintptr(vlen)},
			{Value: uintptr(flags)},
			{Value: uintptr(toAddr)},
		})
		if serr != nil {
			return
		}

		slots = make([]recvMMsgSlot, int(count))
		for i := 0; i < int(count); i++ {
			slotAddr := mmsgAddr + hostarch.Addr(uint64(i)*elemSize)
			if _, err := slots[i].hdr.CopyIn(task, slotAddr); err != nil {
				serr = err
				return
			}
			if _, err := primitive.CopyUint32In(task, slotAddr+hostarch.Addr(hdrSize), &slots[i].msgLen); err != nil {
				serr = err
				return
			}
			if slots[i].msgLen > 0 {
				copyN := min(int(slots[i].msgLen), 32)
				slots[i].payload = make([]byte, copyN)
				if _, err := task.CopyInBytes(dataBase+hostarch.Addr(i*0x40), slots[i].payload); err != nil {
					serr = err
					return
				}
			}
			if slots[i].hdr.ControlLen > 0 {
				slots[i].ctrl = make([]byte, slots[i].hdr.ControlLen)
				if _, err := task.CopyInBytes(ctrlBase+hostarch.Addr(i*0x80), slots[i].ctrl); err != nil {
					serr = err
					return
				}
			}
		}
	})
	return int(count), slots, serr
}

func transferFD(t *testing.T, from, to *unixTaskWorker, srcFD int32) int32 {
	t.Helper()
	var file *vfs.FileDescription
	from.run(func(task *kernel.Task) {
		file = task.GetFile(srcFD)
	})
	if file == nil {
		t.Fatalf("transferFD: missing fd %d", srcFD)
	}
	var dstFD int32
	var err error
	to.run(func(task *kernel.Task) {
		defer file.DecRef(task)
		dstFD, err = task.NewFDFrom(0, file, kernel.FDFlags{})
	})
	if err != nil {
		t.Fatalf("NewFDFrom: %v", err)
	}
	return dstFD
}

func TestUnixSeqpacketEOFOmitsSCMCredentialsAndPreservesLinuxSemantics(t *testing.T) {
	f := newUnixSyscallFixture(t)

	// Queued packet followed by peer close delivers peer creds, then clean EOF.
	t.Run("seqpacket-queued-then-eof", func(t *testing.T) {
		rfd, pfd := socketPairInTask(t, f.w1, int32(linux.SOCK_SEQPACKET))
		peerFD := transferFD(t, f.w1, f.w2, pfd)
		closeFDInTask(t, f.w1, pfd)
		defer closeFDInTask(t, f.w1, rfd)

		setPassCredInTask(t, f.w1, rfd, true)
		sendMsgInTask(t, f.w2, peerFD, []byte("hello"))
		closeFDInTask(t, f.w2, peerFD)

		got1 := recvMsgViaTable(t, f.w1, rfd, 32, 64, 110, 0, false)
		if got1.err != nil || string(got1.payload) != "hello" || got1.flags != 0 {
			t.Fatalf("1st recvmsg = %+v, want payload=\"hello\" flags=0", got1)
		}
		cmsgs := parseCmsgs(got1.ctrl)
		if len(cmsgs) != 1 || cmsgs[0].level != linux.SOL_SOCKET || cmsgs[0].typ != linux.SCM_CREDENTIALS || len(cmsgs[0].data) != linux.SizeOfControlMessageCredentials {
			t.Fatalf("1st recvmsg cmsgs = %+v, want 1 SCM_CREDENTIALS", cmsgs)
		}
		gotPID := int32(binary.LittleEndian.Uint32(cmsgs[0].data[0:4]))
		gotUID := binary.LittleEndian.Uint32(cmsgs[0].data[4:8])
		gotGID := binary.LittleEndian.Uint32(cmsgs[0].data[8:12])
		wantPID := int32(f.w2.task.ThreadGroup().ID())
		if gotPID != wantPID || gotUID != 1000 || gotGID != 2000 {
			t.Fatalf("1st recvmsg ucred = (%d, %d, %d), want (%d, 1000, 2000)", gotPID, gotUID, gotGID, wantPID)
		}

		// EOF with 64-byte ctrl buffer, undersized buffers (20, 12), and zero buffer.
		for _, tc := range []struct {
			ctrlLen uint64
			nameLen uint32
			zeroIov bool
		}{
			{64, 110, false},
			{20, 0, false},
			{12, 0, false},
			{0, 0, false},
			{0, 110, false},
			{64, 0, true},
		} {
			eofRes := recvMsgViaTable(t, f.w1, rfd, 32, tc.ctrlLen, tc.nameLen, 0, tc.zeroIov)
			if eofRes.err != nil || eofRes.n != 0 || eofRes.ctrlLen != 0 || eofRes.flags != 0 || eofRes.nameLen != 0 {
				t.Fatalf("EOF recvmsg(ctrl=%d,name=%d,zeroIov=%v) = %+v, want n=0 ctrlLen=0 flags=0 nameLen=0",
					tc.ctrlLen, tc.nameLen, tc.zeroIov, eofRes)
			}
		}
	})

	// Blocking recvmsg on SOCK_SEQPACKET wakes on peer close with clean EOF.
	t.Run("seqpacket-blocking-eof", func(t *testing.T) {
		rfd, pfd := socketPairInTask(t, f.w1, int32(linux.SOCK_SEQPACKET))
		peerFD := transferFD(t, f.w1, f.w2, pfd)
		closeFDInTask(t, f.w1, pfd)
		defer closeFDInTask(t, f.w1, rfd)
		setPassCredInTask(t, f.w1, rfd, true)

		resCh := make(chan recvMsgResult, 1)
		go func() {
			resCh <- recvMsgViaTable(t, f.w1, rfd, 32, 64, 110, 0, false)
		}()
		waitTaskBlocked(t, f.w1.task)
		closeFDInTask(t, f.w2, peerFD)

		var got recvMsgResult
		select {
		case got = <-resCh:
		case <-time.After(5 * time.Second):
			t.Fatal("blocking EOF recvmsg timed out waiting for wakeup")
		}
		if got.err != nil || got.n != 0 || got.ctrlLen != 0 || got.flags != 0 || got.nameLen != 0 {
			t.Fatalf("blocking EOF recvmsg = %+v, want clean EOF", got)
		}
	})

	// Disabling SO_PASSCRED while blocked must not emit spurious MSG_CTRUNC.
	t.Run("seqpacket-passcred-toggled-while-blocked", func(t *testing.T) {
		rfd, pfd := socketPairInTask(t, f.w1, int32(linux.SOCK_SEQPACKET))
		peerFD := transferFD(t, f.w1, f.w2, pfd)
		closeFDInTask(t, f.w1, pfd)
		defer closeFDInTask(t, f.w1, rfd)
		defer closeFDInTask(t, f.w2, peerFD)
		setPassCredInTask(t, f.w1, rfd, true)

		// Also keep an alias FD in w2 so w2 can disable SO_PASSCRED while w1 blocks.
		rfdPeer := transferFD(t, f.w1, f.w2, rfd)
		defer closeFDInTask(t, f.w2, rfdPeer)

		resCh := make(chan recvMsgResult, 1)
		go func() {
			resCh <- recvMsgViaTable(t, f.w1, rfd, 32, 0, 0, 0, false)
		}()
		waitTaskBlocked(t, f.w1.task)
		setPassCredInTask(t, f.w2, rfdPeer, false)
		sendMsgInTask(t, f.w2, peerFD, []byte("hi"))

		var got recvMsgResult
		select {
		case got = <-resCh:
		case <-time.After(5 * time.Second):
			t.Fatal("blocking recvmsg timed out")
		}
		if got.err != nil || string(got.payload) != "hi" || got.flags != 0 {
			t.Fatalf("recvmsg after disabling SO_PASSCRED while blocked = %+v, want payload=\"hi\" flags=0", got)
		}
	})

	// Explicit 0-byte packets sent before and after SO_PASSCRED keep creds.
	t.Run("seqpacket-explicit-zero-byte-packets-keep-creds", func(t *testing.T) {
		rfd, pfd := socketPairInTask(t, f.w1, int32(linux.SOCK_SEQPACKET))
		peerFD := transferFD(t, f.w1, f.w2, pfd)
		closeFDInTask(t, f.w1, pfd)
		defer closeFDInTask(t, f.w1, rfd)
		defer closeFDInTask(t, f.w2, peerFD)

		sendMsgInTask(t, f.w2, peerFD, nil)
		setPassCredInTask(t, f.w1, rfd, true)
		sendMsgInTask(t, f.w2, peerFD, nil)

		gotBefore := recvMsgViaTable(t, f.w1, rfd, 32, 64, 0, 0, false)
		if gotBefore.err != nil || gotBefore.n != 0 || gotBefore.ctrlLen == 0 || gotBefore.flags != 0 {
			t.Fatalf("0-byte packet before SO_PASSCRED = %+v, want n=0 with SCM_CREDENTIALS", gotBefore)
		}
		c1 := parseCmsgs(gotBefore.ctrl)
		if len(c1) != 1 || c1[0].typ != linux.SCM_CREDENTIALS || len(c1[0].data) != linux.SizeOfControlMessageCredentials {
			t.Fatalf("before-SO_PASSCRED cmsgs = %+v, want SCM_CREDENTIALS", c1)
		}
		if pid := int32(binary.LittleEndian.Uint32(c1[0].data[0:4])); pid != 0 {
			t.Fatalf("before-SO_PASSCRED pid = %d, want 0", pid)
		}

		gotAfter := recvMsgViaTable(t, f.w1, rfd, 32, 64, 0, 0, false)
		if gotAfter.err != nil || gotAfter.n != 0 || gotAfter.ctrlLen == 0 || gotAfter.flags != 0 {
			t.Fatalf("0-byte packet after SO_PASSCRED = %+v, want n=0 with SCM_CREDENTIALS", gotAfter)
		}
		c2 := parseCmsgs(gotAfter.ctrl)
		if len(c2) != 1 || c2[0].typ != linux.SCM_CREDENTIALS || len(c2[0].data) != linux.SizeOfControlMessageCredentials {
			t.Fatalf("after-SO_PASSCRED cmsgs = %+v, want SCM_CREDENTIALS", c2)
		}
		wantPID := int32(f.w2.task.ThreadGroup().ID())
		if pid := int32(binary.LittleEndian.Uint32(c2[0].data[0:4])); pid != wantPID {
			t.Fatalf("after-SO_PASSCRED pid = %d, want %d", pid, wantPID)
		}
	})

	// SHUT_WR and SHUT_RD on SOCK_SEQPACKET produce clean EOF.
	t.Run("seqpacket-shutdown-wr-and-rd", func(t *testing.T) {
		r1, p1 := socketPairInTask(t, f.w1, int32(linux.SOCK_SEQPACKET))
		defer closeFDInTask(t, f.w1, r1)
		defer closeFDInTask(t, f.w1, p1)
		setPassCredInTask(t, f.w1, r1, true)
		shutdownFDInTask(t, f.w1, p1, linux.SHUT_WR)
		if got := recvMsgViaTable(t, f.w1, r1, 32, 64, 0, 0, false); got.err != nil || got.n != 0 || got.ctrlLen != 0 || got.flags != 0 {
			t.Fatalf("SHUT_WR EOF = %+v, want clean EOF", got)
		}

		r2, p2 := socketPairInTask(t, f.w1, int32(linux.SOCK_SEQPACKET))
		defer closeFDInTask(t, f.w1, r2)
		defer closeFDInTask(t, f.w1, p2)
		setPassCredInTask(t, f.w1, r2, true)
		shutdownFDInTask(t, f.w1, r2, linux.SHUT_RD)
		if got := recvMsgViaTable(t, f.w1, r2, 32, 64, 0, 0, false); got.err != nil || got.n != 0 || got.ctrlLen != 0 || got.flags != 0 {
			t.Fatalf("SHUT_RD EOF = %+v, want clean EOF", got)
		}
	})

	// MSG_PEEK, MSG_TRUNC, MSG_CMSG_CLOEXEC, and tight controlDataLen boundaries.
	t.Run("seqpacket-peek-trunc-cloexec-and-cmsg-bounds", func(t *testing.T) {
		rfd, pfd := socketPairInTask(t, f.w1, int32(linux.SOCK_SEQPACKET))
		defer closeFDInTask(t, f.w1, rfd)
		defer closeFDInTask(t, f.w1, pfd)
		setPassCredInTask(t, f.w1, rfd, true)

		sendMsgInTask(t, f.w1, pfd, []byte("abcdef"), pfd)

		// MSG_PEEK with MSG_TRUNC preserves packet and returns both cmsgs.
		peek := recvMsgViaTable(t, f.w1, rfd, 3, 64, 0, linux.MSG_PEEK|linux.MSG_TRUNC, false)
		if peek.err != nil || peek.n != 6 || string(peek.payload) != "abc" || peek.flags&linux.MSG_TRUNC == 0 {
			t.Fatalf("MSG_PEEK|MSG_TRUNC = %+v, want n=6 payload=\"abc\" MSG_TRUNC", peek)
		}
		peekCmsgs := parseCmsgs(peek.ctrl)
		if len(peekCmsgs) != 2 || peekCmsgs[0].typ != linux.SCM_CREDENTIALS || peekCmsgs[1].typ != linux.SCM_RIGHTS || len(peekCmsgs[1].data) != linux.SizeOfControlMessageRight {
			t.Fatalf("MSG_PEEK cmsgs = %+v, want [SCM_CREDENTIALS, SCM_RIGHTS]", peekCmsgs)
		}
		peekFD := int32(binary.LittleEndian.Uint32(peekCmsgs[1].data[0:4]))
		if flags := getFDFlagsInTask(t, f.w1, peekFD); flags&linux.FD_CLOEXEC != 0 {
			t.Fatalf("FD without MSG_CMSG_CLOEXEC has FD_CLOEXEC set (%#x)", flags)
		}
		closeFDInTask(t, f.w1, peekFD)

		// Real receive with MSG_CMSG_CLOEXEC sets FD_CLOEXEC on received FD.
		real := recvMsgViaTable(t, f.w1, rfd, 16, 64, 0, linux.MSG_CMSG_CLOEXEC, false)
		if real.err != nil || string(real.payload) != "abcdef" || real.flags != 0 {
			t.Fatalf("real recvmsg = %+v, want payload=\"abcdef\" flags=0", real)
		}
		cmsgs := parseCmsgs(real.ctrl)
		if len(cmsgs) != 2 || cmsgs[0].typ != linux.SCM_CREDENTIALS || cmsgs[1].typ != linux.SCM_RIGHTS || len(cmsgs[1].data) != linux.SizeOfControlMessageRight {
			t.Fatalf("real recvmsg cmsgs = %+v, want [SCM_CREDENTIALS, SCM_RIGHTS]", cmsgs)
		}
		cloexecFD := int32(binary.LittleEndian.Uint32(cmsgs[1].data[0:4]))
		if flags := getFDFlagsInTask(t, f.w1, cloexecFD); flags&linux.FD_CLOEXEC == 0 {
			t.Fatalf("FD with MSG_CMSG_CLOEXEC lacks FD_CLOEXEC (%#x)", flags)
		}
		closeFDInTask(t, f.w1, cloexecFD)

		// Tight 48-byte vs 52-byte vs 0-byte controlLen with SCM_CREDENTIALS + SCM_RIGHTS.
		sendMsgInTask(t, f.w1, pfd, []byte("b48"), pfd)
		b48 := recvMsgViaTable(t, f.w1, rfd, 16, 48, 0, 0, false)
		if b48.err != nil || b48.flags&linux.MSG_CTRUNC == 0 {
			t.Fatalf("48-byte ctrlLen = %+v, want MSG_CTRUNC", b48)
		}
		if cm := parseCmsgs(b48.ctrl); len(cm) != 1 || cm[0].typ != linux.SCM_CREDENTIALS {
			t.Fatalf("48-byte ctrlLen cmsgs = %+v, want only SCM_CREDENTIALS", cm)
		}

		sendMsgInTask(t, f.w1, pfd, []byte("b52"), pfd)
		b52 := recvMsgViaTable(t, f.w1, rfd, 16, 52, 0, linux.MSG_CMSG_CLOEXEC, false)
		if b52.err != nil || b52.flags != 0 {
			t.Fatalf("52-byte ctrlLen = %+v, want flags=0", b52)
		}
		cm52 := parseCmsgs(b52.ctrl)
		if len(cm52) != 2 || cm52[0].typ != linux.SCM_CREDENTIALS || cm52[1].typ != linux.SCM_RIGHTS {
			t.Fatalf("52-byte ctrlLen cmsgs = %+v, want [SCM_CREDENTIALS, SCM_RIGHTS]", cm52)
		}
		closeFDInTask(t, f.w1, int32(binary.LittleEndian.Uint32(cm52[1].data[0:4])))

		sendMsgInTask(t, f.w1, pfd, []byte("b0"), pfd)
		b0 := recvMsgViaTable(t, f.w1, rfd, 16, 0, 0, 0, false)
		if b0.err != nil || b0.flags&linux.MSG_CTRUNC == 0 || b0.ctrlLen != 0 {
			t.Fatalf("0-byte ctrlLen with rights = %+v, want MSG_CTRUNC and ctrlLen=0", b0)
		}
	})

	// Non-blocking MSG_DONTWAIT / SOCK_NONBLOCK and ECONNRESET via syscalls.
	t.Run("seqpacket-dontwait-nonblock-and-econnreset", func(t *testing.T) {
		rfd, pfd := socketPairInTask(t, f.w1, int32(linux.SOCK_SEQPACKET))
		defer closeFDInTask(t, f.w1, rfd)
		if got := recvMsgViaTable(t, f.w1, rfd, 16, 64, 0, linux.MSG_DONTWAIT, false); !linuxerr.Equals(linuxerr.ErrWouldBlock, got.err) {
			t.Fatalf("MSG_DONTWAIT on empty open socket = %v, want ErrWouldBlock", got.err)
		}
		// Queue unread data on pfd, then close pfd so recvmsg returns ECONNRESET.
		sendMsgInTask(t, f.w1, rfd, []byte("unread"))
		closeFDInTask(t, f.w1, pfd)
		if got := recvMsgViaTable(t, f.w1, rfd, 16, 64, 0, linux.MSG_DONTWAIT, false); !linuxerr.Equals(linuxerr.ECONNRESET, got.err) {
			t.Fatalf("recvmsg after peer close with unread data = %v, want ECONNRESET", got.err)
		}

		nbR, nbP := socketPairInTask(t, f.w1, int32(linux.SOCK_SEQPACKET)|linux.SOCK_NONBLOCK)
		defer closeFDInTask(t, f.w1, nbR)
		if got := recvMsgViaTable(t, f.w1, nbR, 16, 64, 0, 0, false); !linuxerr.Equals(linuxerr.ErrWouldBlock, got.err) {
			t.Fatalf("SOCK_NONBLOCK on empty open socket = %v, want ErrWouldBlock", got.err)
		}
		sendMsgInTask(t, f.w1, nbR, []byte("unread2"))
		closeFDInTask(t, f.w1, nbP)
		if _, _, err := recvMMsgViaTable(t, f.w1, nbR, 1, 64, 0, nil); !linuxerr.Equals(linuxerr.ECONNRESET, err) {
			t.Fatalf("recvmmsg after peer close with unread data = %v, want ECONNRESET", err)
		}
	})

	// SO_PASSCRED=0 control test including fast-path ControlLen==0 after disabling SO_PASSCRED.
	t.Run("seqpacket-passcred-off-controls", func(t *testing.T) {
		rfd, pfd := socketPairInTask(t, f.w1, int32(linux.SOCK_SEQPACKET))
		defer closeFDInTask(t, f.w1, rfd)

		// Send one packet while SO_PASSCRED is ON, then turn SO_PASSCRED OFF.
		setPassCredInTask(t, f.w1, rfd, true)
		sendMsgInTask(t, f.w1, pfd, []byte("cred-dropped"))
		setPassCredInTask(t, f.w1, rfd, false)
		sendMsgInTask(t, f.w1, pfd, []byte("plain"))
		sendMsgInTask(t, f.w1, pfd, nil)
		closeFDInTask(t, f.w1, pfd)

		// Fast path (ControlLen==0, NameLen==0) must not emit MSG_CTRUNC when SO_PASSCRED=0.
		if got := recvMsgViaTable(t, f.w1, rfd, 32, 0, 0, 0, false); got.err != nil || string(got.payload) != "cred-dropped" || got.flags != 0 {
			t.Fatalf("fast-path with SO_PASSCRED=0 = %+v, want payload=\"cred-dropped\" flags=0", got)
		}
		if got := recvMsgViaTable(t, f.w1, rfd, 32, 64, 0, 0, false); got.err != nil || string(got.payload) != "plain" || got.ctrlLen != 0 || got.flags != 0 {
			t.Fatalf("plain packet with SO_PASSCRED=0 = %+v, want ctrlLen=0 flags=0", got)
		}
		if got := recvMsgViaTable(t, f.w1, rfd, 32, 64, 0, 0, false); got.err != nil || got.n != 0 || got.ctrlLen != 0 || got.flags != 0 {
			t.Fatalf("0-byte packet with SO_PASSCRED=0 = %+v, want n=0 ctrlLen=0 flags=0", got)
		}
		if got := recvMsgViaTable(t, f.w1, rfd, 32, 64, 0, 0, false); got.err != nil || got.n != 0 || got.ctrlLen != 0 || got.flags != 0 {
			t.Fatalf("EOF with SO_PASSCRED=0 = %+v, want n=0 ctrlLen=0 flags=0", got)
		}
	})

	// recvmmsg: queued packet + EOF, timeout expiration/validation, and SOCK_STREAM delegation.
	t.Run("recvmmsg-queued-eof-timeout-and-stream", func(t *testing.T) {
		rfd, pfd := socketPairInTask(t, f.w1, int32(linux.SOCK_SEQPACKET))
		defer closeFDInTask(t, f.w1, rfd)
		setPassCredInTask(t, f.w1, rfd, true)
		sendMsgInTask(t, f.w1, pfd, []byte("batch"))
		closeFDInTask(t, f.w1, pfd)

		count, slots, err := recvMMsgViaTable(t, f.w1, rfd, 2, 64, 0, nil)
		if err != nil || count != 2 {
			t.Fatalf("recvmmsg = (%d, %v), want (2, nil)", count, err)
		}
		if slots[0].msgLen != 5 || string(slots[0].payload) != "batch" || slots[0].hdr.Flags != 0 {
			t.Fatalf("recvmmsg slot 0 = %+v, want len=5 payload=\"batch\" flags=0", slots[0])
		}
		if cm := parseCmsgs(slots[0].ctrl); len(cm) != 1 || cm[0].typ != linux.SCM_CREDENTIALS {
			t.Fatalf("recvmmsg slot 0 cmsgs = %+v, want SCM_CREDENTIALS", cm)
		}
		if slots[1].msgLen != 0 || slots[1].hdr.ControlLen != 0 || slots[1].hdr.Flags != 0 {
			t.Fatalf("recvmmsg slot 1 (EOF) = %+v, want len=0 ctrlLen=0 flags=0", slots[1])
		}

		// Valid short timeout expires with EAGAIN; invalid timeout returns EINVAL.
		openR, openP := socketPairInTask(t, f.w1, int32(linux.SOCK_SEQPACKET))
		defer closeFDInTask(t, f.w1, openR)
		defer closeFDInTask(t, f.w1, openP)
		if _, _, err := recvMMsgViaTable(t, f.w1, openR, 1, 64, 0, &linux.Timespec{Sec: 0, Nsec: int64(time.Millisecond)}); !linuxerr.Equals(linuxerr.ErrWouldBlock, err) {
			t.Fatalf("recvmmsg valid timeout = %v, want ErrWouldBlock", err)
		}
		if _, _, err := recvMMsgViaTable(t, f.w1, openR, 1, 64, 0, &linux.Timespec{Sec: 0, Nsec: -1}); !linuxerr.Equals(linuxerr.EINVAL, err) {
			t.Fatalf("recvmmsg invalid timeout = %v, want EINVAL", err)
		}

		// SOCK_STREAM EOF through recvmmsg delegates to upstream and keeps SCM_CREDENTIALS.
		sr, sp := socketPairInTask(t, f.w1, int32(linux.SOCK_STREAM))
		defer closeFDInTask(t, f.w1, sr)
		setPassCredInTask(t, f.w1, sr, true)
		closeFDInTask(t, f.w1, sp)
		sCount, sSlots, sErr := recvMMsgViaTable(t, f.w1, sr, 1, 64, 0, nil)
		if sErr != nil || sCount != 1 || sSlots[0].msgLen != 0 {
			t.Fatalf("recvmmsg SOCK_STREAM EOF = (%d, %+v, %v), want 1 EOF slot", sCount, sSlots, sErr)
		}
		if cm := parseCmsgs(sSlots[0].ctrl); len(cm) != 1 || cm[0].typ != linux.SCM_CREDENTIALS {
			t.Fatalf("recvmmsg SOCK_STREAM EOF cmsgs = %+v, want SCM_CREDENTIALS", cm)
		}
	})

	// SOCK_DGRAM with bound abstract sender address: non-EOF fills msg_name, EOF clears msg_namelen.
	t.Run("dgram-bound-sender-vs-eof", func(t *testing.T) {
		srv := socketInTask(t, f.w1, int32(linux.SOCK_DGRAM))
		cli := socketInTask(t, f.w1, int32(linux.SOCK_DGRAM))
		defer closeFDInTask(t, f.w1, srv)
		defer closeFDInTask(t, f.w1, cli)

		srvAddr := bindAbstractInTask(t, f.w1, srv, "dgram-srv-eof-test")
		cliAddr := bindAbstractInTask(t, f.w1, cli, "dgram-cli-eof-test")
		connectAbstractInTask(t, f.w1, cli, srvAddr)
		setPassCredInTask(t, f.w1, srv, true)

		sendMsgInTask(t, f.w1, cli, nil)
		got0 := recvMsgViaTable(t, f.w1, srv, 32, 64, 110, 0, false)
		if got0.err != nil || got0.n != 0 || got0.ctrlLen == 0 || got0.nameLen != uint32(len(cliAddr)) || !bytes.Equal(got0.name, cliAddr) {
			t.Fatalf("SOCK_DGRAM 0-byte datagram = %+v, want SCM_CREDENTIALS and sender %x", got0, cliAddr)
		}

		connectAbstractInTask(t, f.w1, srv, cliAddr)
		shutdownFDInTask(t, f.w1, srv, linux.SHUT_RD)
		gotEOF := recvMsgViaTable(t, f.w1, srv, 32, 64, 110, 0, false)
		if gotEOF.err != nil || gotEOF.n != 0 || gotEOF.ctrlLen != 0 || gotEOF.flags != 0 || gotEOF.nameLen != 0 {
			t.Fatalf("SOCK_DGRAM SHUT_RD EOF = %+v, want clean EOF with nameLen=0", gotEOF)
		}
	})

	// SOCK_STREAM EOF preserves Linux default SCM_CREDENTIALS and MSG_CTRUNC behavior.
	t.Run("stream-eof-keeps-scm-credentials", func(t *testing.T) {
		rfd, pfd := socketPairInTask(t, f.w1, int32(linux.SOCK_STREAM))
		defer closeFDInTask(t, f.w1, rfd)
		setPassCredInTask(t, f.w1, rfd, true)
		closeFDInTask(t, f.w1, pfd)

		gotCred := recvMsgViaTable(t, f.w1, rfd, 32, 64, 0, 0, false)
		if gotCred.err != nil || gotCred.n != 0 || gotCred.ctrlLen == 0 {
			t.Fatalf("SOCK_STREAM EOF = %+v, want default SCM_CREDENTIALS", gotCred)
		}
		cmsgs := parseCmsgs(gotCred.ctrl)
		if len(cmsgs) != 1 || cmsgs[0].typ != linux.SCM_CREDENTIALS {
			t.Fatalf("SOCK_STREAM EOF cmsgs = %+v, want SCM_CREDENTIALS", cmsgs)
		}
		gotZero := recvMsgViaTable(t, f.w1, rfd, 32, 0, 0, 0, false)
		if gotZero.err != nil || gotZero.n != 0 || gotZero.flags&linux.MSG_CTRUNC == 0 {
			t.Fatalf("SOCK_STREAM EOF with ctrlLen=0 = %+v, want MSG_CTRUNC", gotZero)
		}
	})

	// Error and non-socket delegation parity on both recvmsg and recvmmsg.
	t.Run("error-and-nonsocket-delegation", func(t *testing.T) {
		if got := recvMsgViaTable(t, f.w1, 9999, 16, 0, 0, 0, false); !linuxerr.Equals(linuxerr.EBADF, got.err) {
			t.Fatalf("recvmsg(invalid fd) = %v, want EBADF", got.err)
		}
		if _, _, err := recvMMsgViaTable(t, f.w1, 9999, 1, 0, 0, nil); !linuxerr.Equals(linuxerr.EBADF, err) {
			t.Fatalf("recvmmsg(invalid fd) = %v, want EBADF", err)
		}

		// Open /init regular file to test ENOTSOCK delegation.
		var regFD int32
		var openErr error
		f.w1.run(func(task *kernel.Task) {
			p := f.w1.scratch + 0x700
			if _, openErr = task.CopyOutBytes(p, []byte("/init\x00")); openErr != nil {
				return
			}
			var fd uintptr
			atFDCWD := int32(linux.AT_FDCWD)
			fd, _, openErr = sentrylinux.Openat(task, 0, arch.SyscallArguments{
				{Value: uintptr(atFDCWD)},
				{Value: uintptr(p)},
				{Value: linux.O_RDONLY},
				{Value: 0},
			})
			regFD = int32(fd)
		})
		if openErr != nil {
			t.Fatalf("OpenAt(/init): %v", openErr)
		}
		defer closeFDInTask(t, f.w1, regFD)
		if got := recvMsgViaTable(t, f.w1, regFD, 16, 0, 0, 0, false); !linuxerr.Equals(linuxerr.ENOTSOCK, got.err) {
			t.Fatalf("recvmsg(regular file) = %v, want ENOTSOCK", got.err)
		}
		if _, _, err := recvMMsgViaTable(t, f.w1, regFD, 1, 0, 0, nil); !linuxerr.Equals(linuxerr.ENOTSOCK, err) {
			t.Fatalf("recvmmsg(regular file) = %v, want ENOTSOCK", err)
		}

		rfd, pfd := socketPairInTask(t, f.w1, int32(linux.SOCK_SEQPACKET))
		defer closeFDInTask(t, f.w1, rfd)
		defer closeFDInTask(t, f.w1, pfd)
		if got := recvMsgViaTable(t, f.w1, rfd, 16, 0, 0, linux.MSG_MORE, false); !linuxerr.Equals(linuxerr.EINVAL, got.err) {
			t.Fatalf("recvmsg(bad flag) = %v, want EINVAL", got.err)
		}
		if _, _, err := recvMMsgViaTable(t, f.w1, rfd, 1, 0, linux.MSG_MORE, nil); !linuxerr.Equals(linuxerr.EINVAL, err) {
			t.Fatalf("recvmmsg(bad flag) = %v, want EINVAL", err)
		}
		const overMaxControl = 10*1024*1024 + 1
		if got := recvMsgViaTable(t, f.w1, rfd, 16, overMaxControl, 0, linux.MSG_DONTWAIT, false); !linuxerr.Equals(linuxerr.ENOBUFS, got.err) {
			t.Fatalf("recvmsg(ControlLen > max) = %v, want ENOBUFS", got.err)
		}
		if _, _, err := recvMMsgViaTable(t, f.w1, rfd, 1, overMaxControl, linux.MSG_DONTWAIT, nil); !linuxerr.Equals(linuxerr.ENOBUFS, err) {
			t.Fatalf("recvmmsg(ControlLen > max) = %v, want ENOBUFS", err)
		}
	})
}
