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

// The benchmarks in this file measure the io_uring engine inside one process,
// with a real kernel, a real task, a real tmpfs file, and a real ring. No
// hypervisor runs, so a number shows the cost of the engine and of the Sentry
// file code without the cost of a guest trap. Each io_uring benchmark has a
// plain system call benchmark that does the same work, so the two can be
// compared.
//
// One op is one SQE (or one system call for a baseline). For a pipe or an
// eventfd, one op is one round trip: one write and one read.
//
// The benchmark task writes SQEs and reads CQEs through a host mapping of the
// pinned ring pages, as a guest does with plain loads and stores. Only
// io_uring_enter and io_uring_register go through the system call functions.
//
// Run the benchmarks and compare two runs with benchstat:
//
//	go test -count=10 -run '^$' -bench 'IOUring|Syscall' -benchmem \
//	    -exec "$PWD/scripts/codesign-exec.sh" ./pkg/sentry/syscalls/linux/ | tee new.txt
//	benchstat old.txt new.txt
//
// Add -cpuprofile=cpu.out (and -memprofile=mem.out) to the command, and read
// the profile with "go tool pprof -top linux.test cpu.out".

import (
	"fmt"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unsafe"

	"z.gfire.dev/gvx/pkg/abi/linux"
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
	"z.gfire.dev/gvx/pkg/sentry/mm"
	"z.gfire.dev/gvx/pkg/sentry/pgalloc"
	sentrytime "z.gfire.dev/gvx/pkg/sentry/time"
	"z.gfire.dev/gvx/pkg/sentry/usage"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
	"z.gfire.dev/gvx/pkg/usermem"
)

// benchIOSize is the size of one file operation.
const benchIOSize = 4096

// benchMaxQD is the largest queue depth. The file holds one block of
// benchIOSize for each slot, and each slot has its own buffer.
const benchMaxQD = 32

// benchRingEntries is the SQ size of every benchmark ring.
const benchRingEntries = 64

// benchStepTimeout bounds one call of the benchmark body. A hang in the engine
// fails the benchmark instead of the whole test binary.
const benchStepTimeout = 10 * time.Minute

// ioUringBenchHarness is a kernel with one task that runs the benchmark bodies
// as task work.
type ioUringBenchHarness struct {
	k       *kernel.Kernel
	task    *kernel.Task
	pctx    *ioUringTestPlatformContext
	scratch hostarch.Addr
}

// benchKernel is the one kernel that all benchmarks of this file share. The
// kernel has no complete shutdown path: the CPU clock ticker that Kernel.Start
// launches parks for good when no task runs, and no call stops it. So the
// benchmarks boot one kernel for each test binary, not one for each fixture,
// and keep it until the process exits. Each sub-benchmark closes the rings,
// files, and mappings that it creates.
var benchKernel struct {
	once sync.Once
	h    *ioUringBenchHarness
	err  error
}

// ioUringBenchKernel returns the shared benchmark kernel and boots it on the
// first call.
func ioUringBenchKernel(tb testing.TB) *ioUringBenchHarness {
	tb.Helper()
	benchKernel.once.Do(func() {
		benchKernel.h, benchKernel.err = bootIOUringBenchKernel("bench-iouring")
	})
	if benchKernel.err != nil {
		tb.Fatalf("boot the benchmark kernel: %v", benchKernel.err)
	}
	return benchKernel.h
}

// bootIOUringBenchKernel builds the same kernel as bootIOUringTestTask: a test
// platform, a tmpfs root, and one task. It registers no cleanup, because the
// kernel lives until the process exits (see benchKernel).
func bootIOUringBenchKernel(name string) (*ioUringBenchHarness, error) {
	ensureIOUringTestEnv()

	memFD, err := memutil.CreateMemFD(name, 0)
	if err != nil {
		return nil, fmt.Errorf("CreateMemFD: %w", err)
	}
	f := os.NewFile(uintptr(memFD), name)
	mf, err := pgalloc.NewMemoryFile(f, pgalloc.MemoryFileOpts{
		DisableIMAWorkAround: true,
		Accounting:           usage.NewMemoryLocked(),
	})
	if err != nil {
		_ = f.Close()
		return nil, fmt.Errorf("NewMemoryFile: %w", err)
	}

	plat := &ioUringTestPlatform{}
	k := &kernel.Kernel{Platform: plat}
	k.IOUringEnabled = true
	k.SetMemoryFile(mf)

	vdso, err := loader.PrepareVDSO(mf)
	if err != nil {
		return nil, fmt.Errorf("PrepareVDSO: %w", err)
	}
	tk := kernel.NewTimekeeper()
	paramsRange, err := mf.Allocate(uint64(hostarch.PageSize), pgalloc.AllocOpts{Kind: usage.System})
	if err != nil {
		return nil, fmt.Errorf("mf.Allocate: %w", err)
	}
	vdsoParams := kernel.NewVDSOParamPage(mf, paramsRange)
	tk.SetClocks(sentrytime.NewCalibratedClocks(false), vdsoParams)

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
		return nil, fmt.Errorf("Kernel.Init: %w", err)
	}

	sctx := k.SupervisorContext()
	vfsObj := k.VFS()
	vfsObj.MustRegisterFilesystemType("tmpfs", tmpfs.FilesystemType{}, &vfs.RegisterFilesystemTypeOptions{AllowUserMount: true})
	mntns, err := vfsObj.NewMountNamespace(sctx, creds, "", "tmpfs", &vfs.MountOptions{}, k)
	if err != nil {
		return nil, fmt.Errorf("NewMountNamespace: %w", err)
	}
	root := mntns.Root(sctx)
	defer root.DecRef(sctx)

	initPop := &vfs.PathOperation{Root: root, Start: root, Path: fspath.Parse("/init")}
	initFD, err := vfsObj.OpenAt(sctx, creds, initPop, &vfs.OpenOptions{Flags: linux.O_CREAT | linux.O_WRONLY, Mode: 0o755})
	if err != nil {
		return nil, fmt.Errorf("OpenAt(/init): %w", err)
	}
	if _, err := initFD.Write(sctx, usermem.BytesIOSequence(minimalIOUringELF64()), vfs.WriteOptions{}); err != nil {
		initFD.DecRef(sctx)
		return nil, fmt.Errorf("Write(/init): %w", err)
	}
	initFD.DecRef(sctx)

	ls, err := limits.NewLinuxLimitSet()
	if err != nil {
		return nil, fmt.Errorf("NewLinuxLimitSet: %w", err)
	}
	ls.SetUnchecked(limits.AS, limits.Limit{Cur: limits.Infinity, Max: limits.Infinity})
	ls.SetUnchecked(limits.MemoryLocked, limits.Limit{Cur: limits.Infinity, Max: limits.Infinity})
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
		return nil, fmt.Errorf("CreateProcess: %w", err)
	}

	plat.mu.Lock()
	pctx := plat.contexts[len(plat.contexts)-1]
	plat.mu.Unlock()

	if err := k.Start(); err != nil {
		return nil, fmt.Errorf("Kernel.Start: %w", err)
	}

	h := &ioUringBenchHarness{k: k, task: tg.Leader(), pctx: pctx}
	if err := h.runTask(func(task *kernel.Task) error {
		addr, err := mmapTaskAnonPages(task, 4)
		if err != nil {
			return fmt.Errorf("MMap scratch: %w", err)
		}
		h.scratch = addr
		task.Arch().SetStack(uintptr(addr + 4*hostarch.Addr(hostarch.PageSize)))
		return nil
	}); err != nil {
		return nil, err
	}
	return h, nil
}

// run runs fn as task work on the harness task and waits for it. A benchmark
// body calls b.ResetTimer and b.StopTimer inside fn. The benchmark goroutine
// blocks on the channel meanwhile, so the two goroutines never touch b at the
// same time.
func (h *ioUringBenchHarness) run(tb testing.TB, fn func(*kernel.Task) error) {
	tb.Helper()
	if err := h.runTask(fn); err != nil {
		tb.Fatal(err)
	}
}

// runTask runs fn as task work on the harness task and returns its error.
func (h *ioUringBenchHarness) runTask(fn func(*kernel.Task) error) error {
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
	case <-time.After(benchStepTimeout):
		return fmt.Errorf("benchmark task work did not finish within %v", benchStepTimeout)
	}
	if panicVal != nil {
		return fmt.Errorf("task goroutine panicked: %v", panicVal)
	}
	return runErr
}

// pinnedUserView maps pinned guest pages into the host, so the benchmark can
// access ring memory with plain loads and stores, as a guest does.
type pinnedUserView struct {
	prs   []mm.PinnedRange
	pages []unsafe.Pointer
}

func pinUserView(task *kernel.Task, addr hostarch.Addr, length uint64) (*pinnedUserView, error) {
	ar := hostarch.AddrRange{Start: addr, End: addr + hostarch.Addr(length)}
	prs, err := task.MemoryManager().Pin(task, ar, hostarch.ReadWrite, false)
	if err != nil {
		// Pin can return the ranges that it pinned before the error.
		mm.Unpin(prs)
		return nil, fmt.Errorf("Pin(%v): %w", ar, err)
	}
	v := &pinnedUserView{prs: prs}
	for _, pr := range prs {
		for off := uint64(0); off < uint64(pr.Source.Length()); off += uint64(hostarch.PageSize) {
			fr := memmap.FileRange{Start: pr.Offset + off, End: pr.Offset + off + uint64(hostarch.PageSize)}
			bs, err := pr.File.MapInternal(fr, hostarch.ReadWrite)
			if err != nil {
				mm.Unpin(prs)
				return nil, fmt.Errorf("MapInternal(%v): %w", fr, err)
			}
			v.pages = append(v.pages, unsafe.Pointer(&bs.Head().ToSlice()[0]))
		}
	}
	if got, want := uint64(len(v.pages))*uint64(hostarch.PageSize), length; got != want {
		mm.Unpin(prs)
		return nil, fmt.Errorf("pinned %d bytes, want %d", got, want)
	}
	return v, nil
}

// at returns a pointer to the byte at offset off. An access through it must
// not cross a page boundary.
func (v *pinnedUserView) at(off uint64) unsafe.Pointer {
	ps := uint64(hostarch.PageSize)
	return unsafe.Add(v.pages[off/ps], off%ps)
}

func (v *pinnedUserView) load32(off uint32) uint32 {
	return atomic.LoadUint32((*uint32)(v.at(uint64(off))))
}

func (v *pinnedUserView) store32(off, val uint32) {
	atomic.StoreUint32((*uint32)(v.at(uint64(off))), val)
}

func (v *pinnedUserView) release() {
	mm.Unpin(v.prs)
}

// benchRing is a ring that the benchmark task drives with direct memory
// access.
type benchRing struct {
	task      *kernel.Task
	fd        int32
	params    linux.IOUringParams
	ringsAddr hostarch.Addr
	ringsLen  uint64
	sqesAddr  hostarch.Addr
	sqesLen   uint64
	rings     *pinnedUserView
	sqes      *pinnedUserView
	sqTail    uint32
	cqHead    uint32
	sqpoll    bool
}

// newBenchRing creates a ring, maps its regions, and pins them. It does not
// use setupRingForTask, which leaves the ring descriptor and the first mapping
// in place when a later step fails. On every error, newBenchRing releases all
// that it acquired, because all benchmarks share the task.
func newBenchRing(task *kernel.Task, scratch hostarch.Addr, flags uint32) (*benchRing, error) {
	flags |= linux.IORING_SETUP_NO_SQARRAY
	r := &benchRing{task: task, fd: -1, sqpoll: flags&linux.IORING_SETUP_SQPOLL != 0}
	if err := r.setup(scratch, flags); err != nil {
		r.close()
		return nil, err
	}
	return r, nil
}

// setup acquires the resources of r one by one. Each field keeps its invalid
// value (fd -1, address 0, view nil) until its resource exists, so close
// releases exactly the acquired resources.
func (r *benchRing) setup(scratch hostarch.Addr, flags uint32) error {
	task := r.task
	params := linux.IOUringParams{Flags: flags}
	if _, err := params.CopyOut(task, scratch); err != nil {
		return fmt.Errorf("params.CopyOut: %w", err)
	}
	fd, _, err := ioUringSetupXplat(task, ioUringSetupNo, arch.SyscallArguments{
		{Value: uintptr(benchRingEntries)},
		{Value: uintptr(scratch)},
	})
	if err != nil {
		return fmt.Errorf("io_uring_setup: %w", err)
	}
	r.fd = int32(fd)
	if _, err := params.CopyIn(task, scratch); err != nil {
		return fmt.Errorf("params.CopyIn: %w", err)
	}
	r.params = params
	ringsLen, ok := hostarch.Addr(uint64(params.CqOff.Cqes) + uint64(params.CqEntries)*16).RoundUp()
	if !ok {
		return fmt.Errorf("rings size overflow")
	}
	sqesLen, ok := hostarch.Addr(uint64(params.SqEntries) * 64).RoundUp()
	if !ok {
		return fmt.Errorf("sqes size overflow")
	}
	if r.ringsAddr, err = mmapRingRegion(task, r.fd, linux.IORING_OFF_SQ_RING, uint64(ringsLen)); err != nil {
		return err
	}
	r.ringsLen = uint64(ringsLen)
	if r.sqesAddr, err = mmapRingRegion(task, r.fd, linux.IORING_OFF_SQES, uint64(sqesLen)); err != nil {
		return err
	}
	r.sqesLen = uint64(sqesLen)
	if r.rings, err = pinUserView(task, r.ringsAddr, r.ringsLen); err != nil {
		return err
	}
	if r.sqes, err = pinUserView(task, r.sqesAddr, r.sqesLen); err != nil {
		return err
	}
	return nil
}

// mmapRingRegion maps the ring region at offset off of ring descriptor fd.
func mmapRingRegion(task *kernel.Task, fd int32, off, length uint64) (hostarch.Addr, error) {
	file := task.GetFile(fd)
	if file == nil {
		return 0, fmt.Errorf("GetFile(%d) returned nil", fd)
	}
	defer file.DecRef(task)
	opts := memmap.MMapOpts{
		Length:   length,
		Offset:   off,
		Perms:    hostarch.ReadWrite,
		MaxPerms: hostarch.ReadWrite,
	}
	if err := file.ConfigureMMap(task, &opts); err != nil {
		return 0, fmt.Errorf("ConfigureMMap(%#x): %w", off, err)
	}
	addr, err := task.MemoryManager().MMap(task, opts)
	if opts.MappingIdentity != nil {
		opts.MappingIdentity.DecRef(task)
	}
	if err != nil {
		return 0, fmt.Errorf("MMap(%#x): %w", off, err)
	}
	return addr, nil
}

// close releases the resources that r acquired, in reverse order.
func (r *benchRing) close() {
	if r.sqes != nil {
		r.sqes.release()
		r.sqes = nil
	}
	if r.rings != nil {
		r.rings.release()
		r.rings = nil
	}
	if r.sqesAddr != 0 {
		_ = r.task.MemoryManager().MUnmap(r.task, r.sqesAddr, r.sqesLen)
		r.sqesAddr = 0
	}
	if r.ringsAddr != 0 {
		_ = r.task.MemoryManager().MUnmap(r.task, r.ringsAddr, r.ringsLen)
		r.ringsAddr = 0
	}
	closeTaskFD(r.task, r.fd)
	r.fd = -1
}

// push writes one SQE into the next free slot. submit publishes it.
func (r *benchRing) push(sqe rawIOUringSQE) {
	slot := r.sqTail & (r.params.SqEntries - 1)
	raw := sqe.marshal()
	dst := unsafe.Slice((*byte)(r.sqes.at(uint64(slot)*64)), 64)
	copy(dst, raw[:])
	r.sqTail++
}

// submitAndWait publishes the pushed SQEs and returns when want CQEs are
// visible. io_uring_enter can return before that: a short submission returns
// at once, and an interrupted wait returns the submitted count (an SQPOLL ring
// reports to_submit). So the loop reads the SQ head and the CQ tail after
// every return, submits what is still pending, wakes an idle SQPOLL poller
// while SQEs are pending, and waits with IORING_ENTER_GETEVENTS.
func (r *benchRing) submitAndWait(want uint32) error {
	r.rings.store32(r.params.SqOff.Tail, r.sqTail)
	for {
		if r.rings.load32(r.params.CqOff.Tail)-r.cqHead >= want {
			return nil
		}
		pending := r.sqTail - r.rings.load32(r.params.SqOff.Head)
		flags := uint32(linux.IORING_ENTER_GETEVENTS)
		if r.sqpoll && pending > 0 && r.rings.load32(r.params.SqOff.Flags)&linux.IORING_SQ_NEED_WAKEUP != 0 {
			flags |= linux.IORING_ENTER_SQ_WAKEUP
		}
		_, _, err := ioUringEnterXplat(r.task, ioUringEnterNo, arch.SyscallArguments{
			{Value: uintptr(r.fd)},
			{Value: uintptr(pending)},
			{Value: uintptr(want)},
			{Value: uintptr(flags)},
		})
		if err != nil && !linuxerr.Equals(linuxerr.EINTR, err) && !linuxerr.Equals(linuxerr.ERESTART_RESTARTBLOCK, err) {
			return fmt.Errorf("io_uring_enter(%d, %d, %#x): %w", pending, want, flags, err)
		}
	}
}

// reap consumes n CQEs and checks that each result equals want.
func (r *benchRing) reap(n uint32, want int32) error {
	tail := r.rings.load32(r.params.CqOff.Tail)
	if tail-r.cqHead < n {
		return fmt.Errorf("CQ holds %d entries, want %d", tail-r.cqHead, n)
	}
	mask := r.params.CqEntries - 1
	for range n {
		off := uint64(r.params.CqOff.Cqes) + uint64(r.cqHead&mask)*16
		res := *(*int32)(r.rings.at(off + 8))
		if res != want {
			userData := *(*uint64)(r.rings.at(off))
			return fmt.Errorf("CQE user_data %d res %d, want %d", userData, res, want)
		}
		r.cqHead++
	}
	r.rings.store32(r.params.CqOff.Head, r.cqHead)
	return nil
}

// closeTaskFD closes fd. It ignores the invalid descriptor -1.
func closeTaskFD(task *kernel.Task, fd int32) {
	if fd < 0 {
		return
	}
	if f := task.FDTable().Remove(task, fd); f != nil {
		f.DecRef(task)
	}
}

// benchFile is a tmpfs file of benchMaxQD blocks and one buffer for each block.
type benchFile struct {
	fd   int32
	bufs hostarch.Addr
}

func (f *benchFile) buf(i int) hostarch.Addr {
	return f.bufs + hostarch.Addr(i*benchIOSize)
}

func (f *benchFile) off(i int) uint64 {
	return uint64(i * benchIOSize)
}

func newBenchFile(task *kernel.Task, name string) (*benchFile, error) {
	fd, err := openTmpfsFileFD(task, name, linux.O_CREAT|linux.O_RDWR|linux.O_TRUNC)
	if err != nil {
		return nil, fmt.Errorf("open %s: %w", name, err)
	}
	bufs, err := mmapTaskAnonPages(task, benchMaxQD*benchIOSize/uint64(hostarch.PageSize))
	if err != nil {
		closeTaskFD(task, fd)
		return nil, err
	}
	f := &benchFile{fd: fd, bufs: bufs}
	// Touch every buffer page and fill every file block, so no benchmark
	// counts a first-touch fault or a file extension.
	fill := make([]byte, benchMaxQD*benchIOSize)
	for i := range fill {
		fill[i] = byte(i)
	}
	if _, err := task.CopyOutBytes(bufs, fill); err != nil {
		f.close(task)
		return nil, err
	}
	for i := range benchMaxQD {
		if err := f.pwrite(task, i); err != nil {
			f.close(task)
			return nil, err
		}
	}
	return f, nil
}

func (f *benchFile) close(task *kernel.Task) {
	_ = task.MemoryManager().MUnmap(task, f.bufs, benchMaxQD*benchIOSize)
	closeTaskFD(task, f.fd)
}

func (f *benchFile) pread(task *kernel.Task, i int) error {
	n, _, err := Pread64(task, 0, arch.SyscallArguments{
		{Value: uintptr(f.fd)}, {Value: uintptr(f.buf(i))}, {Value: benchIOSize}, {Value: uintptr(f.off(i))},
	})
	if err != nil || n != benchIOSize {
		return fmt.Errorf("pread64 = (%d, %v), want %d", n, err, benchIOSize)
	}
	return nil
}

func (f *benchFile) pwrite(task *kernel.Task, i int) error {
	n, _, err := Pwrite64(task, 0, arch.SyscallArguments{
		{Value: uintptr(f.fd)}, {Value: uintptr(f.buf(i))}, {Value: benchIOSize}, {Value: uintptr(f.off(i))},
	})
	if err != nil || n != benchIOSize {
		return fmt.Errorf("pwrite64 = (%d, %v), want %d", n, err, benchIOSize)
	}
	return nil
}

// benchFileRes selects the resources that a file SQE names.
type benchFileRes string

const (
	resFD       benchFileRes = "fd"       // Plain descriptor and buffer address.
	resRegFile  benchFileRes = "regfile"  // Registered file, buffer address.
	resFixedBuf benchFileRes = "fixedbuf" // Registered file and fixed buffer.
)

// benchIssue selects where the engine issues a file SQE.
type benchIssue string

const (
	issueInline benchIssue = "inline" // In io_uring_enter on the submitter task.
	issueAsync  benchIssue = "async"  // IOSQE_ASYNC: on a worker goroutine.
	issueSQPoll benchIssue = "sqpoll" // On the SQPOLL goroutine.
)

// registerBenchResources registers the file and the buffers that res needs.
func registerBenchResources(task *kernel.Task, r *benchRing, f *benchFile, scratch hostarch.Addr, res benchFileRes) error {
	if res == resFD {
		return nil
	}
	if err := putUserU32(task, scratch, uint32(f.fd)); err != nil {
		return err
	}
	if _, err := registerIOUringOp(task, r.fd, linux.IORING_REGISTER_FILES, scratch, 1); err != nil {
		return fmt.Errorf("IORING_REGISTER_FILES: %w", err)
	}
	if res != resFixedBuf {
		return nil
	}
	iovs := make([][2]uint64, benchMaxQD)
	for i := range iovs {
		iovs[i] = [2]uint64{uint64(f.buf(i)), benchIOSize}
	}
	if err := putUserFixedIovecs(task, scratch, iovs); err != nil {
		return err
	}
	if _, err := registerIOUringOp(task, r.fd, linux.IORING_REGISTER_BUFFERS, scratch, benchMaxQD); err != nil {
		return fmt.Errorf("IORING_REGISTER_BUFFERS: %w", err)
	}
	return nil
}

// fileSQE returns the SQE of op seq. It uses block, buffer, and registered
// buffer seq mod benchMaxQD, as BenchmarkSyscallFile4K does.
func fileSQE(write bool, f *benchFile, seq int, res benchFileRes, issue benchIssue) rawIOUringSQE {
	i := seq % benchMaxQD
	sqe := rawIOUringSQE{
		opcode:   linux.IORING_OP_READ,
		fd:       f.fd,
		off:      f.off(i),
		addr:     uint64(f.buf(i)),
		length:   benchIOSize,
		userData: uint64(seq),
	}
	if write {
		sqe.opcode = linux.IORING_OP_WRITE
	}
	if res != resFD {
		sqe.fd = 0
		sqe.flags |= linux.IOSQE_FIXED_FILE
	}
	if res == resFixedBuf {
		sqe.opcode = linux.IORING_OP_READ_FIXED
		if write {
			sqe.opcode = linux.IORING_OP_WRITE_FIXED
		}
		sqe.bufIndex = uint16(i)
	}
	if issue == issueAsync {
		sqe.flags |= linux.IOSQE_ASYNC
	}
	return sqe
}

// runBatches calls step for batches of at most qd ops until b.N ops ran.
// first is the ordinal of the first op of the batch.
func runBatches(b *testing.B, qd int, step func(first, n int) error) error {
	for done := 0; done < b.N; {
		n := min(qd, b.N-done)
		if err := step(done, n); err != nil {
			return err
		}
		done += n
	}
	return nil
}

// BenchmarkIOUringNop submits and reaps NOP SQEs in batches. One op is one
// SQE, so ns/op is the engine cost for each SQE. Compare batch=1 with the
// guest getpid case for the cost of one trap.
func BenchmarkIOUringNop(b *testing.B) {
	h := ioUringBenchKernel(b)
	for _, sqpoll := range []bool{false, true} {
		for _, batch := range []int{1, 8, 32} {
			mode := "enter"
			flags := uint32(0)
			if sqpoll {
				mode = "sqpoll"
				flags = linux.IORING_SETUP_SQPOLL
			}
			b.Run(fmt.Sprintf("mode=%s/batch=%d", mode, batch), func(b *testing.B) {
				b.ReportAllocs()
				h.run(b, func(task *kernel.Task) error {
					r, err := newBenchRing(task, h.scratch, flags)
					if err != nil {
						return err
					}
					defer r.close()
					b.ResetTimer()
					err = runBatches(b, batch, func(first, n int) error {
						for i := range n {
							r.push(rawIOUringSQE{opcode: linux.IORING_OP_NOP, userData: uint64(first + i)})
						}
						if err := r.submitAndWait(uint32(n)); err != nil {
							return err
						}
						return r.reap(uint32(n), 0)
					})
					b.StopTimer()
					return err
				})
			})
		}
	}
}

// BenchmarkIOUringFile4K reads or writes 4 KiB blocks of a tmpfs file at fixed
// offsets. One op is one SQE. qd is the number of SQEs in flight for each
// io_uring_enter call. Compare with BenchmarkSyscallFile4K.
func BenchmarkIOUringFile4K(b *testing.B) {
	h := ioUringBenchKernel(b)
	type fileCase struct {
		write bool
		qd    int
		issue benchIssue
		res   benchFileRes
	}
	var cases []fileCase
	for _, write := range []bool{false, true} {
		for _, qd := range []int{1, benchMaxQD} {
			for _, issue := range []benchIssue{issueInline, issueAsync, issueSQPoll} {
				if issue == issueSQPoll && write {
					continue
				}
				for _, res := range []benchFileRes{resFD, resRegFile, resFixedBuf} {
					cases = append(cases, fileCase{write, qd, issue, res})
				}
			}
		}
	}
	for _, c := range cases {
		op := "read"
		if c.write {
			op = "write"
		}
		b.Run(fmt.Sprintf("op=%s/qd=%d/issue=%s/res=%s", op, c.qd, c.issue, c.res), func(b *testing.B) {
			b.ReportAllocs()
			b.SetBytes(benchIOSize)
			h.run(b, func(task *kernel.Task) error {
				f, err := newBenchFile(task, "/bench-file")
				if err != nil {
					return err
				}
				defer f.close(task)
				flags := uint32(0)
				if c.issue == issueSQPoll {
					flags = linux.IORING_SETUP_SQPOLL
				}
				r, err := newBenchRing(task, h.scratch, flags)
				if err != nil {
					return err
				}
				defer r.close()
				if err := registerBenchResources(task, r, f, h.scratch, c.res); err != nil {
					return err
				}
				b.ResetTimer()
				err = runBatches(b, c.qd, func(first, n int) error {
					for i := range n {
						r.push(fileSQE(c.write, f, first+i, c.res, c.issue))
					}
					if err := r.submitAndWait(uint32(n)); err != nil {
						return err
					}
					return r.reap(uint32(n), benchIOSize)
				})
				b.StopTimer()
				return err
			})
		})
	}
}

// BenchmarkSyscallFile4K is the baseline of BenchmarkIOUringFile4K: pread64
// and pwrite64 of the same blocks of the same kind of file. One op is one
// system call.
func BenchmarkSyscallFile4K(b *testing.B) {
	h := ioUringBenchKernel(b)
	for _, write := range []bool{false, true} {
		op := "pread"
		if write {
			op = "pwrite"
		}
		b.Run("op="+op, func(b *testing.B) {
			b.ReportAllocs()
			b.SetBytes(benchIOSize)
			h.run(b, func(task *kernel.Task) error {
				f, err := newBenchFile(task, "/bench-file")
				if err != nil {
					return err
				}
				defer f.close(task)
				b.ResetTimer()
				for i := range b.N {
					if write {
						err = f.pwrite(task, i%benchMaxQD)
					} else {
						err = f.pread(task, i%benchMaxQD)
					}
					if err != nil {
						break
					}
				}
				b.StopTimer()
				return err
			})
		})
	}
}

// benchPair is a pair of descriptors for a round trip: the benchmark writes to
// wfd and reads the same bytes back from rfd.
type benchPair struct {
	rfd, wfd int32
	size     uint32
	wbuf     hostarch.Addr
	rbuf     hostarch.Addr
}

// newBenchPair creates the descriptors and the buffer page of a pair. On every
// error it releases all that it acquired, because all benchmarks share the
// task.
func newBenchPair(task *kernel.Task, scratch hostarch.Addr, kind string) (*benchPair, error) {
	p := &benchPair{rfd: -1, wfd: -1}
	if err := p.setup(task, scratch, kind); err != nil {
		p.close(task)
		return nil, err
	}
	return p, nil
}

// setup acquires the resources of p one by one. Each field keeps its invalid
// value (fd -1, address 0) until its resource exists, so close releases
// exactly the acquired resources.
func (p *benchPair) setup(task *kernel.Task, scratch hostarch.Addr, kind string) error {
	bufs, err := mmapTaskAnonPages(task, 1)
	if err != nil {
		return err
	}
	p.wbuf, p.rbuf = bufs, bufs+2048
	var msg []byte
	switch kind {
	case "pipe":
		p.size = 64
		rfd, wfd, err := makeFileOpsPipeFDs(task, scratch, 0)
		if err != nil {
			return err
		}
		p.rfd, p.wfd = rfd, wfd
		msg = make([]byte, p.size)
	case "eventfd":
		p.size = 8
		fd, _, err := Eventfd2(task, 0, arch.SyscallArguments{{Value: 0}, {Value: 0}})
		if err != nil {
			return fmt.Errorf("eventfd2: %w", err)
		}
		p.rfd, p.wfd = int32(fd), int32(fd)
		msg = make([]byte, 8)
		hostarch.ByteOrder.PutUint64(msg, 1)
	default:
		return fmt.Errorf("unknown pair kind %q", kind)
	}
	if _, err := task.CopyOutBytes(p.wbuf, msg); err != nil {
		return err
	}
	return nil
}

// close releases the resources that p acquired.
func (p *benchPair) close(task *kernel.Task) {
	closeTaskFD(task, p.rfd)
	if p.wfd != p.rfd {
		closeTaskFD(task, p.wfd)
	}
	p.rfd, p.wfd = -1, -1
	if p.wbuf != 0 {
		_ = task.MemoryManager().MUnmap(task, p.wbuf, uint64(hostarch.PageSize))
		p.wbuf, p.rbuf = 0, 0
	}
}

// BenchmarkIOUringRoundTrip writes bytes to a pipe or an eventfd and reads
// them back with one READ SQE and one WRITE SQE in one io_uring_enter call.
// One op is one round trip. With order=read_first the READ finds no data,
// arms a readiness wait, and completes through task work after the WRITE. With
// order=write_first both complete inline. Compare with
// BenchmarkSyscallRoundTrip.
func BenchmarkIOUringRoundTrip(b *testing.B) {
	h := ioUringBenchKernel(b)
	for _, kind := range []string{"pipe", "eventfd"} {
		for _, readFirst := range []bool{true, false} {
			order := "write_first"
			if readFirst {
				order = "read_first"
			}
			b.Run(fmt.Sprintf("file=%s/order=%s", kind, order), func(b *testing.B) {
				b.ReportAllocs()
				h.run(b, func(task *kernel.Task) error {
					p, err := newBenchPair(task, h.scratch, kind)
					if err != nil {
						return err
					}
					defer p.close(task)
					r, err := newBenchRing(task, h.scratch, 0)
					if err != nil {
						return err
					}
					defer r.close()
					rd := rawIOUringSQE{opcode: linux.IORING_OP_READ, fd: p.rfd, addr: uint64(p.rbuf), length: p.size, userData: 1}
					wr := rawIOUringSQE{opcode: linux.IORING_OP_WRITE, fd: p.wfd, addr: uint64(p.wbuf), length: p.size, userData: 2}
					b.ResetTimer()
					for range b.N {
						if readFirst {
							r.push(rd)
							r.push(wr)
						} else {
							r.push(wr)
							r.push(rd)
						}
						if err = r.submitAndWait(2); err != nil {
							break
						}
						if err = r.reap(2, int32(p.size)); err != nil {
							break
						}
					}
					b.StopTimer()
					return err
				})
			})
		}
	}
}

// BenchmarkSyscallRoundTrip is the baseline of BenchmarkIOUringRoundTrip: one
// write and one read system call on the same kind of file.
func BenchmarkSyscallRoundTrip(b *testing.B) {
	h := ioUringBenchKernel(b)
	for _, kind := range []string{"pipe", "eventfd"} {
		b.Run("file="+kind, func(b *testing.B) {
			b.ReportAllocs()
			h.run(b, func(task *kernel.Task) error {
				p, err := newBenchPair(task, h.scratch, kind)
				if err != nil {
					return err
				}
				defer p.close(task)
				b.ResetTimer()
				for range b.N {
					n, _, werr := Write(task, 0, arch.SyscallArguments{{Value: uintptr(p.wfd)}, {Value: uintptr(p.wbuf)}, {Value: uintptr(p.size)}})
					if werr != nil || n != uintptr(p.size) {
						err = fmt.Errorf("write = (%d, %v), want %d", n, werr, p.size)
						break
					}
					n, _, rerr := Read(task, 0, arch.SyscallArguments{{Value: uintptr(p.rfd)}, {Value: uintptr(p.rbuf)}, {Value: uintptr(p.size)}})
					if rerr != nil || n != uintptr(p.size) {
						err = fmt.Errorf("read = (%d, %v), want %d", n, rerr, p.size)
						break
					}
				}
				b.StopTimer()
				return err
			})
		})
	}
}

// TestIOUringBenchFixturesRelease verifies that the benchmark fixtures leave
// no descriptor and no mapping in the shared task, after both a normal close
// and a failed constructor.
func TestIOUringBenchFixturesRelease(t *testing.T) {
	h := ioUringBenchKernel(t)
	h.run(t, func(task *kernel.Task) error {
		snapshot := func() (int, uint64) {
			return len(task.FDTable().GetFDs(task)), task.MemoryManager().VirtualMemorySize()
		}
		fds0, vm0 := snapshot()
		check := func(step string) error {
			if fds, vm := snapshot(); fds != fds0 || vm != vm0 {
				return fmt.Errorf("after %s: %d descriptors and %d mapped bytes, want %d and %d", step, fds, vm, fds0, vm0)
			}
			return nil
		}

		if _, err := newBenchPair(task, h.scratch, "unknown"); err == nil {
			return fmt.Errorf("newBenchPair(unknown) succeeded")
		}
		if err := check("a failed newBenchPair"); err != nil {
			return err
		}
		if _, err := newBenchRing(task, h.scratch, 1<<31); err == nil {
			return fmt.Errorf("newBenchRing with an unknown setup flag succeeded")
		}
		if err := check("a failed newBenchRing"); err != nil {
			return err
		}

		for _, kind := range []string{"pipe", "eventfd"} {
			p, err := newBenchPair(task, h.scratch, kind)
			if err != nil {
				return err
			}
			p.close(task)
		}
		for _, flags := range []uint32{0, linux.IORING_SETUP_SQPOLL} {
			r, err := newBenchRing(task, h.scratch, flags)
			if err != nil {
				return err
			}
			r.close()
		}
		f, err := newBenchFile(task, "/bench-release")
		if err != nil {
			return err
		}
		f.close(task)
		return check("closed fixtures")
	})
}
