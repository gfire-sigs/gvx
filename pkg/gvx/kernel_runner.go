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
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"z.gfire.dev/gvx/pkg/abi/linux"
	gvcontext "z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/cpuid"
	"z.gfire.dev/gvx/pkg/gvx/tuning"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/log"
	"z.gfire.dev/gvx/pkg/memutil"
	"z.gfire.dev/gvx/pkg/sentry/fsimpl/cgroup2fs"
	"z.gfire.dev/gvx/pkg/sentry/fsimpl/proc"
	"z.gfire.dev/gvx/pkg/sentry/inet"
	"z.gfire.dev/gvx/pkg/sentry/iouring"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/sentry/kernel/auth"
	"z.gfire.dev/gvx/pkg/sentry/limits"
	"z.gfire.dev/gvx/pkg/sentry/loader"
	"z.gfire.dev/gvx/pkg/sentry/mm"
	"z.gfire.dev/gvx/pkg/sentry/pgalloc"
	"z.gfire.dev/gvx/pkg/sentry/platform"
	"z.gfire.dev/gvx/pkg/sentry/socket/netfilter"
	"z.gfire.dev/gvx/pkg/sentry/strace"
	sentrytime "z.gfire.dev/gvx/pkg/sentry/time"
	"z.gfire.dev/gvx/pkg/sentry/usage"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
	"z.gfire.dev/gvx/pkg/sentry/watchdog"

	// Register Linux syscall tables and socket families in the Sentry kernel.
	_ "z.gfire.dev/gvx/pkg/sentry/socket/netlink"
	_ "z.gfire.dev/gvx/pkg/sentry/socket/netlink/genetlink"
	_ "z.gfire.dev/gvx/pkg/sentry/socket/netlink/genetlink/wireguard"
	_ "z.gfire.dev/gvx/pkg/sentry/socket/netlink/netfilter"
	_ "z.gfire.dev/gvx/pkg/sentry/socket/netlink/route"
	_ "z.gfire.dev/gvx/pkg/sentry/socket/netlink/uevent"
	_ "z.gfire.dev/gvx/pkg/sentry/socket/unix"
	_ "z.gfire.dev/gvx/pkg/sentry/syscalls/linux"
)

type logMultiplexer struct {
	mu     sync.RWMutex
	base   log.Emitter
	nextID uint64
	sinks  map[uint64]*log.Writer
}

func (m *logMultiplexer) setBase(e log.Emitter) {
	m.mu.Lock()
	m.base = e
	m.mu.Unlock()
}

func (m *logMultiplexer) attach(w io.Writer) func() {
	if w == nil {
		return nil
	}
	m.mu.Lock()
	if m.sinks == nil {
		m.sinks = make(map[uint64]*log.Writer)
	}
	m.nextID++
	id := m.nextID
	m.sinks[id] = &log.Writer{Next: w}
	m.mu.Unlock()
	return sync.OnceFunc(func() {
		m.mu.Lock()
		delete(m.sinks, id)
		m.mu.Unlock()
	})
}

func (m *logMultiplexer) Emit(depth int, level log.Level, timestamp time.Time, format string, v ...any) {
	m.mu.RLock()
	base := m.base
	var sinks []*log.Writer
	if len(m.sinks) > 0 {
		sinks = make([]*log.Writer, 0, len(m.sinks))
		for _, sink := range m.sinks {
			sinks = append(sinks, sink)
		}
	}
	m.mu.RUnlock()

	if base != nil {
		base.Emit(depth+1, level, timestamp, format, v...)
	}
	for _, sink := range sinks {
		sink.Emit(depth+1, level, timestamp, format, v...)
	}
}

var (
	runtimeGlobalsOnce sync.Once
	runtimeLogMux      logMultiplexer
)

func initRuntimeGlobals() {
	runtimeGlobalsOnce.Do(func() {
		if os.Getenv("GVX_DEBUG_LOG") != "" || os.Getenv("GVX_STRACE") != "" {
			runtimeLogMux.setBase(&log.Writer{Next: os.Stderr})
		}
		log.SetTarget(&runtimeLogMux)
		if os.Getenv("GVX_DEBUG_LOG") == "2" {
			log.SetLevel(log.Debug)
		}
		cpuid.Initialize()
		if runtime.GOOS == "linux" {
			_ = usage.Init()
		}
		if usage.MemoryAccounting == nil {
			usage.MemoryAccounting = usage.NewMemoryLocked()
		}
	})
}

// traceOnce enables the strace log from GVX_STRACE once for the process. It
// runs when a kernel starts, after the init functions of the syscall tables.
// Those functions call table.Init, which resets the trace bits. The result
// is always nil, so no sandbox fails and no error is cached.
var traceOnce = sync.OnceValue(func() error {
	enableTrace(os.Getenv("GVX_STRACE"))
	return nil
})

// enableTrace enables the strace log for the calls in spec. An empty spec does
// nothing. A spec that is a comma-separated list of known call names enables
// those calls. Any other spec, such as "1" or "true", enables every call.
// It returns no error, so a bad value does not fail a sandbox.
func enableTrace(spec string) {
	if spec == "" {
		return
	}
	// Only Initialize sets the Stracer of each table. A traced call with a
	// nil Stracer panics.
	strace.Initialize()
	if strace.Enable(strings.Split(spec, ","), strace.SinkTypeLog) != nil {
		strace.EnableAll(strace.SinkTypeLog)
	}
}

func attachDebugLogSink(w io.Writer) func() {
	initRuntimeGlobals()
	return runtimeLogMux.attach(w)
}

func init() {
	initRuntimeGlobals()
}

// guestFeatureSetter is a platform whose guests use fewer CPU features than
// the host. whpx on amd64 is one: its partition exposes only the vector state
// that it saves and restores.
type guestFeatureSetter interface {
	GuestFeatureSet(host cpuid.FeatureSet) cpuid.FeatureSet
}

// guestFeatureSet returns the CPU features that guests of plat can use. New
// limits them to Config.CPUProfile. The Sentry derives /proc/cpuinfo, signal
// frames, and sigreturn checks from the result.
func guestFeatureSet(plat platform.Platform) cpuid.FeatureSet {
	if g, ok := plat.(guestFeatureSetter); ok {
		return g.GuestFeatureSet(cpuid.HostFeatureSet())
	}
	return cpuid.HostFeatureSet()
}

// errRunConsumed reports a second Run call. The first Run consumes the kernel
// MemoryFile, and the host lockdown denies the creation of a new one.
var errRunConsumed = errors.New("gvx: Sandbox.Run already ran and consumed the kernel memory file")

// createKernelMemoryFile creates the Sentry MemoryFile on an anonymous host
// backing file. New calls it before the host lockdown because the lockdown
// denies new host file creation.
func createKernelMemoryFile(maxLoadBytes, maxCommittedBytes uint64, sharedSection bool) (*pgalloc.MemoryFile, error) {
	const memFileName = "gvx-kernel-memory"
	memFD, err := memutil.CreateMemFD(memFileName, 0)
	if err != nil {
		return nil, fmt.Errorf("gvx: create memory backing file: %w", err)
	}
	memFile := os.NewFile(uintptr(memFD), memFileName)
	if err := memutil.VerifyExecMapping(memFD); err != nil {
		return nil, errors.Join(fmt.Errorf("gvx: %w", err), memFile.Close())
	}
	// A sandbox counts its own memory. The global usage.MemoryAccounting sums
	// every kernel of the process, and the memory cgroup IDs of two kernels
	// overlap.
	opts := pgalloc.MemoryFileOpts{
		Accounting:        usage.NewMemoryLocked(),
		MaxLoadBytes:      maxLoadBytes,
		MaxCommittedBytes: maxCommittedBytes,
		SharedSection:     sharedSection,
	}
	configureMemoryFileHugepages(&opts)
	mf, err := pgalloc.NewMemoryFile(memFile, opts)
	if err != nil {
		return nil, errors.Join(fmt.Errorf("gvx: init pgalloc.MemoryFile: %w", err), memFile.Close())
	}
	return mf, nil
}

func createSandboxLimitSet() (*limits.LimitSet, error) {
	ls, err := limits.NewLinuxLimitSet()
	if err != nil {
		return nil, err
	}
	ls.SetUnchecked(limits.NumberOfFiles, limits.Limit{Cur: 65536, Max: 65536})
	ls.SetUnchecked(limits.AS, limits.Limit{Cur: limits.Infinity, Max: limits.Infinity})
	ls.SetUnchecked(limits.Data, limits.Limit{Cur: limits.Infinity, Max: limits.Infinity})
	ls.SetUnchecked(limits.Stack, limits.Limit{Cur: 8 * 1024 * 1024, Max: limits.Infinity})
	ls.SetUnchecked(limits.ProcessCount, limits.Limit{Cur: 4096, Max: 4096})
	return ls, nil
}

func (s *Sandbox) setActiveKernel(k *kernel.Kernel, dog *watchdog.Watchdog) {
	s.mu.Lock()
	s.activeKernel = k
	s.runningKernel = k
	s.activeWatchdog = dog
	s.mu.Unlock()
	if s.kernelReady != nil {
		s.kernelReadyOnce.Do(func() {
			close(s.kernelReady)
		})
	}
}

func (s *Sandbox) clearActiveKernel() {
	s.mu.Lock()
	s.activeKernel = nil
	s.activeWatchdog = nil
	s.kernelExited = true
	s.mu.Unlock()
}

func (s *Sandbox) clearRunningKernel() {
	s.mu.Lock()
	s.runningKernel = nil
	s.mu.Unlock()
}

func (s *Sandbox) closeRunDone() {
	if s.runDone != nil {
		s.runDoneOnce.Do(func() {
			close(s.runDone)
		})
	}
}

func (s *Sandbox) hasRestoredKernel() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.restoredKernel != nil
}

func (s *Sandbox) runWithKernel(ctx context.Context, argv []string) (int, error) {
	defer s.closeRunDone()
	initRuntimeGlobals()
	if s.detachDebugLog == nil && s.cfg.DebugLog != nil {
		if detach := attachDebugLogSink(s.cfg.DebugLog); detach != nil {
			defer detach()
		}
	}
	if len(argv) == 0 {
		return 1, fmt.Errorf("gvx: empty command vector")
	}

	s.mu.Lock()
	mf := s.memFile
	s.memFile = nil
	bootClocks := s.bootClocks
	s.bootClocks = nil
	if mf != nil {
		s.runMemFile = mf
	}
	s.mu.Unlock()
	if mf == nil {
		return 1, errRunConsumed
	}

	hostRAM, _ := hostMemory()
	k, tk, creds, cleanupNetLog, err := s.initFreshKernel(mf, bootClocks, hostRAM)
	if err != nil {
		return 1, err
	}
	defer tk.Destroy()
	defer cleanupNetLog()
	// executeActiveKernel shuts io_uring down once it owns k.
	ioUringOwned := true
	defer func() {
		if ioUringOwned {
			iouring.Shutdown(k.SupervisorContext(), k)
		}
	}()

	sctx := k.SupervisorContext()
	mntns, err := s.buildKernelRootMountNamespace(sctx, k, creds)
	if err != nil {
		return 1, err
	}
	mntnsOwned := true
	defer func() {
		if mntnsOwned {
			mntns.DecRef(sctx)
		}
	}()

	root := mntns.Root(sctx)
	rootOwned := true
	defer func() {
		if rootOwned {
			root.DecRef(sctx)
		}
	}()
	sctxWithRoot := withGuestVFS(sctx, root, mntns)

	if err := s.setupKernelSubmountsAndFiles(ctx, sctxWithRoot, k.VFS(), creds, root); err != nil {
		return 1, err
	}
	if err := s.startBootUnixForwards(ctx, k, creds, root, mntns); err != nil {
		return 1, err
	}
	defer s.closeUnixForwards()

	tg, cleanupStdio, err := s.createInitialGuestProcess(ctx, sctx, sctxWithRoot, k, creds, mntns, root, argv)
	if cleanupStdio != nil {
		defer cleanupStdio()
	}
	if err != nil {
		return 1, err
	}
	// Drop the setup references on root and mntns so only the guest tasks own
	// the mount namespace while the sandbox runs.
	root.DecRef(sctx)
	rootOwned = false
	mntns.DecRef(sctx)
	mntnsOwned = false

	ioUringOwned = false
	return s.executeActiveKernel(ctx, k, tg, mf, hostRAM, "gvx: start Sentry kernel", false)
}

type hostVDSOCapable interface {
	SupportsHostVDSO() bool
}

func platformSupportsHostVDSO(p platform.Platform) bool {
	if hc, ok := p.(hostVDSOCapable); ok {
		return hc.SupportsHostVDSO()
	}
	return true
}

func platformHostBlockSize(p platform.Platform) uint64 {
	if hbp, ok := p.(platform.HostBlockPlatform); ok {
		return hbp.HostBlockSize()
	}
	return 0
}

// alignVDSOParamPage replaces vdso.ParamPage with a blockSize-aligned
// blockSize-byte allocation when the platform maps guest memory in host blocks
// larger than hostarch.PageSize (such as 16 KiB Linux arm64 systrap). Sizing
// and aligning [vvar] to the host block lets the platform map [vvar] directly
// with MAP_SHARED instead of copying it into a composite page, avoiding stale
// parameters and odd-sequence seqlock deadlocks while keeping the parameter
// block at ParamPage.FileRange().End - 0x1000 immediately before [vdso].
func alignVDSOParamPage(mf *pgalloc.MemoryFile, vdso *loader.VDSO, blockSize uint64) error {
	if blockSize <= uint64(hostarch.PageSize) {
		return nil
	}
	if blockSize%uint64(hostarch.PageSize) != 0 || blockSize&(blockSize-1) != 0 {
		return fmt.Errorf("invalid VDSO param block size %#x", blockSize)
	}
	paramPage, err := mf.AllocateAligned(blockSize, blockSize, pgalloc.AllocOpts{Kind: usage.System})
	if err != nil {
		return fmt.Errorf("allocate aligned VDSO param page (%#x bytes): %w", blockSize, err)
	}
	vdso.ParamPage.DecRef(gvcontext.Background())
	vdso.ParamPage = mm.NewSpecialMappable("[vvar]", mf, paramPage)
	return nil
}

// noVDSOClocks wraps a Clocks implementation for platforms whose guest counter
// does not share the host counter epoch. Update still calibrates the inner
// clocks for Sentry syscalls while reporting not-ready VDSO parameters so
// guest [vvar] keeps monotonicReady and realtimeReady cleared.
type noVDSOClocks struct {
	inner sentrytime.Clocks
}

func (c noVDSOClocks) Update(parked bool) sentrytime.UpdateResult {
	_ = c.inner.Update(parked)
	return sentrytime.UpdateResult{}
}

func (c noVDSOClocks) GetTime(id sentrytime.ClockID) (int64, error) {
	return c.inner.GetTime(id)
}

func (c noVDSOClocks) MonotonicRawEnabled() bool {
	return c.inner.MonotonicRawEnabled()
}

func (noVDSOClocks) TSCSnapshot() (sentrytime.TSCSnapshot, bool) {
	return sentrytime.TSCSnapshot{}, false
}

func (c noVDSOClocks) ResetCount() uint64 {
	if rc, ok := c.inner.(interface{ ResetCount() uint64 }); ok {
		return rc.ResetCount()
	}
	return 0
}

func (noVDSOClocks) VDSOEnabled() bool {
	return false
}

func (s *Sandbox) newBootClocks() sentrytime.Clocks {
	if dom, ok := s.plat.(sentrytime.GuestCounterDomain); ok {
		return sentrytime.NewPrimedCalibratedClocksForDomain(false, dom)
	}
	return sentrytime.NewPrimedCalibratedClocks(false)
}

func (s *Sandbox) clocksForPlatform(clocks sentrytime.Clocks) sentrytime.Clocks {
	if platformSupportsHostVDSO(s.plat) {
		return clocks
	}
	return noVDSOClocks{inner: clocks}
}

// initFreshKernel initializes a new Sentry kernel, timekeeper, VDSO, network
// namespace, and VFS registry on top of mf.
func (s *Sandbox) initFreshKernel(mf *pgalloc.MemoryFile, bootClocks sentrytime.Clocks, hostRAM uint64) (*kernel.Kernel, *kernel.Timekeeper, *auth.Credentials, func(), error) {
	if err := traceOnce(); err != nil {
		return nil, nil, nil, nil, err
	}
	k := &kernel.Kernel{
		Platform:       s.plat,
		AllowSUID:      s.cfg.AllowSUID,
		IOUringEnabled: s.cfg.IOUring.Enabled,
	}
	ioUringOwned := true
	defer func() {
		if ioUringOwned {
			iouring.Shutdown(k.SupervisorContext(), k)
		}
	}()
	k.SetMemoryFile(mf)
	if s.cfg.Resources.MemoryBytes > 0 {
		k.SetReportedMemory(reportedMemory(s.cfg.Resources.MemoryBytes, hostRAM))
	}

	vdso, err := loader.PrepareVDSO(mf)
	if err != nil {
		return nil, nil, nil, nil, fmt.Errorf("gvx: prepare VDSO: %w", err)
	}
	if err := alignVDSOParamPage(mf, vdso, platformHostBlockSize(s.plat)); err != nil {
		vdso.Release(gvcontext.Background())
		return nil, nil, nil, nil, fmt.Errorf("gvx: align VDSO param page: %w", err)
	}

	tk := kernel.NewTimekeeper()
	vdsoParams := kernel.NewVDSOParamPage(mf, vdso.ParamsFileRange())
	clocks := bootClocks
	if clocks == nil {
		clocks = s.newBootClocks()
	}
	tk.SetClocks(s.clocksForPlatform(clocks), vdsoParams)

	creds := auth.NewRootCredentials(auth.NewRootUserNamespace())
	rootNetNS, cleanupNetLog := s.initKernelRootNetworkNamespace(k, creds)
	s.mu.Lock()
	s.rootNetNS = rootNetNS
	s.mu.Unlock()

	if err := s.initKernelInstance(k, tk, creds, rootNetNS, vdso, vdsoParams); err != nil {
		cleanupNetLog()
		tk.Destroy()
		return nil, nil, nil, nil, err
	}
	// The /proc mount reads this flag and adds the pressure files, so the flag must
	// exist before the mounts of /proc and /sys.
	if s.cfg.AndroidDevices {
		k.SetAndroidGuest()
	}
	if err := registerKernelVFS(k.VFS(), rootNetNS, s.cfg.AndroidDevices); err != nil {
		cleanupNetLog()
		tk.Destroy()
		return nil, nil, nil, nil, err
	}
	ioUringOwned = false
	return k, tk, creds, cleanupNetLog, nil
}

func (s *Sandbox) initKernelInstance(k *kernel.Kernel, tk *kernel.Timekeeper, creds *auth.Credentials, rootNetNS *inet.Namespace, vdso *loader.VDSO, vdsoParams *kernel.VDSOParamPage) error {
	maxCPUs := max(runtime.NumCPU(), 1)
	if err := k.Init(kernel.InitKernelArgs{
		FeatureSet:           s.featureSet,
		Timekeeper:           tk,
		RootUserNamespace:    creds.UserNamespace,
		RootNetworkNamespace: rootNetNS,
		ApplicationCores:     uint(guestCPUs(s.cfg.Resources.CPUMillis, maxCPUs)),
		Vdso:                 vdso,
		VdsoParams:           vdsoParams,
		RootUTSNamespace:     kernel.NewUTSNamespace(s.hostname(), "localdomain", creds.UserNamespace),
		RootIPCNamespace:     kernel.NewIPCNamespace(creds.UserNamespace),
		RootPIDNamespace:     kernel.NewRootPIDNamespace(creds.UserNamespace),
		MaxFDLimit:           kernel.MaxFdLimit,
		Cgroup2FSInit: cgroup2fs.NewFilesystemWithMemoryOptions(cgroup2fs.MemoryEnforcerOptions{
			PollInterval:     s.cfg.Tuning.Duration(tuning.MemoryCgroupPollInterval),
			IdlePollInterval: s.cfg.Tuning.Duration(tuning.MemoryCgroupIdlePollInterval),
			ScanRatio:        s.cfg.Tuning.Int(tuning.MemoryCgroupScanRatio),
		}),
	}); err != nil {
		return fmt.Errorf("gvx: init Sentry kernel: %w", err)
	}
	if !k.SetKernelLogBufLen(int(s.cfg.Tuning.Size(tuning.KernelLogBufLen))) {
		return errors.New("gvx: the kernel log exists before its size is set")
	}
	k.KernelLog().WriteBootMessages()
	if err := s.applyInitialKernelLimits(k); err != nil {
		return err
	}
	return nil
}

func (s *Sandbox) applyInitialKernelLimits(k *kernel.Kernel) error {
	if s.cfg.Resources.CPUMillis > 0 {
		period := 100 * time.Millisecond
		quota := max(time.Duration(s.cfg.Resources.CPUMillis)*100*time.Microsecond, time.Millisecond)
		k.SetSandboxCPULimit(quota, period)
	}
	if s.cfg.Resources.PidsLimit > 0 {
		if err := cgroup2fs.SetRootPidsMax(k, s.cfg.Resources.PidsLimit); err != nil {
			return fmt.Errorf("gvx: apply initial pids limit %d: %w", s.cfg.Resources.PidsLimit, err)
		}
	}
	if !k.IOUringEnabled {
		// A Registry holds the process-wide task hooks until Shutdown, so
		// create one only for a sandbox that can use io_uring.
		return nil
	}
	if s.cfg.IOUring.Limits.MaxRegisteredBufferBytes < 0 {
		return fmt.Errorf("%w: io_uring MaxRegisteredBufferBytes %d must not be negative", ErrInvalidConfig, s.cfg.IOUring.Limits.MaxRegisteredBufferBytes)
	}
	ioLimits := iouring.Limits{
		MaxRings:                 s.cfg.IOUring.Limits.MaxRings,
		MaxInflight:              s.cfg.IOUring.Limits.MaxInflight,
		MaxWorkers:               s.cfg.IOUring.Limits.MaxWorkers,
		MaxSQPollRings:           s.cfg.IOUring.Limits.MaxSQPollRings,
		MaxRegisteredBufferBytes: uint64(s.cfg.IOUring.Limits.MaxRegisteredBufferBytes),
	}
	if err := iouring.SetLimits(k, ioLimits); err != nil {
		return fmt.Errorf("gvx: apply initial io_uring limits: %w", err)
	}
	return nil
}

// createInitialGuestProcess resolves the target executable, user credentials,
// stdio descriptors, and limits, then creates the initial thread group in k.
func (s *Sandbox) createInitialGuestProcess(ctx context.Context, sctx, sctxWithRoot gvcontext.Context, k *kernel.Kernel, creds *auth.Credentials, mntns *vfs.MountNamespace, root vfs.VirtualDentry, argv []string) (*kernel.ThreadGroup, func(), error) {
	vfsObj := k.VFS()
	execPath, err := resolveGuestExecutable(sctxWithRoot, vfsObj, creds, root, argv[0], s.initialWorkingDir(), s.cfg.Envv)
	if err != nil {
		return nil, nil, err
	}
	readGuest := buildCachedGuestReader(sctxWithRoot, vfsObj, creds, root, execPath)

	user, procCreds, err := s.guestUser(sctxWithRoot, vfsObj, creds, root)
	if err != nil {
		return nil, nil, err
	}
	s.warnHostPermUser(user.UID)

	fdTable := k.NewFDTable()
	tty, stdoutMu, cleanupStdio, err := s.setupKernelStdio(ctx, sctx, vfsObj, creds, fdTable)
	if err != nil {
		fdTable.DecRef(sctx)
		return nil, nil, err
	}
	if err := s.addGuestConsole(sctxWithRoot, vfsObj, creds, root, tty, stdoutMu); err != nil {
		fdTable.DecRef(sctx)
		return nil, cleanupStdio, err
	}

	ls, err := createSandboxLimitSet()
	if err != nil {
		fdTable.DecRef(sctx)
		return nil, cleanupStdio, err
	}

	var procTTY *kernel.TTY
	if tty != nil {
		procTTY = tty.ktty
	}

	mntns.IncRef()
	procArgs := kernel.CreateProcessArgs{
		Filename:             execPath,
		Argv:                 argv,
		Envv:                 finalizeEnv(s.cfg.Envv, guestEnvDefaults{Home: user.Home, Hostname: s.hostname(), TTY: tty != nil}),
		WorkingDirectory:     s.initialWorkingDir(),
		Credentials:          procCreds,
		FDTable:              fdTable,
		MountNamespace:       mntns,
		Umask:                s.initialUmask(),
		Limits:               ls,
		MaxSymlinkTraversals: linux.MaxSymlinkTraversals,
		UTSNamespace:         k.RootUTSNamespace(),
		IPCNamespace:         k.RootIPCNamespace(),
		Origin:               kernel.OriginExec,
		ContainerID:          cmp.Or(s.cfg.Name, "gvx-default"),
		PIDNamespace:         k.RootPIDNamespace(),
		TTY:                  procTTY,
	}

	tg, _, err := k.CreateProcess(procArgs)
	// CreateProcess takes its own reference on fdTable. Drop this one now, as
	// runsc does, so the last reference drops when the guest closes the table
	// in a task context. The Release of a netlink socket needs that context,
	// and a guest init such as systemd exits with netlink sockets open.
	fdTable.DecRef(sctx)
	if err != nil {
		if hint := s.nonPIEHintForGuestFile(readGuest, execPath); hint != "" {
			err = fmt.Errorf("%w; %s", err, hint)
		}
		return nil, cleanupStdio, fmt.Errorf("gvx: create guest process %q: %w", execPath, err)
	}
	if tty != nil {
		tty.startPump()
	}
	return tg, cleanupStdio, nil
}

func (s *Sandbox) initialUmask() uint {
	if s.cfg.Umask != nil {
		return uint(*s.cfg.Umask)
	}
	return 0o022
}

func (s *Sandbox) initialWorkingDir() string {
	workDir := strings.TrimSpace(s.cfg.WorkDir)
	if (workDir == "" || workDir == "/") && s.resolvedImg != nil {
		if imgDir := strings.TrimSpace(s.resolvedImg.Config.WorkingDir); imgDir != "" {
			workDir = imgDir
		}
	}
	if workDir == "" {
		return "/"
	}
	if !strings.HasPrefix(workDir, "/") {
		return "/" + workDir
	}
	return workDir
}

func buildCachedGuestReader(sctxWithRoot gvcontext.Context, vfsObj *vfs.VirtualFilesystem, creds *auth.Credentials, root vfs.VirtualDentry, execPath string) func(string, int) ([]byte, error) {
	var (
		cachedExecHeader []byte
		cachedExecErr    error
		cachedExecOnce   sync.Once
	)
	return func(path string, maxBytes int) ([]byte, error) {
		if path == execPath && maxBytes == elfProbeBytes {
			cachedExecOnce.Do(func() {
				cachedExecHeader, cachedExecErr = readGuestFile(sctxWithRoot, vfsObj, creds, root, path, maxBytes)
			})
			return cachedExecHeader, cachedExecErr
		}
		return readGuestFile(sctxWithRoot, vfsObj, creds, root, path, maxBytes)
	}
}

func (s *Sandbox) runRestoredKernel(ctx context.Context) (int, error) {
	defer s.closeRunDone()
	initRuntimeGlobals()
	if s.detachDebugLog == nil && s.cfg.DebugLog != nil {
		if detach := attachDebugLogSink(s.cfg.DebugLog); detach != nil {
			defer detach()
		}
	}

	s.mu.Lock()
	k := s.restoredKernel
	s.restoredKernel = nil
	collector := s.restoredStdio
	s.restoredStdio = nil
	mf := s.memFile
	s.memFile = nil
	if mf != nil {
		s.runMemFile = mf
	}
	s.mu.Unlock()
	if k == nil || mf == nil {
		return 1, errRunConsumed
	}
	if tk := k.Timekeeper(); tk != nil {
		defer tk.Destroy()
	}
	// executeActiveKernel shuts io_uring down once it owns k.
	ioUringOwned := true
	defer func() {
		if ioUringOwned {
			iouring.Shutdown(k.SupervisorContext(), k)
		}
	}()
	if s.netStack != nil {
		netfilter.SetStackLog(s.netStack, kernelLogFunc(k))
		defer netfilter.SetStackLog(s.netStack, nil)
	}

	tg := k.GlobalInit()
	if tg == nil {
		return 1, errors.New("gvx: restored kernel has no global init process")
	}

	cleanupStdio := s.activateRestoredStdio(ctx, tg, collector)
	defer cleanupStdio()

	if err := s.applyInitialKernelLimits(k); err != nil {
		return 1, err
	}
	if k.IOUringEnabled {
		if err := iouring.PrepareAfterRestore(ctx, k); err != nil {
			return 1, fmt.Errorf("gvx: prepare restored io_uring state: %w", err)
		}
	}
	if len(s.cfg.UnixForwards) > 0 {
		sctx := k.SupervisorContext()
		root, mntns, err := s.guestRoot(sctx, k)
		if err != nil {
			return 1, fmt.Errorf("gvx: resolve guest root for restored unix forwards: %w", err)
		}
		creds := auth.NewRootCredentials(k.RootUserNamespace())
		bindErr := s.startBootUnixForwards(ctx, k, creds, root, mntns)
		root.DecRef(sctx)
		mntns.DecRef(sctx)
		if bindErr != nil {
			return 1, bindErr
		}
		defer s.closeUnixForwards()
	}
	hostRAM, _ := hostMemory()
	ioUringOwned = false
	return s.executeActiveKernel(ctx, k, tg, mf, hostRAM, "gvx: start restored Sentry kernel", k.IOUringEnabled)
}

// executeActiveKernel starts k, attaches the watchdog and memory guard, waits
// for guest exit or cancellation, and translates the exit status.
func (s *Sandbox) executeActiveKernel(ctx context.Context, k *kernel.Kernel, tg *kernel.ThreadGroup, mf *pgalloc.MemoryFile, hostRAM uint64, startErrPrefix string, restoredIOUring bool) (int, error) {
	// The watchdog logs the stacks of a task that stays in the Sentry for a
	// long time. GVX_DEBUG_LOG shows the log.
	dog := watchdog.New(k, watchdog.DefaultOpts)

	var memoryExceeded atomic.Bool
	var stopGuard func()
	// Publish activeKernel before k.Start() while holding opMu so guest stdout
	// never races ahead of control state. Starting the memory guard and storing
	// liveMemoryLimit before closing kernelStartDone and releasing opMu keeps
	// control RPCs (stats, resource.update, and state inspection) from observing
	// LimitBytes=0 or racing with memory-guard initialization.
	// Mutating RPCs (exec, pause, checkpoint, mounts) wait until startup ends.
	startErr := func() error {
		s.opMu.Lock()
		defer s.opMu.Unlock()
		startDone := make(chan struct{})
		started := false
		defer func() {
			if !started {
				s.clearActiveKernel()
				s.clearRunningKernel()
			}
			close(startDone)
		}()
		s.mu.Lock()
		s.startedAt = time.Now()
		s.kernelStartDone = startDone
		s.mu.Unlock()
		s.setActiveKernel(k, dog)
		if restoredIOUring {
			// M-6: Park restored tasks at Task.doStop across Kernel.Start so every
			// task has a live platform context before StartAfterRestore activates
			// io_uring timers, futexes, armed requests, workers, and SQPOLL.
			k.Pause()
		}
		if err := k.Start(); err != nil {
			if restoredIOUring {
				k.Unpause()
			}
			return fmt.Errorf("%s: %w", startErrPrefix, err)
		}
		if restoredIOUring {
			if err := iouring.StartAfterRestore(ctx, k); err != nil {
				// The restored tasks have started. Kill them before they
				// leave Task.doStop and wait for them, so no guest code runs
				// after Run returns.
				k.Kill(linux.WaitStatusExit(1))
				k.Unpause()
				k.WaitExited()
				return fmt.Errorf("gvx: start restored io_uring: %w", err)
			}
			k.Unpause()
		}
		dog.Start()
		stopMemoryGuard := s.startKernelMemoryGuard(ctx, k, tg, dog, mf, hostRAM, &memoryExceeded)
		stopImageRelease := s.startImagePageRelease(ctx, k)
		stopGuard = sync.OnceFunc(func() {
			stopImageRelease()
			stopMemoryGuard()
		})
		started = true
		return nil
	}()
	if startErr != nil {
		iouring.Shutdown(k.SupervisorContext(), k)
		return 1, startErr
	}
	defer dog.Stop()
	defer s.clearRunningKernel()
	defer s.clearActiveKernel()
	defer stopGuard()
	// The memory log logs only at debug level. It ends before the memory file is destroyed.
	stopMemoryLog := startMemoryLog(ctx, log.IsLogging(log.Debug), memoryLogInterval, memoryLogSampler(mf))
	defer stopMemoryLog()
	// The pressure monitor ends before the memory file is destroyed.
	defer proc.StopPressureMonitor(k)
	s.emitEvent("sandbox", "started", nil)

	doneCh := make(chan struct{})
	cancelDone := make(chan struct{})
	go func() {
		defer close(cancelDone)
		select {
		case <-ctx.Done():
			// select picks at random when the kernel exits as ctx ends. An
			// exited kernel needs no shutdown, so re-check doneCh first.
			select {
			case <-doneCh:
				return
			default:
			}
			s.mu.Lock()
			s.stopping = true
			s.mu.Unlock()
			s.unpauseForShutdown(k)
			s.abortExtensions()
			s.closeRPCMounts()
			s.closeUnixForwards()
			_ = k.SendExternalSignalThreadGroup(tg, &linux.SignalInfo{Signo: int32(linux.SIGKILL)})
			s.killActiveExecSessions(k)
		case <-doneCh:
		}
	}()

	tg.WaitExited()
	s.killActiveExecSessions(k)
	s.closeRPCMounts()
	s.closeUnixForwards()
	s.opMu.Lock()
	s.ckptMu.Lock()
	s.clearActiveKernel()
	s.ckptMu.Unlock()
	s.opMu.Unlock()
	k.WaitExited()
	s.clearRunningKernel()
	close(doneCh)
	<-cancelDone
	stopGuard()
	k.Pause()
	iouring.Shutdown(k.SupervisorContext(), k)
	s.emitEvent("sandbox", "exited", nil)

	return s.collectKernelExitStatus(ctx, k, tg, &memoryExceeded)
}

func (s *Sandbox) killActiveExecSessions(k *kernel.Kernel) {
	s.execMu.Lock()
	sessions := make([]*execSession, 0, len(s.execSessions))
	for _, sess := range s.execSessions {
		sessions = append(sessions, sess)
	}
	s.execMu.Unlock()
	for _, sess := range sessions {
		if sess.tg != nil {
			_ = k.SendExternalSignalThreadGroup(sess.tg, &linux.SignalInfo{Signo: int32(linux.SIGKILL)})
		}
	}
}

func (s *Sandbox) unpauseForShutdown(k *kernel.Kernel) {
	s.ckptMu.Lock()
	defer s.ckptMu.Unlock()
	s.mu.Lock()
	wasPaused := s.userPaused
	wasQuiesced := s.userPauseQuiesced
	ioUringPaused := s.userPauseIOUring
	s.userPaused = false
	s.userPauseQuiesced = false
	s.userPauseIOUring = false
	quiescers := s.saveQuiescersLocked()
	var activeDog *watchdog.Watchdog
	if s.activeKernel == k {
		activeDog = s.activeWatchdog
	}
	s.mu.Unlock()
	if !wasPaused {
		return
	}
	if wasQuiesced {
		for _, q := range quiescers {
			_ = q.ResumeAfterSave()
		}
	}
	if ioUringPaused {
		iouring.ResumeAfterSave(k)
	}
	if activeDog != nil {
		activeDog.Start()
	}
	k.Unpause()
}

// storeMemoryIntervals publishes the poll interval of the memory guard and the
// interval at which it refreshes the accounting of a guest below its limit.
func (s *Sandbox) storeMemoryIntervals(interval time.Duration, t tuning.Values) {
	s.liveMemoryIntNS.Store(int64(interval))
	s.liveMemoryRefreshNS.Store(int64(t.Duration(tuning.MemoryGuardHostPollInterval)))
}

func (s *Sandbox) startKernelMemoryGuard(ctx context.Context, k *kernel.Kernel, tg *kernel.ThreadGroup, dog *watchdog.Watchdog, mf *pgalloc.MemoryFile, hostRAM uint64, memoryExceeded *atomic.Bool) func() {
	s.mu.Lock()
	memBytes := s.cfg.Resources.MemoryBytes
	curTune := s.cfg.Tuning
	hasCtrl := s.controlListener() != nil
	s.mu.Unlock()
	limit, interval := effectiveMemoryLimit(memBytes, hostRAM, curTune)
	s.liveMemoryBytes.Store(memBytes)
	s.liveMemoryLimit.Store(limit)
	s.storeMemoryIntervals(interval, curTune)
	if limit == 0 && !hasCtrl {
		return func() {}
	}
	guard := memoryGuard{
		limit: limit,
		limitFn: func() uint64 {
			return s.liveMemoryLimit.Load()
		},
		// The accounting counts a committed page only after a scan of the
		// memory file. UpdateUsage limits its own scan rate. The accounting
		// belongs to this memory file (see createKernelMemoryFile), so it
		// does not hold the pages of the other sandboxes of the process.
		used: func() uint64 {
			_ = mf.UpdateUsage(nil)
			return mf.Accounting().Total()
		},
		maxUsed: mf.MaxUsage,
		refresh: func() (uint64, bool) {
			if !mf.TryCommitScan() {
				return 0, false
			}
			return mf.Accounting().Total(), true
		},
		refreshInterval: func() time.Duration {
			return time.Duration(s.liveMemoryRefreshNS.Load())
		},
		flushScan:    mf.FlushCommitScan,
		flushDelay:   mf.CommitScanDelay,
		idleActivity: k.IdleTaskActivityChan,
		interval:     interval,
		intervalFn: func() time.Duration {
			return time.Duration(s.liveMemoryIntNS.Load())
		},
		wakeCh: s.liveMemoryWake,
		kill: func() {
			memoryExceeded.Store(true)
			s.emitEvent("resource", "oom", nil)
			s.mu.Lock()
			s.stopping = true
			s.mu.Unlock()
			s.unpauseForShutdown(k)
			_ = k.SendExternalSignalThreadGroup(tg, &linux.SignalInfo{Signo: int32(linux.SIGKILL)})
		},
	}
	guardCtx, stopGuard := context.WithCancel(ctx)
	guardDone := make(chan struct{})
	go func() {
		defer close(guardDone)
		guard.run(guardCtx)
	}()
	return func() {
		stopGuard()
		<-guardDone
	}
}

func (s *Sandbox) collectKernelExitStatus(ctx context.Context, k *kernel.Kernel, tg *kernel.ThreadGroup, memoryExceeded *atomic.Bool) (int, error) {
	if s.checkpointStopped.Load() {
		return 0, nil
	}
	if ctx.Err() != nil {
		return 1, ctx.Err()
	}
	if memoryExceeded.Load() {
		return 137, ErrMemoryLimit
	}

	ws := tg.ExitStatus()
	if ws.Signaled() && ws.TerminationSignal() == linux.SIGKILL {
		if cause := k.TakeEngineFault(); cause != "" {
			return 128 + int(linux.SIGKILL), engineFaultError(cause)
		}
	}
	if ws.Signaled() {
		sig := ws.TerminationSignal()
		switch sig {
		case linux.SIGSEGV, linux.SIGILL, linux.SIGBUS, linux.SIGFPE, linux.SIGABRT, linux.SIGSYS, linux.SIGTRAP:
			log.Warningf("gvx: init process terminated by signal %d", sig)
		default:
			log.Infof("gvx: init process terminated by signal %d", sig)
		}
		return 128 + int(sig), nil
	}
	return int(ws.ExitStatus()), nil
}
