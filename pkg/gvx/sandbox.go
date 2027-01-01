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
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"z.gfire.dev/gvx/pkg/cpuid"
	"z.gfire.dev/gvx/pkg/fd"
	"z.gfire.dev/gvx/pkg/gvx/control"
	"z.gfire.dev/gvx/pkg/gvx/hostcerts"
	"z.gfire.dev/gvx/pkg/gvx/shm"
	"z.gfire.dev/gvx/pkg/gvx/tuning"
	"z.gfire.dev/gvx/pkg/hostlockdown"
	"z.gfire.dev/gvx/pkg/netbackend"
	"z.gfire.dev/gvx/pkg/netbackend/cable"
	"z.gfire.dev/gvx/pkg/oci"
	"z.gfire.dev/gvx/pkg/sentry/fsimpl/ext4lite"
	"z.gfire.dev/gvx/pkg/sentry/fsimpl/hostfs"
	"z.gfire.dev/gvx/pkg/sentry/fsimpl/sys"
	"z.gfire.dev/gvx/pkg/sentry/inet"
	"z.gfire.dev/gvx/pkg/sentry/iouring"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/sentry/pgalloc"
	"z.gfire.dev/gvx/pkg/sentry/platform"
	"z.gfire.dev/gvx/pkg/sentry/platform/hvf"
	"z.gfire.dev/gvx/pkg/sentry/platform/whpx"
	"z.gfire.dev/gvx/pkg/sentry/socket/netstack"
	sentrytime "z.gfire.dev/gvx/pkg/sentry/time"
	"z.gfire.dev/gvx/pkg/sentry/watchdog"
	"z.gfire.dev/gvx/pkg/tcpip/stack"
)

// Sandbox coordinates the execution backend (whpx or hvf), OCI EROFS
// overlay layers, hostfs, volume and tmpfs mounts, Dual-Track Netstack, and host
// process self-lockdown.
type Sandbox struct {
	mu           sync.Mutex
	cfg          Config
	plat         platform.Platform
	platName     string
	fallbackFrom error
	// featureSet holds the CPU features that New gives to a fresh kernel: the
	// guest features of plat, limited to Config.CPUProfile. A restored kernel
	// loads its features from the bundle and leaves the field zero.
	featureSet cpuid.FeatureSet
	memFile    *pgalloc.MemoryFile
	// bootClocks captures an early startup sample so VDSO parameters are ready
	// before guest execution begins.
	bootClocks sentrytime.Clocks
	// runMemFile retains consumed backing memory until the platform closes.
	runMemFile                *pgalloc.MemoryFile
	resolvedImg               *oci.ResolvedImage
	layerHandles              []*fd.HostHandle
	layerDigests              []string
	layerBytes                uint64
	workspace                 *hostfs.Workspace
	workspaces                []*hostfs.Workspace
	hostIdent                 *hostIdentity // host process identity; nil unless needed
	volumes                   []*ext4lite.Volume
	rootVolume                *ext4lite.Volume
	rootUpperExisting         bool
	hasEphemeralVolume        bool
	cappedVolumes             []cappedVolumeBinding
	restoreBackingRO          map[string]bool
	mounts                    []sandboxMount
	sandboxExtHandles         []int64
	serveMounts               []sandboxServeMount
	netStack                  *stack.Stack
	natForwarder              *netbackend.NATForwarder
	portForwarder             *netbackend.PortForwarder
	bandwidth                 *netbackend.BandwidthShaper
	cable                     *cable.Cable
	natPolicy                 *netbackend.NATPolicy
	guestTCP                  netbackend.GuestTCPDialer
	wgEndpoint                *netbackend.WireGuardEndpoint
	wgPeerPort                uint16
	packetLink                *netbackend.PacketLink
	linkConnTransferred       bool
	extraLinks                []*netbackend.PacketLink
	extraLinkConnsTransferred int
	// guestResolvConf holds the guest /etc/resolv.conf text captured from the
	// host resolver before hostlockdown.Apply runs.
	guestResolvConf string
	lockdown        hostlockdown.Status
	// hostCARoots holds the DER roots that Config.HostCACerts copies into the
	// guest. New reads them before the lockdown.
	hostCARoots [][]byte
	// forwards holds the port forwards that initNetstack bound, in rule order:
	// the caller list, then the ports that PublishAll added.
	forwards     []PortForward
	ckptFiles    *checkpointBundleFiles
	cleanCkptDir string
	absCkptDir   string
	// docs/components/sandbox.md Section 2.6 restates the order below.
	// Lock order: opMu -> mountOpMu / ckptMu -> resourceMu -> mu -> execMu / rpcMountsMu.
	opMu                 sync.RWMutex
	mountOpMu            sync.Mutex
	ckptMu               sync.Mutex
	resourceMu           sync.Mutex
	kernelReady          chan struct{}
	kernelReadyOnce      sync.Once
	runDone              chan struct{}
	runDoneOnce          sync.Once
	runStarted           bool
	activeKernel         *kernel.Kernel
	runningKernel        *kernel.Kernel
	activeWatchdog       *watchdog.Watchdog
	kernelStartDone      chan struct{}
	kernelExited         bool
	stdioQuiescers       []saveQuiescer
	checkpointStopped    atomic.Bool
	restoredKernel       *kernel.Kernel
	restoredStdio        *restoreStdioCollector
	detachDebugLog       func()
	startedAt            time.Time
	events               *eventHub
	controlSrv           *control.Server
	controlDrain         <-chan struct{} // protected by mu
	execMu               sync.Mutex
	execReserved         int
	execSessions         map[int32]*execSession
	nextStdioMinor       atomic.Uint32
	userPaused           bool
	userPauseQuiesced    bool
	userPauseIOUring     bool // Pause holds io_uring quiesced.
	liveMemoryBytes      atomic.Int64
	liveMemoryLimit      atomic.Uint64
	liveMemoryIntNS      atomic.Int64
	liveMemoryRefreshNS  atomic.Int64
	liveMemoryWake       chan struct{}
	rpcMountsMu          sync.Mutex
	rpcMounts            map[string]*rpcMountEntry
	unixFwdMu            sync.Mutex
	unixForwards         map[string]*activeUnixForward
	pendingUnixConns     map[uint64]*pendingUnixConn
	dialedUnixConns      map[*unixEndpointConn]struct{}
	dialedUnixIO         sync.WaitGroup
	unixClosed           bool
	unixCloseCh          chan struct{}
	unixRelayWG          sync.WaitGroup
	nextUnixConnID       atomic.Uint64
	initWorkDir          string
	initHomeDir          string
	shmImporter          *shm.Importer
	rootNetNS            *inet.Namespace
	boundExts            []boundExtEntry
	extHelpers           []*HelperProcess
	extRecvMsgFDs        []int
	extDevices           deviceGrants
	extSysfsTopologies   []sys.TopologyAddition
	extCheckpointBlocked bool
	extCheckpointReason  string
	extStopTimeout       time.Duration
	streamAbort          atomic.Bool
	stopping             bool          // protected by mu: terminal shutdown started; rejects new Pause
	stopActive           bool          // protected by mu: single-flight Close stop goroutine started
	stopDone             chan struct{} // protected by mu
	closing              bool
	closed               bool
	closeAttempt         *closeAttempt
	closeErr             error

	// inputTouch is the touch screen and the rate limit of input.touch. The
	// zero value is ready for use.
	inputTouch inputTouch
}

type closeAttempt struct {
	done chan struct{}
	err  error
}

func (s *Sandbox) controlListener() net.Listener {
	if s.cfg.ControlListener != nil {
		return s.cfg.ControlListener
	}
	return s.cfg.CheckpointListener
}

func (s *Sandbox) initControlState() {
	s.startedAt = time.Now()
	s.events = newEventHub()
	s.execSessions = make(map[int32]*execSession)
	s.nextStdioMinor.Store(3)
	s.liveMemoryBytes.Store(s.cfg.Resources.MemoryBytes)
	s.liveMemoryWake = make(chan struct{}, 1)
	s.rpcMounts = make(map[string]*rpcMountEntry)
	s.unixForwards = make(map[string]*activeUnixForward)
	s.pendingUnixConns = make(map[uint64]*pendingUnixConn)
	s.dialedUnixConns = make(map[*unixEndpointConn]struct{})
	s.unixCloseCh = make(chan struct{})
	if cwd, err := os.Getwd(); err == nil {
		s.initWorkDir = filepath.Clean(cwd)
	}
	if home, err := os.UserHomeDir(); err == nil {
		s.initHomeDir = filepath.Clean(home)
	}
	if dir := strings.TrimSpace(s.cfg.CheckpointDir); dir != "" {
		s.cleanCkptDir = filepath.Clean(dir)
		if abs, err := filepath.Abs(s.cleanCkptDir); err == nil {
			s.absCkptDir = filepath.Clean(abs)
		}
	}
}

func (s *Sandbox) validateCheckpointDir(reqDir string) error {
	if s.cleanCkptDir == "" {
		return control.NewError(control.CodeInvalidArgument, "sandbox was started without -checkpoint-dir")
	}
	trimmed := strings.TrimSpace(reqDir)
	if trimmed == "" {
		return nil
	}
	reqClean := filepath.Clean(trimmed)
	if reqClean == s.cleanCkptDir || (s.absCkptDir != "" && reqClean == s.absCkptDir) {
		return nil
	}
	return control.NewErrorf(control.CodeInvalidArgument, "checkpoint directory %q does not match pre-opened -checkpoint-dir %q", trimmed, s.cleanCkptDir)
}

// New initializes a Sandbox. It opens the execution platform, the EROFS layer
// handles, the os.Root of every bind and volume mount, the network sockets, and the kernel
// MemoryFile, then locks down the host process unless
// Config.DisableHostLockdown is set. Every host handle exists before the
// lockdown call because the lockdown denies new host file opens.
//
// New takes ownership of Config.CheckpointListener, Config.ControlListener,
// Config.LinkConn, and every Config.ExtraLinks[i].Conn on every call. When New
// fails, it closes them.
func New(ctx context.Context, cfg Config) (_ *Sandbox, retErr error) {
	initRuntimeGlobals()
	var sb *Sandbox
	if len(cfg.ExtraLinks) > 0 {
		extraConns := make([]net.Conn, len(cfg.ExtraLinks))
		for i, ln := range cfg.ExtraLinks {
			extraConns[i] = ln.Conn
		}
		defer func() {
			if retErr != nil {
				transferred := 0
				if sb != nil {
					transferred = sb.extraLinkConnsTransferred
				}
				closeExtraLinkConns(extraConns, transferred, cfg.LinkConn)
			}
		}()
	}
	if linkConn := cfg.LinkConn; linkConn != nil {
		defer func() {
			if retErr != nil && (sb == nil || !sb.linkConnTransferred) {
				_ = linkConn.Close()
			}
		}()
	}
	if ln := cfg.ControlListener; ln != nil {
		defer func() {
			if retErr != nil {
				_ = ln.Close()
			}
		}()
	}
	if ln := cfg.CheckpointListener; ln != nil && ln != cfg.ControlListener {
		defer func() {
			if retErr != nil {
				_ = ln.Close()
			}
		}()
	}
	if err := cfg.normalize(); err != nil {
		return nil, err
	}
	if len(cfg.ServeMounts) > 0 {
		return nil, fmt.Errorf("%w: ServeMounts is supported only with Restore", ErrInvalidConfig)
	}
	if err := validateConfigExtensions(cfg, false); err != nil {
		return nil, err
	}

	sb = &Sandbox{
		cfg:            cfg,
		kernelReady:    make(chan struct{}),
		runDone:        make(chan struct{}),
		detachDebugLog: attachDebugLogSink(cfg.DebugLog),
	}
	cleanup := func(cause error) (*Sandbox, error) {
		return nil, errors.Join(cause, sb.Close())
	}
	// Reserve process lockdown ownership before any other host setup or
	// extension callback when an extension may spawn helpers.
	if extensionsNeedHelperSpawn(sandboxExtensions(cfg, sb)) {
		if err := sb.reserveProcessLockdownOwnership(); err != nil {
			return cleanup(err)
		}
	}
	applyHostMemoryDefaults()
	sb.initControlState()
	if err := sb.captureHostIdentity(); err != nil {
		return cleanup(err)
	}
	if cfg.HostCACerts {
		roots, err := hostcerts.Collect(ctx, cfg.Warnings)
		if err != nil {
			return cleanup(fmt.Errorf("gvx: read the host root certificates: %w", err))
		}
		sb.hostCARoots = roots
	}

	allowUnconfined := cfg.AllowUnconfinedSystrap || os.Getenv("GVX_ALLOW_NO_HYPERVISOR") == "1"
	opened, err := openPlatform(cfg.Platform, !cfg.DisableHostLockdown, allowUnconfined)
	if err != nil {
		return cleanup(err)
	}
	sb.plat = opened.plat
	sb.platName = opened.name
	sb.fallbackFrom = opened.fallbackFrom
	sb.featureSet, err = restrictToCPUProfile(guestFeatureSet(sb.plat), cfg.CPUProfile)
	if err != nil {
		return cleanup(err)
	}
	sb.bootClocks = sb.newBootClocks()

	if err := sb.openExtensions(ctx); err != nil {
		return cleanup(err)
	}

	if err := sb.initOCILayers(ctx); err != nil {
		return cleanup(err)
	}

	if err := sb.openMounts(); err != nil {
		return cleanup(err)
	}

	if err := sb.initNetstack(); err != nil {
		return cleanup(err)
	}

	mf, err := createKernelMemoryFile(0, 0, sb.platName == "systrap")
	if err != nil {
		return cleanup(err)
	}
	sb.memFile = mf
	sb.attachChunkMemory()

	if cfg.CheckpointDir != "" {
		cf, err := openCheckpointBundleFiles(cfg.CheckpointDir)
		if err != nil {
			return cleanup(err)
		}
		sb.ckptFiles = cf
	}

	if !cfg.DisableHostLockdown {
		warmHostTHP()
		if cfg.AllowBindAttach {
			hostfs.WarmWatchLimit()
		}
		st, err := sb.applyHostLockdown()
		if err != nil {
			return cleanup(fmt.Errorf("gvx: apply host lockdown: %w", err))
		}
		sb.lockdown = st
		installHostLockdownBridges()
		if tb, ok := sb.plat.(interface{ SetThreadInit(func() error) }); ok {
			tb.SetThreadInit(hostlockdown.BindThread)
		}
	} else if sb.hasExtensionLockdownState() && isProcessLockedDownSynced() {
		if extErr := sb.verifyActiveExtensionLockdown(); extErr != nil {
			return cleanup(extErr)
		}
	}

	return sb, nil
}

// ErrPlatformUnavailable reports that the requested execution backend has no
// implementation on the current host.
var ErrPlatformUnavailable = errors.New("gvx: execution platform unavailable")

// opener starts one execution backend and returns it with its name.
type opener func() (platform.Platform, string, error)

// openedPlatform is an execution backend that is running.
type openedPlatform struct {
	plat platform.Platform
	name string
	// fallbackFrom is the error of the hardware backend when PlatformAuto fell
	// back. It is nil in every other case.
	fallbackFrom error
}

// openPlatform opens the requested backend. PlatformAuto prefers the hardware
// hypervisor of the host OS on Windows and macOS, and uses upstream systrap on
// Linux and Android. On Windows, PlatformAuto falls back to systrap only when
// allowUnconfinedSystrap is true; otherwise it returns an error wrapping
// ErrPlatformUnavailable. An explicit PlatformSystrap or PlatformKVM opens that
// engine directly. The lockdown argument binds Windows vCPU threads to the
// restricted token and lets Linux KVM defer SYS_MMAP trapping until host
// lockdown seals subprocess creation.
func openPlatform(requested PlatformType, lockdown, allowUnconfinedSystrap bool) (openedPlatform, error) {
	hardware := func() (platform.Platform, string, error) {
		return nil, "", fmt.Errorf("%w: no hypervisor backend for %s", ErrPlatformUnavailable, runtime.GOOS)
	}
	single := func(o opener) (openedPlatform, error) {
		p, name, err := o()
		return openedPlatform{plat: p, name: name}, err
	}
	switch runtime.GOOS {
	case "windows":
		hardware = func() (platform.Platform, string, error) { return openWHPX(lockdown) }
	case "darwin":
		hardware = openHVF
	}
	switch requested {
	case PlatformWHPX:
		return single(func() (platform.Platform, string, error) { return openWHPX(lockdown) })
	case PlatformHVF:
		return single(openHVF)
	case PlatformSystrap:
		p, err := single(openSystrap)
		if err != nil {
			if hint := platformFailureHint(runtime.GOOS, err); hint != "" {
				return openedPlatform{}, fmt.Errorf("%w (%s)", err, hint)
			}
		}
		return p, err
	case PlatformKVM:
		return single(func() (platform.Platform, string, error) { return openKVM(lockdown) })
	case PlatformAuto:
		return openPlatformAuto(runtime.GOOS, hardware, openSystrap, allowUnconfinedSystrap)
	default:
		return openedPlatform{}, fmt.Errorf("%w: unknown platform %q", ErrInvalidConfig, requested)
	}
}

// openPlatformAuto selects the default backend for PlatformAuto on goos.
// Linux and Android use upstream systrap directly without probing KVM or
// emitting a fallback warning; callers opt into KVM via PlatformKVM.
func openPlatformAuto(goos string, hardware, fallback opener, allowUnconfinedSystrap bool) (openedPlatform, error) {
	if goos == "linux" || goos == "android" {
		p, name, err := fallback()
		if err != nil {
			if hint := platformFailureHint(goos, err); hint != "" {
				return openedPlatform{}, fmt.Errorf("%w (%s)", err, hint)
			}
			return openedPlatform{}, err
		}
		return openedPlatform{plat: p, name: name}, nil
	}
	return openAutoForOS(goos, hardware, fallback, allowUnconfinedSystrap)
}

// openAuto starts the hardware backend and falls back to the fallback backend
// when the hardware backend fails on a host whose fallback confines syscalls.
func openAuto(hardware, fallback opener) (openedPlatform, error) {
	return openAutoForOS("linux", hardware, fallback, true)
}

// openAutoForOS implements PlatformAuto for goos. On Windows, fallback to
// systrap requires allowUnconfinedSystrap because Windows offers no kernel
// syscall trap for stub processes.
func openAutoForOS(goos string, hardware, fallback opener, allowUnconfinedSystrap bool) (openedPlatform, error) {
	return openAutoForOSWithHint(goos, hardware, fallback, allowUnconfinedSystrap, platformFailureHint)
}

func openAutoForOSWithHint(goos string, hardware, fallback opener, allowUnconfinedSystrap bool, hintFn func(string, error) string) (openedPlatform, error) {
	p, name, hwErr := hardware()
	if hwErr == nil {
		return openedPlatform{plat: p, name: name}, nil
	}
	if goos == "windows" && !allowUnconfinedSystrap {
		msg := "gvx: Windows Hypervisor Platform (whpx) is unavailable and Windows systrap lacks hardware or kernel syscall isolation; enable whpx or set Config.AllowUnconfinedSystrap (-allow-unconfined-systrap)"
		if hint := hintFn(goos, hwErr); hint != "" {
			msg += " (" + hint + ")"
		}
		return openedPlatform{}, fmt.Errorf("%s: %w", msg, errors.Join(ErrPlatformUnavailable, hwErr))
	}
	p, name, fbErr := fallback()
	if fbErr == nil {
		return openedPlatform{plat: p, name: name, fallbackFrom: hwErr}, nil
	}
	if hint := hintFn(goos, fbErr); hint != "" {
		return openedPlatform{}, fmt.Errorf("gvx: no execution backend available (%s): %w", hint, errors.Join(hwErr, fbErr))
	}
	return openedPlatform{}, fmt.Errorf("gvx: no execution backend available: %w", errors.Join(hwErr, fbErr))
}

// openWHPX opens the Windows Hypervisor Platform backend. With lockdown on,
// every vCPU thread binds the restricted token of hostlockdown.Apply before it
// runs guest code.
func openWHPX(lockdown bool) (platform.Platform, string, error) {
	var opts whpx.Options
	if lockdown {
		opts.ThreadInit = hostlockdown.BindThread
	}
	p, err := whpx.NewWithOptions(opts)
	if err != nil {
		return nil, "", fmt.Errorf("gvx: open %s backend: %w", whpx.PlatformName, err)
	}
	return p, whpx.PlatformName, nil
}

func openHVF() (platform.Platform, string, error) {
	p, err := hvf.New()
	if err != nil {
		return nil, "", fmt.Errorf("gvx: open %s backend: %w", hvf.PlatformName, err)
	}
	return p, hvf.PlatformName, nil
}

// lockdownOptions maps the network mode to the host lockdown profile. NAT
// needs arbitrary outbound dials. WireGuard needs only its pre-bound UDP
// socket to reach the peer port. The none mode gets no outbound access.
func (s *Sandbox) lockdownOptions() hostlockdown.Options {
	var ttyPath string
	if s.cfg.TTY || isHostTerminalReader(s.cfg.Stdin) {
		ttyPath = hostTerminalPath(s.cfg.Stdin, s.cfg.Stdout)
	}
	opts := hostlockdown.Options{
		CPUQuotaMillis:       s.cfg.Resources.CPUMillis,
		Mounts:               append(s.hostMounts(), s.extensionDeviceMounts()...),
		AllowOutboundNet:     s.cfg.NetworkMode == NetModeNAT,
		PrewarmNetwork:       s.cfg.NetworkMode == NetModeLink,
		AllowBindAttach:      s.cfg.AllowBindAttach,
		TTYPath:              ttyPath,
		InstallSyscallFilter: s.syscallFilter(),
	}
	if s.portForwarder != nil {
		for _, r := range s.portForwarder.BoundRules() {
			if r.Proto == "tcp" || r.Proto == "unix" {
				opts.PreboundListeners++
			}
		}
	}
	if s.cfg.NetworkMode == NetModeNAT {
		var allowedBindAddrs []string
		for _, ip := range s.cfg.DynamicPortAddrs {
			if !slices.Contains(allowedBindAddrs, ip) {
				allowedBindAddrs = append(allowedBindAddrs, ip)
			}
		}
		if s.cfg.AutoPublishPorts && s.cfg.AutoPublishAddr != "" && !slices.Contains(allowedBindAddrs, s.cfg.AutoPublishAddr) {
			allowedBindAddrs = append(allowedBindAddrs, s.cfg.AutoPublishAddr)
		}
		if s.cfg.AutoPublishPorts || s.cfg.DynamicPorts || len(allowedBindAddrs) > 0 {
			opts.AllowLoopbackBind = s.cfg.AutoPublishPorts || s.cfg.DynamicPorts
			opts.AllowedBindAddrs = allowedBindAddrs
			opts.DynamicListeners = s.cfg.Tuning.Int(tuning.ForwardMaxDynamicPorts)
		}
	}
	if s.controlListener() != nil {
		opts.PreboundListeners++
	}
	if s.cfg.NetworkMode == NetModeWireGuard && s.wgPeerPort != 0 {
		opts.OutboundUDPPorts = []uint16{s.wgPeerPort}
	}
	return opts
}

// PlatformName returns the active platform backend name ("whpx", "hvf", "kvm",
// or "systrap").
func (s *Sandbox) PlatformName() string {
	return s.platName
}

// FallbackReason explains why PlatformAuto chose the systrap engine instead of
// the hardware hypervisor. It returns an empty string when the hardware backend
// runs, or when the caller named the platform. The text includes the way to fix
// the cause when the cause is known.
func (s *Sandbox) FallbackReason() string {
	if s.fallbackFrom == nil {
		return ""
	}
	reason := s.fallbackFrom.Error()
	if hint := platformFailureHint(runtime.GOOS, s.fallbackFrom); hint != "" {
		reason += "; " + hint
	}
	return reason
}

// platformFailureHint returns the step that fixes a failure of an execution
// backend, or an empty string when the cause is not one that gvx can name.
func platformFailureHint(goos string, err error) string {
	if err == nil {
		return ""
	}
	text := err.Error()
	switch goos {
	case "windows":
		if errors.Is(err, whpx.ErrUnsupported) {
			return "enable the Windows feature \"Windows Hypervisor Platform\" and restart, or pass -allow-unconfined-systrap or -platform=systrap"
		}
	case "darwin":
		switch {
		case strings.Contains(text, "HV_DENIED"), strings.Contains(text, "HV_ERROR"):
			return "sign the binary with the hypervisor entitlement: codesign --sign - --entitlements entitlements.plist --force <binary>"
		case strings.Contains(text, "HV_UNSUPPORTED"), strings.Contains(text, "HV_NO_DEVICE"):
			return "this host has no hypervisor, which is the case in a virtual machine without nested virtualization"
		}
	case "linux":
		if !isLinuxSystrapPermissionError(err) {
			return ""
		}
		apparmor, ptraceScope := readLinuxSystrapContext()
		return linuxSystrapFailureHint(err, apparmor, ptraceScope)
	}
	return ""
}

// isLinuxSystrapPermissionError reports whether err looks like a Linux systrap
// startup failure caused by signal or ptrace confinement.
func isLinuxSystrapPermissionError(err error) bool {
	if err == nil {
		return false
	}
	lower := strings.ToLower(err.Error())
	if strings.Contains(lower, "gvx: kvm backend") || strings.Contains(lower, "/dev/kvm") {
		return false
	}
	if errors.Is(err, os.ErrPermission) {
		return true
	}
	return strings.Contains(lower, "ptrace") ||
		strings.Contains(lower, "subprocess died") ||
		strings.Contains(lower, "operation not permitted") ||
		strings.Contains(lower, "permission denied")
}

// linuxSystrapFailureHint translates the active Linux AppArmor label and
// kernel.yama.ptrace_scope value into a remediation hint when systrap startup
// fails due to signal or ptrace denial.
func linuxSystrapFailureHint(err error, apparmorLabel string, ptraceScope int) string {
	if !isLinuxSystrapPermissionError(err) {
		return ""
	}
	var hints []string
	if profile, stackedUnconfined, enforcing := parseEnforcingAppArmorLabel(apparmorLabel); enforcing {
		switch {
		case stackedUnconfined:
			hints = append(hints, fmt.Sprintf(
				"stacked AppArmor profile %q may deny intra-container signals and ptrace; upgrade containerd (PR #14487) or Docker Engine, or run with AppArmor unconfined",
				profile,
			))
		case strings.Contains(profile, "//&"):
			hints = append(hints, fmt.Sprintf(
				"stacked AppArmor profile %q may deny systrap signals or ptrace; allow intra-container signal/ptrace or run with AppArmor unconfined",
				profile,
			))
		default:
			hints = append(hints, fmt.Sprintf(
				"AppArmor profile %q may deny systrap signals or ptrace; allow intra-container signal/ptrace or run with AppArmor unconfined",
				profile,
			))
		}
	}
	if ptraceScope >= 2 {
		hints = append(hints, fmt.Sprintf(
			"kernel.yama.ptrace_scope=%d blocks unprivileged systrap ptrace; set it to 0 or 1",
			ptraceScope,
		))
	}
	return strings.Join(hints, "; ")
}

// splitAppArmorMode splits a single AppArmor label or stack component of the
// form "<name> (<mode>)" into name and mode. It returns ok=false when no
// trailing mode suffix exists.
func splitAppArmorMode(s string) (name, mode string, ok bool) {
	if !strings.HasSuffix(s, ")") {
		return s, "", false
	}
	idx := strings.LastIndex(s, " (")
	if idx <= 0 {
		return s, "", false
	}
	return strings.TrimSpace(s[:idx]), strings.TrimSpace(s[idx+2 : len(s)-1]), true
}

// isNonEnforcingAppArmorMode reports whether mode is an AppArmor mode that
// does not block signals or ptrace.
func isNonEnforcingAppArmorMode(mode string) bool {
	return mode == "complain" || mode == "unconfined"
}

// parseEnforcingAppArmorLabel parses a Linux /proc/self/attr/apparmor/current
// label and reports whether at least one profile component is enforcing.
// Confined labels from aa_getprocattr always include a trailing "(<mode>)";
// labels without a mode suffix (such as "unconfined" or SELinux contexts)
// report enforcing=false.
func parseEnforcingAppArmorLabel(raw string) (profile string, stackedUnconfined, enforcing bool) {
	s := strings.Trim(raw, " \t\r\n\x00")
	if s == "" || s == "unconfined" {
		return "", false, false
	}
	// Uniform label-wide mode: "<profile> (<mode>)" or "<p1>//&<p2> (<mode>)".
	// Only treat trailing "(<mode>)" as label-wide when no earlier stack
	// component carries its own "(<mode>)".
	lastStack := strings.LastIndex(s, "//&")
	if strings.HasSuffix(s, ")") {
		if idx := strings.LastIndex(s, " ("); idx > 0 && idx > lastStack {
			name := strings.TrimSpace(s[:idx])
			if lastStack < 0 || !strings.Contains(name, " (") {
				mode := strings.TrimSpace(s[idx+2 : len(s)-1])
				if name == "" || name == "unconfined" || isNonEnforcingAppArmorMode(mode) {
					return "", false, false
				}
				return name, hasStackedUnconfined(name), true
			}
		}
	}
	if lastStack < 0 {
		return "", false, false
	}
	// Mixed-mode stack: "<p1> (<m1>)//&<p2> (<m2>)".
	parts := strings.Split(s, "//&")
	names := make([]string, 0, len(parts))
	for _, part := range parts {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		if part == "unconfined" {
			names = append(names, part)
			continue
		}
		name, mode, ok := splitAppArmorMode(part)
		if !ok {
			return "", false, false
		}
		names = append(names, name)
		if name != "unconfined" && !isNonEnforcingAppArmorMode(mode) {
			enforcing = true
		}
	}
	if !enforcing {
		return "", false, false
	}
	joined := strings.Join(names, "//&")
	return joined, hasStackedUnconfined(joined), true
}

func hasStackedUnconfined(profile string) bool {
	if !strings.Contains(profile, "//&") {
		return false
	}
	for _, part := range strings.Split(profile, "//&") {
		if strings.TrimSpace(part) == "unconfined" {
			return true
		}
	}
	return false
}

// readLinuxSystrapContext inspects the host AppArmor profile and Yama
// ptrace_scope before lockdown. Non-Linux hosts (including Android) and
// already locked-down processes return empty/unknown values without opening
// procfs.
func readLinuxSystrapContext() (apparmorLabel string, ptraceScope int) {
	ptraceScope = -1
	if runtime.GOOS != "linux" || hostlockdown.IsLockedDown() {
		return "", ptraceScope
	}
	if raw, err := os.ReadFile("/proc/self/attr/apparmor/current"); err == nil {
		apparmorLabel = strings.Trim(string(raw), " \t\r\n\x00")
	} else if errors.Is(err, os.ErrNotExist) {
		if enabled, err := os.ReadFile("/sys/module/apparmor/parameters/enabled"); err == nil && strings.HasPrefix(strings.TrimSpace(string(enabled)), "Y") {
			if raw, err := os.ReadFile("/proc/self/attr/current"); err == nil {
				apparmorLabel = strings.Trim(string(raw), " \t\r\n\x00")
			}
		}
	}
	if raw, err := os.ReadFile("/proc/sys/kernel/yama/ptrace_scope"); err == nil {
		if v, err := strconv.Atoi(strings.Trim(string(raw), " \t\r\n\x00")); err == nil {
			ptraceScope = v
		}
	}
	return apparmorLabel, ptraceScope
}

// SyscallIsolationMode classifies how the active backend intercepts guest
// system calls.
type SyscallIsolationMode string

const (
	// SyscallIsolationHardware intercepts guest execution in a hardware
	// hypervisor partition (whpx, hvf, or kvm).
	SyscallIsolationHardware SyscallIsolationMode = "hardware"
	// SyscallIsolationKernel intercepts every unpatched guest syscall in the
	// host kernel via seccomp user notification (Linux systrap).
	SyscallIsolationKernel SyscallIsolationMode = "kernel"
	// SyscallIsolationUserModePatch rewrites syscall sites in user mode under a
	// restricted token and job object without a host kernel syscall trap
	// (Windows systrap).
	SyscallIsolationUserModePatch SyscallIsolationMode = "usermode-patch"
)

// SecurityPosture summarizes the guest syscall isolation boundary and host
// process containment of a Sandbox.
type SecurityPosture struct {
	// Platform is the active backend name ("whpx", "hvf", "kvm", or "systrap").
	Platform string
	// SyscallIsolation classifies the syscall interception boundary.
	SyscallIsolation SyscallIsolationMode
	// HardwareOrKernelSyscallIsolation is true when a hardware hypervisor or
	// host kernel filter intercepts unpatched guest system calls. It is false
	// on Windows systrap.
	HardwareOrKernelSyscallIsolation bool
	// Lockdown reports the host process containment that New enforced.
	Lockdown hostlockdown.Status
}

// SecurityPosture reports the syscall isolation boundary and host containment
// of the Sandbox.
func (s *Sandbox) SecurityPosture() SecurityPosture {
	return securityPostureFor(runtime.GOOS, s.platName, s.lockdown)
}

func securityPostureFor(goos, platName string, lockdown hostlockdown.Status) SecurityPosture {
	posture := SecurityPosture{
		Platform: platName,
		Lockdown: lockdown,
	}
	switch platName {
	case "whpx", "hvf", "kvm":
		posture.SyscallIsolation = SyscallIsolationHardware
		posture.HardwareOrKernelSyscallIsolation = true
	case "systrap":
		if goos == "windows" {
			posture.SyscallIsolation = SyscallIsolationUserModePatch
			posture.HardwareOrKernelSyscallIsolation = false
		} else {
			posture.SyscallIsolation = SyscallIsolationKernel
			posture.HardwareOrKernelSyscallIsolation = true
		}
	}
	return posture
}

// LockdownStatus reports the host containment that New enforced. The zero
// Status means that Config.DisableHostLockdown skipped the lockdown.
func (s *Sandbox) LockdownStatus() hostlockdown.Status {
	return s.lockdown
}

// Stack returns the Sandbox's pure-Go Netstack instance.
func (s *Sandbox) Stack() *stack.Stack {
	return s.netStack
}

// Workspace returns the hostfs.Workspace handle of the mount at /workspace. It
// returns nil when no bind or volume mount uses /workspace.
func (s *Sandbox) Workspace() *hostfs.Workspace {
	return s.workspace
}

// LayerHandles returns the pre-opened read-only EROFS HostHandles.
func (s *Sandbox) LayerHandles() []*fd.HostHandle {
	return s.layerHandles
}

// PublishedPort is one host port or Unix socket that forwards into the guest.
type PublishedPort struct {
	GuestPort uint16
	Protocol  string // "tcp", "udp", or "unix"
	HostAddr  string // the bind address, such as "127.0.0.1"
	HostPort  uint16 // the port that the host socket really uses

	// HostSocket is the path of the host Unix socket of the forward. When it
	// is set, HostAddr and HostPort are unused.
	HostSocket string

	// GuestSocket is the absolute path of the target Unix stream socket inside
	// the guest VFS. When it is set, GuestPort is unused and Protocol is "unix".
	GuestSocket string
}

// PublishedPorts lists the bound port forwards, in rule order: the forwards of
// Config.PortForwards first, then the image ports that Config.PublishAll added,
// and then active dynamic ports from Config.AutoPublishPorts. A forward with
// host port zero shows the free port that the host chose. It is empty before
// New binds the sockets, or when no port or Unix socket forward is configured.
func (s *Sandbox) PublishedPorts() []PublishedPort {
	if s.portForwarder == nil {
		return nil
	}
	rules := s.portForwarder.BoundRules()
	out := make([]PublishedPort, 0, len(rules))
	for _, r := range rules {
		out = append(out, PublishedPort{
			GuestPort:   r.GuestPort,
			Protocol:    r.Proto,
			HostAddr:    r.HostIP,
			HostPort:    r.HostPort,
			HostSocket:  r.HostSocket,
			GuestSocket: r.GuestSocket,
		})
	}
	return out
}

// effectivePortForwards returns Config.PortForwards followed by one forward to
// a free port of 127.0.0.1 for each image port that Config.PublishAll adds. A
// port that Config.PortForwards already forwards stays as the caller wrote it.
func (s *Sandbox) effectivePortForwards() []PortForward {
	out := append([]PortForward(nil), s.cfg.PortForwards...)
	if !s.cfg.PublishAll || s.resolvedImg == nil || s.cfg.NetworkMode != NetModeNAT {
		return out
	}
	forwarded := make(map[string]bool, len(out))
	for _, f := range out {
		if f.GuestSocket != "" {
			continue
		}
		forwarded[fmt.Sprintf("%d/%s", f.GuestPort, f.Protocol)] = true
	}
	for _, p := range s.resolvedImg.Config.ExposedPortList() {
		if key := fmt.Sprintf("%d/%s", p.Port, p.Protocol); !forwarded[key] {
			out = append(out, PortForward{GuestPort: p.Port, Protocol: p.Protocol, BindAddress: "127.0.0.1"})
		}
	}
	return out
}

// LimitReport says which resource limits of Config.Resources the sandbox enforces.
type LimitReport struct {
	// Memory is true when the sandbox kills a guest that passes the memory limit.
	Memory bool
	// CPUCount is true when the guest sees only the CPUs of the quota.
	CPUCount bool
	// CPUTime is true when the sandbox caps guest CPU time via the Sentry root
	// CPU bandwidth throttler or the host OS.
	CPUTime bool
}

// Limits reports how the sandbox enforces Config.Resources. A limit that the
// Config does not set is false.
func (s *Sandbox) Limits() LimitReport {
	return LimitReport{
		Memory:   s.cfg.Resources.MemoryBytes > 0,
		CPUCount: s.cfg.Resources.CPUMillis > 0,
		CPUTime:  s.cfg.Resources.CPUMillis > 0 || s.lockdown.CPUQuotaEnforced,
	}
}

// BoundPort returns the bound host TCP/UDP port for the idx-th PortForward rule.
func (s *Sandbox) BoundPort(idx int) int {
	if s.portForwarder == nil {
		return 0
	}
	rules := s.portForwarder.BoundRules()
	if idx < 0 || idx >= len(rules) {
		return 0
	}
	return int(rules[idx].HostPort)
}

// Wait executes the sandboxed guest process and waits for completion.
func (s *Sandbox) Wait(ctx context.Context) (int, error) {
	return s.Run(ctx)
}

// Run executes the configured Linux ELF64 binary or OCI container command
// inside the Sentry kernel and returns its Linux exit code.
func (s *Sandbox) Run(ctx context.Context) (int, error) {
	s.mu.Lock()
	if s.closing || s.closed {
		s.mu.Unlock()
		return 1, ErrSandboxClosing
	}
	if s.runStarted {
		s.mu.Unlock()
		return 1, errRunConsumed
	}
	s.runStarted = true
	s.mu.Unlock()

	if s.portForwarder != nil {
		s.portForwarder.Start(s.netStack)
	}
	if s.hasRestoredKernel() {
		return s.runRestoredKernel(ctx)
	}
	return s.runWithKernel(ctx, s.cfg.Argv)
}

// Close releases all host handles owned by the Sandbox: port forwarders,
// WireGuard endpoint, Netstack, the os.Root of every mount, EROFS layer handles, and
// the hypervisor platform.
//
// When the guest kernel does not stop in time, Close keeps those resources,
// stops the control endpoints, and returns an error. The Sandbox then stays
// open but rejects Pause and Checkpoint. Call Close again to finish.
func (s *Sandbox) Close() error {
	s.streamAbort.Store(true)
	s.mu.Lock()
	if s.closing {
		attempt := s.closeAttempt
		s.mu.Unlock()
		if attempt != nil {
			<-attempt.done
			return attempt.err
		}
		s.mu.Lock()
		err := s.closeErr
		s.mu.Unlock()
		return err
	}
	if s.closed {
		err := s.closeErr
		s.mu.Unlock()
		return err
	}
	attempt := &closeAttempt{done: make(chan struct{})}
	s.closing = true
	s.stopping = true
	s.closeAttempt = attempt
	stopTimeout := s.extStopTimeout
	if !s.runStarted {
		// Run can never start once Close enters with !runStarted. Signal
		// startup waiters on runDone before draining ServeControl.
		s.closeRunDone()
	}
	// The built-in extensions hold no host resource and stop no kernel. A sandbox
	// whose only bound extensions are built in keeps the legacy Close.
	if hasUserExtension(s.boundExts) {
		s.mu.Unlock()
		return s.closeWithExtensions(attempt, stopTimeout)
	}
	// A Run in progress owns the kernel, the MemoryFile, and io_uring until it
	// returns. Stop it first; on timeout keep every resource so a second
	// Close can retry and join the same stop.
	if s.runStarted {
		s.mu.Unlock()
		if err := s.stopRunForClose(stopTimeout); err != nil {
			// A control handler blocked in a stalled write can hold ckptMu
			// and keep the kernel from stopping. Stop accepting and cancel
			// the control endpoints without joining blocked handlers, as
			// closeWithExtensions does, so a retried Close can finish.
			err = errors.Join(append([]error{err}, s.beginCloseControlEndpoints()...)...)
			s.mu.Lock()
			s.closing = false
			s.closeErr = err
			s.mu.Unlock()
			attempt.err = err
			close(attempt.done)
			return err
		}
		s.mu.Lock()
	}
	s.closed = true
	s.closeErr = nil
	defer func() {
		err := s.closeErr
		s.closing = false
		s.mu.Unlock()
		attempt.err = err
		close(attempt.done)
	}()

	s.mu.Unlock()
	errs := s.closeControlEndpoints()
	s.closeRPCMounts()
	s.closeUnixForwards()
	if extErr := s.closeBoundExtensions(true); extErr != nil {
		errs = append(errs, extErr)
	}
	s.mu.Lock()

	if s.restoredKernel != nil {
		iouring.Shutdown(s.restoredKernel.SupervisorContext(), s.restoredKernel)
		if tk := s.restoredKernel.Timekeeper(); tk != nil {
			tk.Destroy()
		}
		s.restoredKernel = nil
	}
	s.rootNetNS = nil

	if s.netStack != nil {
		// Stack.Close leaves the link endpoints open. Close the links that
		// the guest created, such as wireguard devices, in every network
		// mode.
		netstack.RemoveRegisteredLinks(s.netStack)
	}

	if s.ckptFiles != nil {
		if err := s.ckptFiles.Close(); err != nil {
			errs = append(errs, err)
		}
		s.ckptFiles = nil
	}

	s.closeServeMounts()

	if s.natPolicy != nil {
		s.natPolicy.Close()
	}
	bw := s.bandwidth
	pf := s.portForwarder
	s.portForwarder = nil
	if bw != nil || pf != nil {
		// Release s.mu before closing bandwidth/portForwarder: queued transfers
		// hold relay buffers until bw stops, and pf.Close waits for
		// relayGuestUnixClient goroutines that acquire s.mu in dialGuestUnix.
		s.mu.Unlock()
		if bw != nil {
			bw.Close()
		}
		if pf != nil {
			if err := pf.Close(); err != nil {
				errs = append(errs, err)
			}
		}
		s.mu.Lock()
	}

	if len(s.extraLinks) > 0 {
		extra := s.extraLinks
		s.extraLinks = nil
		s.mu.Unlock()
		for _, pl := range extra {
			if err := pl.Close(); err != nil {
				errs = append(errs, err)
			}
		}
		s.mu.Lock()
	}

	if s.natForwarder != nil {
		if err := s.natForwarder.Close(); err != nil {
			errs = append(errs, err)
		}
		s.natForwarder = nil
	}

	if s.wgEndpoint != nil {
		if err := s.wgEndpoint.Close(); err != nil {
			errs = append(errs, err)
		}
		s.wgEndpoint = nil
		s.netStack = nil
	}

	if s.packetLink != nil {
		pl := s.packetLink
		s.packetLink = nil
		if s.netStack == pl.Stack() {
			s.netStack = nil
		}
		s.mu.Unlock()
		if err := pl.Close(); err != nil {
			errs = append(errs, err)
		}
		s.mu.Lock()
	}

	if s.netStack != nil {
		s.netStack.Close()
		s.netStack = nil
	}

	if s.plat != nil {
		if closer, ok := s.plat.(io.Closer); ok {
			if err := closer.Close(); err != nil {
				// Flush dirty hostfs metadata before returning early so guest
				// chmod/chown updates survive a platform teardown failure.
				for _, ws := range s.workspaces {
					if ws != nil {
						if syncErr := ws.Sync(); syncErr != nil {
							errs = append(errs, syncErr)
						}
					}
				}
				// Retain backing memory and mounts, but reap helpers and release
				// lockdown ownership on this terminal close. Close cannot retry.
				s.mu.Unlock()
				helperErr := s.closeExtensionHelpers()
				s.mu.Lock()
				s.releaseProcessLockdownOwnership()
				s.closeErr = errors.Join(append(errs, err, helperErr)...)
				return s.closeErr
			}
		}
		s.plat = nil
	}

	if s.shmImporter != nil || len(s.extHelpers) > 0 {
		imp := s.shmImporter
		s.mu.Unlock()
		if imp != nil {
			imp.ReleaseAll()
		}
		if err := s.closeExtensionHelpers(); err != nil {
			errs = append(errs, err)
		}
		s.mu.Lock()
	}

	if err := s.closeMounts(); err != nil {
		errs = append(errs, err)
	}

	for _, hh := range s.layerHandles {
		if err := hh.Close(); err != nil {
			errs = append(errs, err)
		}
	}
	s.layerHandles = nil
	s.layerDigests = nil

	if s.resolvedImg != nil {
		if err := s.resolvedImg.Close(); err != nil {
			errs = append(errs, err)
		}
		s.resolvedImg = nil
	}

	if s.memFile != nil {
		s.memFile.Destroy()
		s.memFile = nil
	}

	if s.runMemFile != nil {
		s.runMemFile.Destroy()
		s.runMemFile = nil
	}

	if s.detachDebugLog != nil {
		s.detachDebugLog()
		s.detachDebugLog = nil
	}

	// Every teardown step and joined helper close has finished. Release only
	// after those resources are inert, including when a step returned an error.
	s.releaseProcessLockdownOwnership()
	s.closeErr = errors.Join(errs...)
	return s.closeErr
}
