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
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"runtime"
	"slices"
	"strings"
	"sync"
	"time"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/gvx/shm"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/hostlockdown"
	"z.gfire.dev/gvx/pkg/log"
	"z.gfire.dev/gvx/pkg/sentry/fsimpl/sys"
	"z.gfire.dev/gvx/pkg/sentry/iouring"
	"z.gfire.dev/gvx/pkg/sentry/socket/netstack"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
)

const defaultExtensionStopTimeout = 30 * time.Second

type boundExtEntry struct {
	name  string
	bound BoundExtension
	// builtin is true for an extension that the sandbox adds itself.
	builtin bool
}

// procLockdownMu serializes hostlockdown.Apply, pre-lockdown opening of
// /proc/self/maps for Linux KVM, pre-lockdown helper launches, and recording
// of process-wide extension grants across concurrent Sandboxes.
var procLockdownMu sync.RWMutex

// Process-wide lockdown grants recorded the first time hostlockdown.Apply
// succeeds in this process. Subsequent Sandboxes in the same process verify
// their extension requirements against these recorded grants.
var (
	extLockdownMu        sync.Mutex
	extLockdownRecvMsgFD map[int]struct{}
	extLockdownDevices   deviceGrants

	liveHelpersMu sync.Mutex
	liveHelpers   map[*HelperProcess]struct{}
)

func registerLiveHelperProcess(hp *HelperProcess) {
	if hp == nil {
		return
	}
	liveHelpersMu.Lock()
	if liveHelpers == nil {
		liveHelpers = make(map[*HelperProcess]struct{})
	}
	liveHelpers[hp] = struct{}{}
	liveHelpersMu.Unlock()
}

func unregisterLiveHelperProcess(hp *HelperProcess) {
	if hp == nil {
		return
	}
	liveHelpersMu.Lock()
	delete(liveHelpers, hp)
	liveHelpersMu.Unlock()
}

func liveExtensionHelperPIDs() []int {
	liveHelpersMu.Lock()
	defer liveHelpersMu.Unlock()
	if len(liveHelpers) == 0 {
		return nil
	}
	pids := make([]int, 0, len(liveHelpers))
	for hp := range liveHelpers {
		if hp == nil {
			continue
		}
		select {
		case <-hp.Done():
			continue
		default:
		}
		if pid := hp.PID(); pid > 0 {
			pids = append(pids, pid)
		}
	}
	return pids
}

func isProcessLockedDownSynced() bool {
	return isProcessLockedDownSyncedWith(hostlockdown.IsLockedDown)
}

func isProcessLockedDownSyncedWith(isLockedFn func() bool) bool {
	procLockdownMu.RLock()
	defer procLockdownMu.RUnlock()
	return isLockedFn()
}

func recordProcessExtensionLockdown(recvMsgFDs []int, devices deviceGrants) {
	extLockdownMu.Lock()
	defer extLockdownMu.Unlock()
	if extLockdownRecvMsgFD != nil {
		return
	}
	m := make(map[int]struct{}, len(recvMsgFDs))
	for _, fd := range recvMsgFDs {
		if fd >= 0 {
			m[fd] = struct{}{}
		}
	}
	extLockdownRecvMsgFD = m
	extLockdownDevices = deviceGrants{
		paths:       slices.Clone(devices.paths),
		nvproxy:     devices.nvproxy,
		nvproxyCaps: devices.nvproxyCaps,
	}
}

// extensionLockdownGrantSatisfied reports whether the lockdown recorded for
// this process already grants req and its validated device grants: every
// RecvMsgFD, every host device path, and every device filter.
func extensionLockdownGrantSatisfied(req ExtensionLockdown, devices deviceGrants) bool {
	if len(req.RecvMsgFDs) == 0 && devices.empty() {
		return true
	}
	extLockdownMu.Lock()
	defer extLockdownMu.Unlock()
	if extLockdownRecvMsgFD == nil {
		return false
	}
	for _, fd := range req.RecvMsgFDs {
		if _, ok := extLockdownRecvMsgFD[fd]; !ok {
			return false
		}
	}
	return extLockdownDevices.covers(devices)
}

func (s *Sandbox) snapshotExtDevices() deviceGrants {
	s.mu.Lock()
	d := deviceGrants{
		paths:       slices.Clone(s.extDevices.paths),
		nvproxy:     s.extDevices.nvproxy,
		nvproxyCaps: s.extDevices.nvproxyCaps,
	}
	s.mu.Unlock()
	return d
}

func (s *Sandbox) snapshotExtRecvMsgFDs() []int {
	s.mu.Lock()
	fds := slices.Clone(s.extRecvMsgFDs)
	s.mu.Unlock()
	return fds
}

func (s *Sandbox) hasExtensionLockdownState() bool {
	s.mu.Lock()
	has := len(s.boundExts) > 0 || len(s.extHelpers) > 0 || len(s.extRecvMsgFDs) > 0 || !s.extDevices.empty()
	s.mu.Unlock()
	return has
}

// verifyActiveExtensionLockdown confirms that the active process lockdown
// satisfies all extension requirements of s. Callers release procLockdownMu
// before invoking it so external BoundExtension callbacks never run under
// process-wide locks.
func (s *Sandbox) verifyActiveExtensionLockdown() error {
	s.mu.Lock()
	exts := slices.Clone(s.boundExts)
	hasHelpers := len(s.extHelpers) > 0
	recvMsgFDs := slices.Clone(s.extRecvMsgFDs)
	devices := deviceGrants{
		paths:       slices.Clone(s.extDevices.paths),
		nvproxy:     s.extDevices.nvproxy,
		nvproxyCaps: s.extDevices.nvproxyCaps,
	}
	s.mu.Unlock()

	for _, entry := range exts {
		if entry.bound.NeedsHelperSpawn() {
			return fmt.Errorf("gvx: extension %q requires helper spawn: %w", entry.name, ErrLockdownActive)
		}
		reqs := entry.bound.LockdownRequirements()
		extDevices, err := extensionDeviceGrants(runtime.GOOS, reqs, nvproxyFiltersBuilt)
		if err != nil {
			return fmt.Errorf("gvx: extension %q: %w", entry.name, err)
		}
		if !extensionLockdownGrantSatisfied(reqs, extDevices) {
			return fmt.Errorf("gvx: extension %q requires lockdown grants not present in active lockdown: %w", entry.name, ErrLockdownActive)
		}
	}
	if hasHelpers {
		return fmt.Errorf("gvx: extension helper processes were not included in active lockdown: %w", ErrLockdownActive)
	}
	if (len(recvMsgFDs) > 0 || !devices.empty()) && !extensionLockdownGrantSatisfied(ExtensionLockdown{RecvMsgFDs: recvMsgFDs}, devices) {
		return fmt.Errorf("gvx: extension requires lockdown grants not present in active lockdown: %w", ErrLockdownActive)
	}
	return nil
}

func hostMappingAlignForPlatform(platName string) uint64 {
	if platName == "hvf" {
		return 16384
	}
	align := uint64(hostarch.PageSize)
	if osPage := os.Getpagesize(); osPage > 0 && uint64(osPage) > align {
		align = uint64(osPage)
	}
	return align
}

// builtinExtensions returns the extensions that a sandbox adds to Config.Extensions.
// The Android extension binds to sb, because its AttachKernel needs the root
// network namespace of sb.
func builtinExtensions(cfg Config, sb *Sandbox) []Extension {
	if !cfg.AndroidDevices {
		return nil
	}
	return []Extension{androidExtension{sb: sb}}
}

// isBuiltinExtension reports whether ext is one of the extensions that
// builtinExtensions adds.
func isBuiltinExtension(ext Extension) bool {
	_, ok := ext.(androidExtension)
	return ok
}

// hasUserExtension reports whether entries hold an extension that the caller
// supplied in Config.Extensions.
func hasUserExtension(entries []boundExtEntry) bool {
	for _, entry := range entries {
		if !entry.builtin {
			return true
		}
	}
	return false
}

// checkpointBlockReason names the extension that refuses a checkpoint. The
// error text uses the name, so a caller sees which option caused the refusal.
func checkpointBlockReason(ext Extension) string {
	if isBuiltinExtension(ext) {
		return "Config.AndroidDevices"
	}
	return fmt.Sprintf("extension %q", strings.TrimSpace(ext.Name()))
}

// sandboxExtensions returns Config.Extensions followed by the built-in
// extensions. It returns a new slice, so the caller's Config.Extensions stays
// unchanged.
func sandboxExtensions(cfg Config, sb *Sandbox) []Extension {
	return slices.Concat(cfg.Extensions, builtinExtensions(cfg, sb))
}

func validateConfigExtensions(cfg Config, isRestore bool) error {
	exts := sandboxExtensions(cfg, nil)
	if len(exts) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(exts))
	env := ValidationEnv{
		GOOS:          runtime.GOOS,
		GOARCH:        runtime.GOARCH,
		Platform:      cfg.Platform,
		NetworkMode:   cfg.NetworkMode,
		HasCheckpoint: cfg.CheckpointDir != "",
		IsRestore:     isRestore,
	}
	for i, ext := range exts {
		if ext == nil {
			return fmt.Errorf("%w: extension[%d] is nil", ErrInvalidConfig, i)
		}
		name := strings.TrimSpace(ext.Name())
		if name == "" {
			return fmt.Errorf("%w: extension[%d] has an empty name", ErrInvalidConfig, i)
		}
		if _, dup := seen[name]; dup {
			if name == androidExtensionName && cfg.AndroidDevices {
				return fmt.Errorf("%w: extension name %q is reserved for the built-in extension of Config.AndroidDevices", ErrInvalidConfig, name)
			}
			return fmt.Errorf("%w: duplicate extension %q", ErrInvalidConfig, name)
		}
		seen[name] = struct{}{}
		if err := ext.Validate(env); err != nil {
			return fmt.Errorf("gvx: validate extension %q: %w", name, err)
		}
	}
	return nil
}

func (s *Sandbox) openExtensions(ctx context.Context) error {
	exts := sandboxExtensions(s.cfg, s)
	if len(exts) == 0 {
		return nil
	}
	for _, ext := range exts {
		if !extensionNeedsHelperSpawn(ext) {
			continue
		}
		if err := s.reserveProcessLockdownOwnership(); err != nil {
			return fmt.Errorf("gvx: open extension %q: %w", strings.TrimSpace(ext.Name()), err)
		}
		break
	}
	hostRAM, _ := hostMemory()
	align := hostMappingAlignForPlatform(s.platName)
	hostBlockSize := platformHostBlockSize(s.plat)
	s.shmImporter = shm.NewImporter(shm.Options{
		PlatformName:     s.platName,
		HostMappingAlign: align,
		QuotaBytes:       shm.DefaultQuotaBytes(hostRAM),
	})

	alreadyLocked := hostlockdown.IsLockedDown()
	var (
		allTopos   []sys.TopologyAddition
		recvMsgFDs []int
		devices    deviceGrants
	)
	for _, ext := range exts {
		extName := strings.TrimSpace(ext.Name())
		env := PreLockdownEnv{
			PlatformName:     s.platName,
			HostMappingAlign: align,
			HostBlockSize:    hostBlockSize,
			HostRAMBytes:     hostRAM,
			SharedMemory:     s.shmImporter,
			SpawnHelper: func(hctx context.Context, spec HelperSpec) (*HelperProcess, error) {
				if spec.Name == "" {
					spec.Name = extName
				}
				hp, err := spawnHelperProcessOwned(hctx, s, spec)
				if err != nil {
					return nil, err
				}
				s.mu.Lock()
				s.extHelpers = append(s.extHelpers, hp)
				s.mu.Unlock()
				return hp, nil
			},
			Logf: func(format string, args ...any) {
				log.Infof("ext[%s]: "+format, append([]any{extName}, args...)...)
			},
		}

		bound, err := ext.OpenPreLockdown(ctx, env)
		if err != nil {
			if (alreadyLocked || hostlockdown.IsLockedDown()) && errors.Is(err, os.ErrPermission) {
				return fmt.Errorf("gvx: open extension %q under active lockdown: %w (%v)", extName, ErrLockdownActive, err)
			}
			return fmt.Errorf("gvx: open extension %q: %w", extName, err)
		}
		if bound == nil {
			return fmt.Errorf("gvx: extension %q returned nil BoundExtension", extName)
		}
		s.mu.Lock()
		s.boundExts = append(s.boundExts, boundExtEntry{name: extName, bound: bound, builtin: isBuiltinExtension(ext)})
		s.mu.Unlock()

		reqs := bound.LockdownRequirements()
		for _, fd := range reqs.RecvMsgFDs {
			if fd < 0 {
				return fmt.Errorf("%w: extension %q requested negative RecvMsgFD %d", ErrInvalidConfig, extName, fd)
			}
		}
		extDevices, err := extensionDeviceGrants(runtime.GOOS, reqs, nvproxyFiltersBuilt)
		if err != nil {
			return fmt.Errorf("gvx: extension %q: %w", extName, err)
		}
		devices.merge(extDevices)

		for _, fd := range reqs.RecvMsgFDs {
			if !slices.Contains(recvMsgFDs, fd) {
				recvMsgFDs = append(recvMsgFDs, fd)
			}
		}
		s.mu.Lock()
		s.extRecvMsgFDs = slices.Clone(recvMsgFDs)
		s.extDevices = deviceGrants{
			paths:       slices.Clone(devices.paths),
			nvproxy:     devices.nvproxy,
			nvproxyCaps: devices.nvproxyCaps,
		}
		s.mu.Unlock()

		if alreadyLocked || hostlockdown.IsLockedDown() {
			alreadyLocked = true
			// Synchronize with any in-flight applyHostLockdown so recorded
			// process grants are visible before validating all opened extensions.
			procLockdownMu.RLock()
			procLockdownMu.RUnlock()
			if err := s.verifyActiveExtensionLockdown(); err != nil {
				return err
			}
		}
		if bound.CheckpointPolicy() != CheckpointSupported {
			if !s.extCheckpointBlocked {
				s.extCheckpointReason = checkpointBlockReason(ext)
			}
			s.extCheckpointBlocked = true
		}
		allTopos = append(allTopos, bound.SysfsTopologies()...)
	}

	if len(allTopos) > 0 {
		if err := sys.ValidateTopologyAdditions(allTopos); err != nil {
			return fmt.Errorf("gvx: validate extension sysfs topologies: %w", err)
		}
		s.extSysfsTopologies = allTopos
	}
	if err := s.openExtensionDevices(devices, alreadyLocked); err != nil {
		return err
	}
	if s.shmImporter.HasImported() {
		s.extCheckpointBlocked = true
	}
	return nil
}

// openExtensionDevices checks the merged device grants of the bound
// extensions and pins the /dev descriptor for them. Under a host lockdown that
// this Sandbox applies, it refuses grants that Landlock would not enforce at
// minDeviceLandlockABI or later. An active lockdown was checked when it was
// recorded.
func (s *Sandbox) openExtensionDevices(devices deviceGrants, alreadyLocked bool) error {
	if devices.empty() {
		return nil
	}
	procLockdownMu.RLock()
	if alreadyLocked || hostlockdown.IsLockedDown() {
		procLockdownMu.RUnlock()
		s.mu.Lock()
		s.extDevices = devices
		s.mu.Unlock()
		// Under an active lockdown, covered device paths were already verified
		// and /dev was already pinned before lockdown was applied. Calling
		// os.Stat or open("/dev") here would hit seccomp.
		return s.verifyActiveExtensionLockdown()
	}
	if err := checkHostDevices(devices.paths); err != nil {
		procLockdownMu.RUnlock()
		return err
	}
	if !s.cfg.DisableHostLockdown {
		if _, err := checkDeviceLockdown(devices, runtime.GOOS, s.cfg.AllowBindAttach, landlockABI(), s.cfg.DeviceLandlockV4); err != nil {
			procLockdownMu.RUnlock()
			return fmt.Errorf("gvx: extension host devices: %w", err)
		}
	}
	if len(devices.paths) > 0 {
		if _, err := pinHostDevDir(); err != nil {
			procLockdownMu.RUnlock()
			return err
		}
	}
	procLockdownMu.RUnlock()
	s.mu.Lock()
	s.extDevices = devices
	s.mu.Unlock()
	return nil
}

// checkExtensionCheckpointGuard refuses a checkpoint while a bound extension
// refuses it. The error names the first refusing extension.
func (s *Sandbox) checkExtensionCheckpointGuard() error {
	s.mu.Lock()
	blocked := s.extCheckpointBlocked
	reason := s.extCheckpointReason
	imp := s.shmImporter
	s.mu.Unlock()
	if blocked {
		if reason != "" {
			return fmt.Errorf("%w: %s", ErrCheckpointExtensionUnsupported, reason)
		}
		return ErrCheckpointExtensionUnsupported
	}
	if imp != nil && imp.HasImported() {
		return ErrCheckpointExtensionUnsupported
	}
	return nil
}

// checkpointRefusal returns the refusal of a restore of a sandbox with cfg. A
// restore binds no extension and supports none, so each extension blocks it.
// The refusal names every extension of the sandbox in order.
func checkpointRefusal(cfg Config) error {
	exts := sandboxExtensions(cfg, nil)
	if len(exts) == 0 {
		return ErrCheckpointExtensionUnsupported
	}
	reasons := make([]string, len(exts))
	for i, ext := range exts {
		reasons[i] = checkpointBlockReason(ext)
	}
	return fmt.Errorf("%w: %s", ErrCheckpointExtensionUnsupported, strings.Join(reasons, ", "))
}

func (s *Sandbox) attachKernelExtensions(ctx context.Context, vfsObj *vfs.VirtualFilesystem) error {
	s.mu.Lock()
	exts := slices.Clone(s.boundExts)
	imp := s.shmImporter
	s.mu.Unlock()
	if len(exts) == 0 {
		return nil
	}
	for _, entry := range exts {
		extName := entry.name
		kenv := &KernelEnv{
			VFS:          vfsObj,
			SharedMemory: imp,
			HostDevDirFD: s.extensionHostDevDirFD(),
			Logf: func(format string, args ...any) {
				log.Infof("ext[%s]: "+format, append([]any{extName}, args...)...)
			},
		}
		if err := entry.bound.AttachKernel(ctx, kenv); err != nil {
			return fmt.Errorf("gvx: attach extension %q to kernel: %w", extName, err)
		}
	}
	return nil
}

func (s *Sandbox) inspectExtensions() map[string]json.RawMessage {
	s.mu.Lock()
	exts := slices.Clone(s.boundExts)
	s.mu.Unlock()
	if len(exts) == 0 {
		return nil
	}
	var out map[string]json.RawMessage
	for _, entry := range exts {
		raw, err := entry.bound.Inspect()
		if err != nil || len(raw) == 0 {
			continue
		}
		if out == nil {
			out = make(map[string]json.RawMessage, len(exts))
		}
		out[entry.name] = slices.Clone(raw)
	}
	return out
}

func (s *Sandbox) statsExtensions() map[string]json.RawMessage {
	s.mu.Lock()
	exts := slices.Clone(s.boundExts)
	s.mu.Unlock()
	if len(exts) == 0 {
		return nil
	}
	var out map[string]json.RawMessage
	for _, entry := range exts {
		raw, err := entry.bound.Stats()
		if err != nil || len(raw) == 0 {
			continue
		}
		if out == nil {
			out = make(map[string]json.RawMessage, len(exts))
		}
		out[entry.name] = slices.Clone(raw)
	}
	return out
}

func (s *Sandbox) abortExtensions() {
	s.mu.Lock()
	exts := slices.Clone(s.boundExts)
	s.mu.Unlock()
	for i := len(exts) - 1; i >= 0; i-- {
		exts[i].bound.AbortPending()
	}
}

func (s *Sandbox) closeBoundExtensions(guestUnmapped bool) error {
	s.mu.Lock()
	exts := slices.Clone(s.boundExts)
	s.mu.Unlock()
	var errs []error
	for i := len(exts) - 1; i >= 0; i-- {
		if err := exts[i].bound.Close(guestUnmapped); err != nil {
			errs = append(errs, fmt.Errorf("gvx: close extension %q: %w", exts[i].name, err))
		}
	}
	return errors.Join(errs...)
}

func (s *Sandbox) closeExtensionHelpers() error {
	s.mu.Lock()
	helpers := s.extHelpers
	s.extHelpers = nil
	s.mu.Unlock()
	var errs []error
	for i := len(helpers) - 1; i >= 0; i-- {
		if err := helpers[i].Close(); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// stopRunForClose stops a Run in progress before Close releases resources.
// At most one stop goroutine runs per Sandbox; retries join its stopDone
// channel alongside runDone. Both waits share one stopTimeout deadline so a
// stalled CheckpointStream holding ckptMu never hangs Close. On timeout, the
// caller keeps every resource so a later Close can retry.
func (s *Sandbox) stopRunForClose(stopTimeout time.Duration) error {
	s.mu.Lock()
	runStarted := s.runStarted
	readyCh := s.kernelReady
	doneCh := s.runDone
	if !runStarted || doneCh == nil {
		s.mu.Unlock()
		return nil
	}
	stopDone := s.stopDone
	if !s.stopActive {
		select {
		case <-doneCh:
			s.mu.Unlock()
			return nil
		default:
		}
		stopDone = make(chan struct{})
		s.stopActive = true
		s.stopDone = stopDone
		go s.runCloseStop(readyCh, doneCh, stopDone)
	}
	s.mu.Unlock()

	if stopDone != nil {
		select {
		case <-stopDone:
			stopDone = nil
		default:
		}
	}
	if stopDone == nil {
		select {
		case <-doneCh:
			return nil
		default:
		}
	}

	if stopTimeout <= 0 {
		stopTimeout = defaultExtensionStopTimeout
	}
	timer := time.NewTimer(stopTimeout)
	defer timer.Stop()

	if stopDone != nil {
		select {
		case <-stopDone:
		case <-timer.C:
			return fmt.Errorf("gvx: guest kernel did not exit within %s during close", stopTimeout)
		}
	}
	select {
	case <-doneCh:
		return nil
	case <-timer.C:
		return fmt.Errorf("gvx: guest kernel did not exit within %s during close", stopTimeout)
	}
}

func (s *Sandbox) runCloseStop(readyCh, doneCh, stopDone chan struct{}) {
	defer close(stopDone)

	select {
	case <-doneCh:
		return
	default:
	}
	// If Run has started but not yet published runningKernel, wait for either
	// kernel startup or Run completion before signaling guest tasks.
	select {
	case <-doneCh:
		return
	case <-readyCh:
	}

	s.mu.Lock()
	k := s.runningKernel
	if k == nil {
		k = s.activeKernel
	}
	s.mu.Unlock()

	if k != nil {
		s.unpauseForShutdown(k)
		s.abortExtensions()
		s.closeRPCMounts()
		s.closeUnixForwards()
		for _, tg := range k.TaskSet().Root.ThreadGroups() {
			_ = k.SendExternalSignalThreadGroup(tg, &linux.SignalInfo{Signo: int32(linux.SIGKILL)})
		}
		s.killActiveExecSessions(k)
	} else {
		s.abortExtensions()
	}
}

// beginCloseControlEndpoints stops accepting new control connections and
// cancels active endpoints without joining blocked handlers. s.controlSrv
// remains visible until s.controlDrain is published under s.mu so a concurrent
// ShutdownControl cannot observe both fields nil before draining completes.
func (s *Sandbox) beginCloseControlEndpoints() []error {
	s.mu.Lock()
	srv := s.controlSrv
	ctrlLn := s.cfg.ControlListener
	ckptLn := s.cfg.CheckpointListener
	if ckptLn == ctrlLn {
		ckptLn = nil
	}
	s.cfg.ControlListener = nil
	s.cfg.CheckpointListener = nil
	s.mu.Unlock()

	if srv != nil {
		drain := srv.BeginClose()
		s.mu.Lock()
		s.controlDrain = drain
		if s.controlSrv == srv {
			s.controlSrv = nil
		}
		s.mu.Unlock()
	}

	var errs []error
	if ctrlLn != nil {
		if err := ctrlLn.Close(); err != nil && !errors.Is(err, os.ErrClosed) && !errors.Is(err, net.ErrClosed) {
			errs = append(errs, err)
		}
	}
	if ckptLn != nil {
		if err := ckptLn.Close(); err != nil && !errors.Is(err, os.ErrClosed) && !errors.Is(err, net.ErrClosed) {
			errs = append(errs, err)
		}
	}
	return errs
}

func (s *Sandbox) closeControlEndpoints() []error {
	s.mu.Lock()
	srv := s.controlSrv
	drain := s.controlDrain
	ctrlLn := s.cfg.ControlListener
	ckptLn := s.cfg.CheckpointListener
	if ckptLn == ctrlLn {
		ckptLn = nil
	}
	s.cfg.ControlListener = nil
	s.cfg.CheckpointListener = nil
	s.mu.Unlock()

	var errs []error
	if srv != nil {
		_ = srv.Close()
	}
	if drain != nil {
		<-drain
	}
	if srv != nil || drain != nil {
		s.mu.Lock()
		if s.controlSrv == srv {
			s.controlSrv = nil
		}
		if s.controlDrain == drain {
			s.controlDrain = nil
		}
		s.mu.Unlock()
	}
	if ctrlLn != nil {
		if err := ctrlLn.Close(); err != nil && !errors.Is(err, os.ErrClosed) && !errors.Is(err, net.ErrClosed) {
			errs = append(errs, err)
		}
	}
	if ckptLn != nil {
		if err := ckptLn.Close(); err != nil && !errors.Is(err, os.ErrClosed) && !errors.Is(err, net.ErrClosed) {
			errs = append(errs, err)
		}
	}
	return errs
}

// closeWithExtensions executes the three-outcome teardown protocol for
// Sandboxes with one or more bound extensions. The caller sets s.closing=true
// and releases s.mu before calling closeWithExtensions.
func (s *Sandbox) closeWithExtensions(attempt *closeAttempt, stopTimeout time.Duration) error {
	// Phase 1: wake paused kernel, abort pending extension work, kill guest tasks.
	stopErr := s.stopRunForClose(stopTimeout)
	if stopErr != nil {
		// Outcome 2: kernel did not stop within timeout. Close extensions with
		// guestUnmapped=false, stop accepting and cancel control endpoints
		// without joining blocked handlers, retain platform, memory, and
		// mounts, and keep Sandbox open for a retryable second Close().
		extErr := s.closeBoundExtensions(false)
		ctrlErrs := s.beginCloseControlEndpoints()
		allErr := errors.Join(append([]error{stopErr, extErr}, ctrlErrs...)...)
		s.mu.Lock()
		s.closing = false
		s.closeErr = allErr
		s.mu.Unlock()
		attempt.err = allErr
		close(attempt.done)
		return allErr
	}

	s.abortExtensions()
	s.closeRPCMounts()
	s.closeUnixForwards()
	errs := s.closeControlEndpoints()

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
			plat := closer
			s.mu.Unlock()
			platErr := plat.Close()
			if platErr != nil {
				// Outcome 3: Platform.Close failed. Flush dirty hostfs metadata,
				// close extensions and join helpers, but retain memory and mounts
				// that the platform may still reference.
				s.mu.Lock()
				wss := slices.Clone(s.workspaces)
				s.mu.Unlock()
				for _, ws := range wss {
					if ws != nil {
						if syncErr := ws.Sync(); syncErr != nil {
							errs = append(errs, syncErr)
						}
					}
				}
				extErr := s.closeBoundExtensions(false)
				helperErr := s.closeExtensionHelpers()
				s.mu.Lock()
				s.releaseProcessLockdownOwnership()
				s.closed = true
				s.closing = false
				s.closeErr = errors.Join(append(errs, platErr, extErr, helperErr)...)
				err := s.closeErr
				s.mu.Unlock()
				attempt.err = err
				close(attempt.done)
				return err
			}
			s.mu.Lock()
		}
		s.plat = nil
	}

	// Outcome 1: kernel and platform stopped cleanly. Drop importer claims first,
	// then call Close(true) on extensions in reverse open order, then reap any
	// leftover helper processes before releasing mounts and memory.
	imp := s.shmImporter
	s.mu.Unlock()

	if imp != nil {
		imp.ReleaseAll()
	}
	if extErr := s.closeBoundExtensions(true); extErr != nil {
		errs = append(errs, extErr)
	}
	if helperErr := s.closeExtensionHelpers(); helperErr != nil {
		errs = append(errs, helperErr)
	}

	s.mu.Lock()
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
	// Extensions and helper processes were closed and joined above. Release
	// only after those teardown steps finished, even when they returned errors.
	s.releaseProcessLockdownOwnership()
	s.closed = true
	s.closing = false
	s.closeErr = errors.Join(errs...)
	err := s.closeErr
	s.mu.Unlock()
	attempt.err = err
	close(attempt.done)
	return err
}
