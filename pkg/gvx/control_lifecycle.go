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
	"runtime"
	"slices"
	"strconv"
	"strings"
	"time"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/gvx/control"
	"z.gfire.dev/gvx/pkg/gvx/tuning"
	"z.gfire.dev/gvx/pkg/netbackend"
	"z.gfire.dev/gvx/pkg/netbackend/cable"
	"z.gfire.dev/gvx/pkg/sentry/fsimpl/cgroup2fs"
	"z.gfire.dev/gvx/pkg/sentry/iouring"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
)

// Pause pauses all guest vCPUs/tasks and optionally quiesces host network
// traffic. It also quiesces io_uring, so no worker, poller, or timer runs
// guest-visible work while the sandbox is paused. It returns
// ErrPauseIOUringBusy when io_uring work does not stop in time.
func (s *Sandbox) Pause(ctx context.Context, quiesceNet bool) error {
	s.mu.Lock()
	if s.closing || s.closed || s.stopping {
		s.mu.Unlock()
		return ErrSandboxClosing
	}
	s.mu.Unlock()
	// Wait for kernel startup before acquiring s.opMu to avoid AB-BA deadlocks
	// with executeActiveKernel.
	if _, _, err := s.activeKernelChecked(ctx); err != nil {
		return err
	}

	s.opMu.Lock()
	defer s.opMu.Unlock()
	s.ckptMu.Lock()
	defer s.ckptMu.Unlock()

	k, _, err := s.activeKernelNow()
	if err != nil {
		return err
	}

	s.mu.Lock()
	if s.closing || s.closed || s.stopping {
		s.mu.Unlock()
		return ErrSandboxClosing
	}
	if s.userPaused {
		s.mu.Unlock()
		return control.NewError(control.CodeAlreadyPaused, "sandbox is already paused")
	}
	dog := s.activeWatchdog
	quiescers := s.saveQuiescersLocked()
	s.mu.Unlock()

	// Quiesce in the checkpoint order (C-8): io_uring phase 1 before
	// Kernel.Pause, io_uring phase 2 after it, then the network backends.
	ioUring := k.IOUringEnabled
	if ioUring {
		if err := iouring.PreQuiesceForSave(ctx, k, 5*time.Second); err != nil {
			return pauseIOUringError(err)
		}
	}
	if dog != nil {
		dog.Stop()
	}
	k.Pause()
	if ioUring {
		if err := iouring.QuiesceForSave(ctx, k, 500*time.Millisecond); err != nil {
			// QuiesceForSave already resumed io_uring.
			if dog != nil {
				dog.Start()
			}
			k.Unpause()
			return pauseIOUringError(err)
		}
	}
	if quiesceNet {
		for _, q := range quiescers {
			q.QuiesceForSave()
		}
	}

	s.mu.Lock()
	s.userPaused = true
	s.userPauseQuiesced = quiesceNet
	s.userPauseIOUring = ioUring
	s.mu.Unlock()

	s.emitEvent("lifecycle", "pause", map[string]string{
		"quiesce_net": strconv.FormatBool(quiesceNet),
	})
	return nil
}

// Unpause resumes a sandbox previously paused with Pause.
func (s *Sandbox) Unpause(ctx context.Context) error {
	// Wait for kernel startup before acquiring s.opMu to avoid AB-BA deadlocks
	// with executeActiveKernel.
	if _, _, err := s.activeKernelChecked(ctx); err != nil {
		return err
	}

	s.opMu.Lock()
	defer s.opMu.Unlock()
	s.ckptMu.Lock()
	defer s.ckptMu.Unlock()

	k, _, err := s.activeKernelNow()
	if err != nil {
		return err
	}

	s.mu.Lock()
	if !s.userPaused {
		s.mu.Unlock()
		return control.NewError(control.CodeNotPaused, "sandbox is not paused")
	}
	dog := s.activeWatchdog
	wasQuiesced := s.userPauseQuiesced
	ioUringPaused := s.userPauseIOUring
	quiescers := s.saveQuiescersLocked()
	s.userPaused = false
	s.userPauseQuiesced = false
	s.userPauseIOUring = false
	s.mu.Unlock()

	// Resume in the reverse of the Pause order.
	if wasQuiesced {
		for _, q := range quiescers {
			_ = q.ResumeAfterSave()
		}
	}
	if ioUringPaused {
		iouring.ResumeAfterSave(k)
	}
	if dog != nil {
		dog.Start()
	}
	k.Unpause()

	s.emitEvent("lifecycle", "unpause", nil)
	return nil
}

// pauseIOUringError maps an io_uring quiesce error of Pause.
func pauseIOUringError(err error) error {
	if errors.Is(err, iouring.ErrBusy) {
		return ErrPauseIOUringBusy
	}
	return fmt.Errorf("gvx: quiesce io_uring for pause: %w", err)
}

func (s *Sandbox) handlePause(ctx context.Context, stream *control.Stream, raw json.RawMessage) error {
	var req control.PauseRequest
	if err := decodeParams(raw, &req); err != nil {
		return err
	}
	quiesce := true
	if req.QuiesceNet != nil {
		quiesce = *req.QuiesceNet
	}
	if err := s.Pause(ctx, quiesce); err != nil {
		return mapControlErr(err)
	}
	return stream.Reply(map[string]string{"state": "paused"})
}

func (s *Sandbox) handleUnpause(ctx context.Context, stream *control.Stream) error {
	if err := s.Unpause(ctx); err != nil {
		return mapControlErr(err)
	}
	return stream.Reply(map[string]string{"state": "running"})
}

func (s *Sandbox) sendInitialStopSignal(sig linux.Signal, sigName string, timeout time.Duration) (*kernel.Kernel, <-chan struct{}, bool, error) {
	s.opMu.RLock()
	defer s.opMu.RUnlock()
	k, tg, err := s.activeKernelNow()
	if err != nil {
		return nil, nil, false, err
	}
	s.mu.Lock()
	doneCh := s.runDone
	s.mu.Unlock()

	// Unpause first so PID 1 receives the stop signal.
	s.unpauseForShutdown(k)

	if err := k.SendExternalSignalThreadGroup(tg, &linux.SignalInfo{Signo: int32(sig)}); err != nil {
		return nil, nil, false, control.NewErrorf(control.CodeInternal, "deliver %s: %v", sigName, err)
	}
	if sig == linux.SIGKILL {
		return k, doneCh, true, nil
	}
	if timeout == 0 {
		_ = k.SendExternalSignalThreadGroup(tg, &linux.SignalInfo{Signo: int32(linux.SIGKILL)})
		return k, doneCh, true, nil
	}
	return k, doneCh, false, nil
}

func (s *Sandbox) handleStop(ctx context.Context, stream *control.Stream, raw json.RawMessage) error {
	var req control.StopRequest
	if err := decodeParams(raw, &req); err != nil {
		return err
	}
	sigName := req.Signal
	if sigName == "" {
		sigName = "SIGTERM"
	}
	sig, err := parseLinuxSignal(sigName)
	if err != nil {
		return control.NewError(control.CodeInvalidArgument, err.Error())
	}
	timeout := 10 * time.Second
	if req.TimeoutMS != nil {
		if *req.TimeoutMS < 0 {
			return control.NewError(control.CodeInvalidArgument, "stop timeout_ms must be non-negative")
		}
		timeout = time.Duration(*req.TimeoutMS) * time.Millisecond
	}

	if _, _, err := s.activeKernelChecked(ctx); err != nil {
		return err
	}

	k, doneCh, killedNow, err := s.sendInitialStopSignal(sig, sigName, timeout)
	if err != nil {
		return err
	}
	s.emitEvent("lifecycle", "stop", map[string]string{"signal": sigName})
	if killedNow {
		return stream.Reply(control.StopResponse{Signaled: sigName, Killed: true})
	}

	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case <-doneCh:
		return stream.Reply(control.StopResponse{Signaled: sigName, Killed: false})
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		s.opMu.RLock()
		if liveK, liveTG, err := s.activeKernelNow(); err == nil && liveK == k {
			s.unpauseForShutdown(liveK)
			_ = liveK.SendExternalSignalThreadGroup(liveTG, &linux.SignalInfo{Signo: int32(linux.SIGKILL)})
		}
		s.opMu.RUnlock()
		return stream.Reply(control.StopResponse{Signaled: sigName, Killed: true})
	}
}

func (s *Sandbox) handleCheckpoint(ctx context.Context, stream *control.Stream, raw json.RawMessage) error {
	var req control.CheckpointRequest
	if err := decodeParams(raw, &req); err != nil {
		return err
	}
	if err := s.checkEphemeralCheckpointGuard(); err != nil {
		return mapControlErr(err)
	}
	if err := s.checkExtensionCheckpointGuard(); err != nil {
		return mapControlErr(err)
	}
	if err := s.validateCheckpointDir(req.Dir); err != nil {
		return err
	}
	if err := s.Checkpoint(ctx, CheckpointOptions{
		LeaveRunning: req.LeaveRunning,
		Force:        req.Force,
	}); err != nil {
		return mapControlErr(err)
	}
	return stream.Reply(map[string]bool{"ok": true})
}

func (s *Sandbox) handleCheckpointStream(ctx context.Context, stream *control.Stream, raw json.RawMessage) error {
	var req control.CheckpointStreamRequest
	if err := decodeParams(raw, &req); err != nil {
		return err
	}
	err := s.checkpointStreamRun(ctx, CheckpointOptions{
		LeaveRunning: req.LeaveRunning,
		Force:        req.Force,
	}, func(manifestBytes []byte, state, pagesMeta, pages *chunkFile) error {
		if s.streamAbort.Load() {
			return ErrSandboxClosing
		}
		if err := stream.SendResponse(control.CheckpointStreamResponse{
			Files: []string{
				checkpointManifestFileName,
				checkpointStateFileName,
				checkpointPagesMetaFileName,
				checkpointPagesFileName,
			},
		}); err != nil {
			return err
		}
		w := stream.ChannelWriter(ctx, control.ChannelGeneric, req.Compress)
		if err := writeCheckpointTar(w, &s.streamAbort, manifestBytes, state, pagesMeta, pages); err != nil {
			return err
		}
		if err := w.Close(); err != nil {
			if s.streamAbort.Load() {
				return ErrSandboxClosing
			}
			// Every tar entry and the EOF trailer already crossed the wire. A
			// tar client can close its socket at tar EOF before FlagEndStream.
			// Treat the delivered bundle as complete so the sandbox exits 0.
			return nil
		}
		return nil
	})
	return mapControlErr(err)
}

func (s *Sandbox) handleResourceUpdate(ctx context.Context, stream *control.Stream, raw json.RawMessage) error {
	var req control.ResourceUpdateRequest
	if err := decodeParams(raw, &req); err != nil {
		return err
	}
	snapshot, err := s.updateResources(ctx, req)
	if err != nil {
		return err
	}
	return stream.Reply(snapshot)
}

func (s *Sandbox) updateResources(ctx context.Context, req control.ResourceUpdateRequest) (control.ResourceSnapshot, error) {
	if _, _, err := s.activeKernelChecked(ctx); err != nil {
		return control.ResourceSnapshot{}, err
	}
	s.opMu.RLock()
	defer s.opMu.RUnlock()
	k, _, err := s.activeKernelNow()
	if err != nil {
		return control.ResourceSnapshot{}, err
	}
	updateQoS := req.NetTXBPS != nil || req.NetRXBPS != nil
	s.resourceMu.Lock()
	defer s.resourceMu.Unlock()
	if err := s.applyResourceUpdate(k, req, updateQoS); err != nil {
		return control.ResourceSnapshot{}, err
	}
	return s.snapshotResources(k), nil
}

// applyResourceUpdate requires opMu.RLock and resourceMu.Lock.
func (s *Sandbox) applyResourceUpdate(k *kernel.Kernel, req control.ResourceUpdateRequest, updateQoS bool) error {
	caps := s.ControlCapabilities()
	hasCap := func(c string) bool { return slices.Contains(caps, c) }

	// Validate all requested fields before mutating any state.
	if req.MemoryBytes != nil {
		if !hasCap(control.CapResourceMemory) {
			return control.NewError(control.CodeForbiddenByPolicy, "memory updates are disabled by policy")
		}
		m := *req.MemoryBytes
		if m < 0 || (m > 0 && m < MinMemoryLimit) {
			return control.NewErrorf(control.CodeInvalidArgument, "memory limit %d is invalid (want 0 or >= %d)", m, MinMemoryLimit)
		}
		if m > 0 && !req.ForceMemory {
			s.mu.Lock()
			mf := s.runMemFile
			s.mu.Unlock()
			if mf != nil {
				mf.FlushCommitScan()
				_ = mf.UpdateUsage(nil)
				used := mf.Accounting().Total()
				if uint64(m) < used {
					return control.NewErrorf(control.CodeLimitExceeded, "requested memory limit %d bytes is below current usage %d bytes (pass --force-memory to allow immediate OOM)", m, used)
				}
			}
		}
	}
	if req.CPUMillis != nil || req.CPUQuotaUSec != nil || req.CPUPeriodUSec != nil {
		if !hasCap(control.CapResourceCPU) {
			return control.NewError(control.CodeForbiddenByPolicy, "CPU updates are disabled by policy")
		}
		if req.CPUMillis != nil && (req.CPUQuotaUSec != nil || req.CPUPeriodUSec != nil) {
			return control.NewError(control.CodeInvalidArgument, "specify either --cpus or --cpu-quota/--cpu-period, not both")
		}
		if req.CPUMillis != nil {
			q := *req.CPUMillis
			if q < 0 || q > int64(runtime.NumCPU())*1000 {
				return control.NewErrorf(control.CodeInvalidArgument, "CPU quota %d exceeds host range [0, %d]", q, runtime.NumCPU()*1000)
			}
		} else {
			period := int64(100000)
			if req.CPUPeriodUSec != nil {
				period = *req.CPUPeriodUSec
			}
			if period < 1000 || period > 1000000 {
				return control.NewErrorf(control.CodeInvalidArgument, "cpu period %d us out of range [1000, 1000000]", period)
			}
			if req.CPUQuotaUSec != nil && *req.CPUQuotaUSec > 0 && *req.CPUQuotaUSec < 1000 {
				return control.NewErrorf(control.CodeInvalidArgument, "cpu quota %d us must be <= 0 (unlimited) or >= 1000", *req.CPUQuotaUSec)
			}
		}
	}
	if req.PidsLimit != nil {
		if !hasCap(control.CapResourcePids) {
			return control.NewError(control.CodeForbiddenByPolicy, "pids limit updates are disabled by policy")
		}
		const maxPidsLimit = 4 * 1024 * 1024
		if *req.PidsLimit < 0 || *req.PidsLimit > maxPidsLimit {
			return control.NewErrorf(control.CodeInvalidArgument, "pids limit %d out of range [0, %d]", *req.PidsLimit, maxPidsLimit)
		}
	}
	if updateQoS && s.bandwidth == nil {
		return control.NewError(control.CodeUnsupported, "NAT bandwidth shaping is unavailable for this sandbox")
	}
	if req.HasEth0Link() && s.cable == nil {
		return control.NewError(control.CodeUnsupported, "limits of eth0 require -net=nat")
	}
	if req.IsolateLAN != nil || updateQoS || req.HasEth0Link() {
		if !hasCap(control.CapResourceNetwork) {
			return control.NewError(control.CodeForbiddenByPolicy, "network policy updates are disabled by policy")
		}
		if req.IsolateLAN != nil && s.natForwarder == nil {
			return control.NewError(control.CodeUnsupported, "--isolate-lan requires -net=nat")
		}
	}
	var rates netbackend.BandwidthRates
	if updateQoS {
		rates = s.bandwidth.Rates()
		if req.NetTXBPS != nil {
			rates.TXBPS = *req.NetTXBPS
		}
		if req.NetRXBPS != nil {
			rates.RXBPS = *req.NetRXBPS
		}
		if err := rates.Validate(); err != nil {
			return control.NewError(control.CodeInvalidArgument, err.Error())
		}
	}

	var link Eth0Link
	if req.HasEth0Link() {
		link = s.cable.Link()
		if req.Eth0TXBPS != nil {
			link.TXBPS = *req.Eth0TXBPS
		}
		if req.Eth0RXBPS != nil {
			link.RXBPS = *req.Eth0RXBPS
		}
		if us := req.Eth0DelayUSec; us != nil {
			// A value outside the limits must not overflow. Validate then refuses it.
			link.Delay = time.Duration(min(max(*us, -1), cable.MaxDelay.Microseconds()+1)) * time.Microsecond
		}
		if err := link.Validate(); err != nil {
			return control.NewError(control.CodeInvalidArgument, err.Error())
		}
	}

	var parsedTuning tuning.Values
	if len(req.Tuning) > 0 {
		if !hasCap(control.CapResourceTuning) {
			return control.NewError(control.CodeForbiddenByPolicy, "tuning updates are disabled by policy")
		}
		s.mu.Lock()
		parsedTuning = s.cfg.Tuning
		s.mu.Unlock()
		for kName, rawVal := range req.Tuning {
			if !tuning.IsMutable(kName) {
				return control.NewErrorf(control.CodeInvalidArgument, "tunable %q cannot be changed at runtime", kName)
			}
			var setErr error
			parsedTuning, setErr = parsedTuning.Set(kName, rawVal)
			if setErr != nil {
				return control.NewErrorf(control.CodeInvalidArgument, "tunable %s=%s: %v", kName, rawVal, setErr)
			}
		}
	}

	// Apply validated updates.
	attrs := map[string]string{}
	if req.MemoryBytes != nil {
		m := *req.MemoryBytes
		hostRAM, _ := hostMemory()
		s.mu.Lock()
		s.cfg.Resources.MemoryBytes = m
		curTune := s.cfg.Tuning
		s.mu.Unlock()
		s.liveMemoryBytes.Store(m)
		limit, interval := effectiveMemoryLimit(m, hostRAM, curTune)
		s.liveMemoryLimit.Store(limit)
		s.storeMemoryIntervals(interval, curTune)
		if m > 0 {
			k.SetReportedMemory(reportedMemory(m, hostRAM))
		} else {
			k.SetReportedMemory(0)
		}
		select {
		case s.liveMemoryWake <- struct{}{}:
		default:
		}
		attrs["memory_bytes"] = strconv.FormatInt(m, 10)
	}

	if req.CPUMillis != nil {
		q := *req.CPUMillis
		s.mu.Lock()
		s.cfg.Resources.CPUMillis = q
		s.mu.Unlock()
		if q == 0 {
			k.SetSandboxCPULimit(-1, 100*time.Millisecond)
		} else {
			quota := max(time.Duration(q)*100*time.Microsecond, time.Millisecond)
			k.SetSandboxCPULimit(quota, 100*time.Millisecond)
		}
		attrs["cpu_millis"] = strconv.FormatInt(q, 10)
	} else if req.CPUQuotaUSec != nil || req.CPUPeriodUSec != nil {
		curQuota, curPeriod, limited := k.SandboxCPULimit()
		period := curPeriod
		if period <= 0 {
			period = 100 * time.Millisecond
		}
		if req.CPUPeriodUSec != nil {
			period = time.Duration(*req.CPUPeriodUSec) * time.Microsecond
		}
		quota := curQuota
		if !limited {
			quota = -1
		}
		if req.CPUQuotaUSec != nil {
			if *req.CPUQuotaUSec <= 0 {
				quota = -1
			} else {
				quota = time.Duration(*req.CPUQuotaUSec) * time.Microsecond
			}
		}
		k.SetSandboxCPULimit(quota, period)
		var millis int64
		if quota > 0 && period > 0 {
			millis = int64(quota) * 1000 / int64(period)
		}
		s.mu.Lock()
		s.cfg.Resources.CPUMillis = millis
		s.mu.Unlock()
		attrs["cpu_quota_us"] = strconv.FormatInt(quota.Microseconds(), 10)
		attrs["cpu_period_us"] = strconv.FormatInt(period.Microseconds(), 10)
	}

	if req.PidsLimit != nil {
		if err := cgroup2fs.SetRootPidsMax(k, *req.PidsLimit); err != nil {
			return control.NewErrorf(control.CodeInvalidArgument, "set pids limit: %v", err)
		}
		s.mu.Lock()
		s.cfg.Resources.PidsLimit = *req.PidsLimit
		s.mu.Unlock()
		attrs["pids_limit"] = strconv.FormatInt(*req.PidsLimit, 10)
	}

	if req.IsolateLAN != nil && s.natForwarder != nil {
		s.natForwarder.SetIsolateLAN(*req.IsolateLAN)
		s.mu.Lock()
		s.cfg.IsolateLAN = *req.IsolateLAN
		s.mu.Unlock()
		attrs["isolate_lan"] = strconv.FormatBool(*req.IsolateLAN)
	}

	if len(req.Tuning) > 0 {
		s.mu.Lock()
		s.cfg.Tuning = parsedTuning
		s.mu.Unlock()
		if s.natForwarder != nil {
			s.natForwarder.SetDialTimeout(parsedTuning.Duration(tuning.NATDialTimeout))
			s.natForwarder.SetUDPIdleTimeout(parsedTuning.Duration(tuning.UDPIdleTimeout))
			s.natForwarder.SetDNSTimeouts(
				parsedTuning.Duration(tuning.DNSTimeout),
				parsedTuning.Duration(tuning.DNSUpstreamTimeout),
			)
		}
		if s.portForwarder != nil {
			s.portForwarder.SetUDPIdleTimeout(parsedTuning.Duration(tuning.UDPIdleTimeout))
			s.portForwarder.SetGuestDialWindow(parsedTuning.Duration(tuning.ForwardGuestDialWindow))
			s.portForwarder.SetDynamicPollInterval(parsedTuning.Duration(tuning.ForwardDynamicPollInterval))
		}
		hostRAM, _ := hostMemory()
		_, interval := effectiveMemoryLimit(s.liveMemoryBytes.Load(), hostRAM, parsedTuning)
		s.storeMemoryIntervals(interval, parsedTuning)
		select {
		case s.liveMemoryWake <- struct{}{}:
		default:
		}
		attrs["tuning_keys"] = strconv.Itoa(len(req.Tuning))
	}
	if updateQoS {
		s.bandwidth.SetRates(rates)
		if req.NetTXBPS != nil {
			attrs["net_tx_bps"] = strconv.FormatUint(rates.TXBPS, 10)
		}
		if req.NetRXBPS != nil {
			attrs["net_rx_bps"] = strconv.FormatUint(rates.RXBPS, 10)
		}
	}
	if req.HasEth0Link() {
		s.cable.SetLink(link)
		if req.Eth0TXBPS != nil {
			attrs["eth0_tx_bps"] = strconv.FormatUint(link.TXBPS, 10)
		}
		if req.Eth0RXBPS != nil {
			attrs["eth0_rx_bps"] = strconv.FormatUint(link.RXBPS, 10)
		}
		if req.Eth0DelayUSec != nil {
			attrs["eth0_delay_usec"] = strconv.FormatInt(link.Delay.Microseconds(), 10)
		}
	}

	s.emitEvent("resource", "update", attrs)
	return nil
}

func (s *Sandbox) snapshotResources(k *kernel.Kernel) control.ResourceSnapshot {
	s.mu.Lock()
	res := s.cfg.Resources
	isolateLAN := s.cfg.IsolateLAN
	curTune := s.cfg.Tuning
	s.mu.Unlock()
	if s.natForwarder != nil {
		isolateLAN = s.natForwarder.IsolateLAN()
	}
	var rates netbackend.BandwidthRates
	if s.bandwidth != nil {
		rates = s.bandwidth.Rates()
	}
	link := s.cable.Link()
	var quotaUS, periodUS int64
	if k != nil {
		q, p, limited := k.SandboxCPULimit()
		if limited {
			quotaUS = q.Microseconds()
			periodUS = p.Microseconds()
		}
		if _, pMax := cgroup2fs.RootPidsLimit(k); pMax > 0 {
			res.PidsLimit = pMax
		}
	}
	guestCPU := 0
	if k != nil {
		guestCPU = int(k.ApplicationCores())
	} else {
		guestCPU = guestCPUs(res.CPUMillis, runtime.NumCPU())
	}
	overrides := make(map[string]string)
	for _, entry := range tuning.Entries() {
		if entry.Mutable {
			if v, ok := curTune.Get(entry.Name); ok {
				overrides[entry.Name] = entry.Format(v)
			}
		}
	}
	return control.ResourceSnapshot{
		MemoryBytes:   s.liveMemoryBytes.Load(),
		CPUMillis:     res.CPUMillis,
		CPUQuotaUSec:  quotaUS,
		CPUPeriodUSec: periodUS,
		GuestCPUs:     guestCPU,
		PidsLimit:     res.PidsLimit,
		IsolateLAN:    isolateLAN,
		NetTXBPS:      rates.TXBPS,
		NetRXBPS:      rates.RXBPS,
		Eth0TXBPS:     link.TXBPS,
		Eth0RXBPS:     link.RXBPS,
		Eth0DelayUSec: link.Delay.Microseconds(),
		Tuning:        overrides,
	}
}

var signalNameMap = map[string]linux.Signal{
	"HUP":    linux.SIGHUP,
	"INT":    linux.SIGINT,
	"QUIT":   linux.SIGQUIT,
	"ILL":    linux.SIGILL,
	"TRAP":   linux.SIGTRAP,
	"ABRT":   linux.SIGABRT,
	"BUS":    linux.SIGBUS,
	"FPE":    linux.SIGFPE,
	"KILL":   linux.SIGKILL,
	"USR1":   linux.SIGUSR1,
	"SEGV":   linux.SIGSEGV,
	"USR2":   linux.SIGUSR2,
	"PIPE":   linux.SIGPIPE,
	"ALRM":   linux.SIGALRM,
	"TERM":   linux.SIGTERM,
	"CHLD":   linux.SIGCHLD,
	"CONT":   linux.SIGCONT,
	"STOP":   linux.SIGSTOP,
	"TSTP":   linux.SIGTSTP,
	"TTIN":   linux.SIGTTIN,
	"TTOU":   linux.SIGTTOU,
	"URG":    linux.SIGURG,
	"XCPU":   linux.SIGXCPU,
	"XFSZ":   linux.SIGXFSZ,
	"VTALRM": linux.SIGVTALRM,
	"PROF":   linux.SIGPROF,
	"WINCH":  linux.SIGWINCH,
	"IO":     linux.SIGIO,
	"SYS":    linux.SIGSYS,
}

func parseLinuxSignal(raw string) (linux.Signal, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return 0, errors.New("signal name is empty")
	}
	if n, err := strconv.Atoi(s); err == nil {
		if n <= 0 || n > 64 {
			return 0, fmt.Errorf("signal number %d out of range [1, 64]", n)
		}
		return linux.Signal(n), nil
	}
	upper := strings.TrimPrefix(strings.ToUpper(s), "SIG")
	if sig, ok := signalNameMap[upper]; ok {
		return sig, nil
	}
	return 0, fmt.Errorf("unknown POSIX signal %q", raw)
}
