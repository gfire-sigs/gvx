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

//go:build !linux

package gvx

import "z.gfire.dev/gvx/pkg/hostlockdown"

// applyHostLockdown applies OS-native host containment on non-Linux hosts.
func (s *Sandbox) applyHostLockdown() (hostlockdown.Status, error) {
	return s.applyHostLockdownWith(hostlockdown.Apply, hostlockdown.IsLockedDown, nil)
}

func (s *Sandbox) applyHostLockdownWith(
	applyFn func(hostlockdown.Options) (hostlockdown.Status, error),
	_ func() bool,
	_ func() error,
) (hostlockdown.Status, error) {
	recvMsgFDs := s.snapshotExtRecvMsgFDs()
	devices := s.snapshotExtDevices()
	if err := beginProcessLockdownApply(s); err != nil {
		return hostlockdown.Status{}, err
	}
	st, installedBySelf, err := func() (hostlockdown.Status, bool, error) {
		procLockdownMu.Lock()
		defer func() {
			endProcessLockdownApply()
			procLockdownMu.Unlock()
		}()

		opts := s.lockdownOptions()
		installed := false
		opts.OnApplied = func() {
			installed = true
			recordProcessExtensionLockdown(recvMsgFDs, devices)
		}
		st, err := applyFn(opts)
		if err != nil {
			return st, false, err
		}
		return st, installed, nil
	}()
	if err != nil {
		return st, err
	}
	if !installedBySelf {
		if err := s.verifyActiveExtensionLockdown(); err != nil {
			return hostlockdown.Status{}, err
		}
	}
	// The owner's apply succeeded and its grants are recorded. Release the
	// reservation so later sandboxes observe the active process lockdown.
	s.releaseProcessLockdownOwnership()
	return st, nil
}

// syscallFilter is nil on Windows and macOS. Their lockdown does not use
// seccomp.
func (s *Sandbox) syscallFilter() func() error { return nil }
