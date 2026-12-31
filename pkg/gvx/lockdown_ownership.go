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
	"fmt"
	"slices"
	"sync"

	"z.gfire.dev/gvx/pkg/hostlockdown"
)

// lockdownOwnership reserves process lockdown ownership for a Sandbox that
// starts a helper-dependent extension. owner is non-nil from reservation until
// the owner's applyHostLockdown succeeds or its Close finishes teardown.
// applyActive is true while one or more applies are admitted or running, whose
// count is applying. reserving names the Sandbox whose reservation is waiting
// for in-flight helper spawns to finish. Lock order is procLockdownMu before
// lockdownOwnershipMu.
//
// Admission sets this state before taking procLockdownMu, so competing
// reservations, applies, and helper spawns reject with ErrLockdownActive
// without blocking on an in-flight apply.
var lockdownOwnership struct {
	mu          sync.Mutex
	owner       *Sandbox
	applyActive bool
	applying    int
	reserving   *Sandbox
}

func extensionNeedsHelperSpawn(ext Extension) bool {
	if ext == nil {
		return false
	}
	h, ok := ext.(HelperSpawnExtension)
	return ok && h.NeedsHelperSpawn()
}

func extensionsNeedHelperSpawn(exts []Extension) bool {
	return slices.ContainsFunc(exts, extensionNeedsHelperSpawn)
}

func lockdownOwnershipError(reason string) error {
	return fmt.Errorf("gvx: %s: %w", reason, ErrLockdownActive)
}

// reserveProcessLockdownOwnership records s as the exclusive owner of process
// lockdown for helper-dependent extension startup. It rejects another owner,
// an in-flight apply, or an already locked process with ErrLockdownActive.
func (s *Sandbox) reserveProcessLockdownOwnership() error {
	// Claim the pending reservation before taking procLockdownMu so competing
	// applies, reservations, and helper spawns reject without waiting for an
	// in-flight apply.
	lockdownOwnership.mu.Lock()
	if lockdownOwnership.owner == s {
		locked := hostlockdown.IsLockedDown()
		lockdownOwnership.mu.Unlock()
		if locked {
			return lockdownOwnershipError("helper-dependent extension cannot start after process lockdown")
		}
		return nil
	}
	if lockdownOwnership.owner != nil {
		lockdownOwnership.mu.Unlock()
		return lockdownOwnershipError("helper-dependent extension requires process lockdown ownership held by another sandbox")
	}
	if lockdownOwnership.applyActive || lockdownOwnership.reserving != nil {
		lockdownOwnership.mu.Unlock()
		return lockdownOwnershipError("helper-dependent extension cannot start under process lockdown")
	}
	if hostlockdown.IsLockedDown() {
		lockdownOwnership.mu.Unlock()
		return lockdownOwnershipError("helper-dependent extension cannot start after process lockdown")
	}
	lockdownOwnership.reserving = s
	lockdownOwnership.mu.Unlock()

	// Serialize with in-flight helper spawns. No competing apply or reservation
	// can start while reserving is set.
	procLockdownMu.Lock()
	lockdownOwnership.mu.Lock()
	if lockdownOwnership.owner == s {
		if lockdownOwnership.reserving == s {
			lockdownOwnership.reserving = nil
		}
		locked := hostlockdown.IsLockedDown()
		lockdownOwnership.mu.Unlock()
		procLockdownMu.Unlock()
		if locked {
			return lockdownOwnershipError("helper-dependent extension cannot start after process lockdown")
		}
		return nil
	}
	if lockdownOwnership.owner != nil || lockdownOwnership.applyActive || hostlockdown.IsLockedDown() {
		if lockdownOwnership.reserving == s {
			lockdownOwnership.reserving = nil
		}
		lockdownOwnership.mu.Unlock()
		procLockdownMu.Unlock()
		return lockdownOwnershipError("helper-dependent extension cannot start under process lockdown")
	}
	lockdownOwnership.owner = s
	lockdownOwnership.reserving = nil
	lockdownOwnership.mu.Unlock()
	procLockdownMu.Unlock()
	return nil
}

// beginProcessLockdownApply admits s to apply host lockdown before it takes
// procLockdownMu.Lock. It rejects a competing owner or pending reservation
// without waiting. Other applies without an owner queue on procLockdownMu.
func beginProcessLockdownApply(s *Sandbox) error {
	lockdownOwnership.mu.Lock()
	defer lockdownOwnership.mu.Unlock()
	if owner := lockdownOwnership.owner; owner != nil && owner != s {
		return lockdownOwnershipError("process lockdown is reserved by another sandbox")
	}
	if lockdownOwnership.reserving != nil {
		return lockdownOwnershipError("process lockdown reservation is in progress")
	}
	lockdownOwnership.applying++
	lockdownOwnership.applyActive = true
	return nil
}

// endProcessLockdownApply clears one admitted apply. The caller releases
// procLockdownMu.Lock after this call.
func endProcessLockdownApply() {
	lockdownOwnership.mu.Lock()
	if lockdownOwnership.applying > 0 {
		lockdownOwnership.applying--
	}
	lockdownOwnership.applyActive = lockdownOwnership.applying > 0
	lockdownOwnership.mu.Unlock()
}

// releaseProcessLockdownOwnership clears the reservation if s still owns it.
// Callers invoke it only after the owner's lockdown succeeded or its full
// extension and helper teardown completed and joined resources are inert.
func (s *Sandbox) releaseProcessLockdownOwnership() {
	lockdownOwnership.mu.Lock()
	if lockdownOwnership.owner == s {
		lockdownOwnership.owner = nil
	}
	lockdownOwnership.mu.Unlock()
}

// admitProcessHelperSpawn checks that s may start a helper process. A nil s is
// a direct package-level call. Callers check before procLockdownMu.TryRLock
// and again while holding procLockdownMu.RLock.
func admitProcessHelperSpawn(s *Sandbox) error {
	lockdownOwnership.mu.Lock()
	defer lockdownOwnership.mu.Unlock()
	if owner := lockdownOwnership.owner; owner != nil && owner != s {
		return lockdownOwnershipError("helper spawn requires process lockdown ownership held by another sandbox")
	}
	if lockdownOwnership.applyActive || lockdownOwnership.reserving != nil {
		return lockdownOwnershipError("helper spawn cannot run during process lockdown operation")
	}
	return nil
}

// enterProcessHelperSpawn checks helper admission and acquires
// procLockdownMu.RLock without blocking behind an in-flight lockdown apply or
// reservation. The returned function releases the read lock.
func enterProcessHelperSpawn(s *Sandbox) (func(), error) {
	if err := admitProcessHelperSpawn(s); err != nil {
		return nil, err
	}
	if !procLockdownMu.TryRLock() {
		return nil, lockdownOwnershipError("helper spawn blocked by process lockdown operation")
	}
	if hostlockdown.IsLockedDown() {
		procLockdownMu.RUnlock() // +checklocksforce: TryRLock succeeded
		return nil, ErrLockdownActive
	}
	if err := admitProcessHelperSpawn(s); err != nil {
		procLockdownMu.RUnlock() // +checklocksforce: TryRLock succeeded
		return nil, err
	}
	return procLockdownMu.RUnlock, nil
}
