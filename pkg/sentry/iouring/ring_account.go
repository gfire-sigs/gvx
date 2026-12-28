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

package iouring

import (
	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/sentry/kernel/auth"
	"z.gfire.dev/gvx/pkg/sentry/mm"
)

// ringAccount records the accounting identity of the task that created a ring.
// It holds the two values that Linux v6.18 io_uring_create records as ctx->user
// and ctx->mm_account. Two rings can clone buffers only when their accounts
// match.
//
// The engine charges each fixed buffer to the task that registers it, so the
// account decides only whether REGISTER_CLONE_BUFFERS may run.
//
// +stateify savable
type ringAccount struct {
	// limited is false when the creator held CAP_IPC_LOCK in the root user
	// namespace. Linux then records no user, and uid is zero.
	limited bool
	uid     auth.KUID

	// mm is the creator's address space. Like fixedBuf, the ring holds no user
	// reference on mm. All tasks using mm can exit before the ring closes, in
	// which case checkpoint saves mm with zero active users.
	mm *mm.MemoryManager
}

// newRingAccount captures the creator's credentials from ctx and, when ctx is
// a task, its MemoryManager.
func newRingAccount(ctx context.Context) ringAccount {
	var a ringAccount
	if creds := auth.CredentialsFromContext(ctx); creds != nil && !creds.HasRootCapability(linux.CAP_IPC_LOCK) {
		a.limited, a.uid = true, creds.RealKUID
	}
	if t := kernel.TaskFromContext(ctx); t != nil {
		a.mm = t.MemoryManager()
	}
	return a
}
