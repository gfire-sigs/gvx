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

// ringAccount is the account of the task that created a ring. It holds the
// two values that Linux v6.18 io_ring_ctx_alloc records as ctx->user and
// ctx->mm_account. Two rings share buffers only when their accounts are equal.
//
// The engine charges each fixed buffer to the task that registers it, so the
// account decides only whether REGISTER_CLONE_BUFFERS may run.
//
// +stateify savable
type ringAccount struct {
	// limited is false when the creator had CAP_IPC_LOCK in the root user
	// namespace. Linux then records no user, and uid is zero.
	limited bool
	uid     auth.KUID

	// mm is the address space of the creator. The ring holds no reference on
	// it, as fixedBuf does not. The last user can exit before the ring closes,
	// and a checkpoint then saves mm without users.
	mm *mm.MemoryManager
}

// newRingAccount returns the account of the task or the credentials in ctx.
func newRingAccount(ctx context.Context) ringAccount {
	var a ringAccount
	if creds := auth.CredentialsFromContext(ctx); !creds.HasRootCapability(linux.CAP_IPC_LOCK) {
		a.limited, a.uid = true, creds.RealKUID
	}
	if t := kernel.TaskFromContext(ctx); t != nil {
		a.mm = t.MemoryManager()
	}
	return a
}
