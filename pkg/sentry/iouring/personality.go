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
	"math"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/sentry/kernel/auth"
)

// personalityTable stores registered credentials for one ring.
// Identifiers start at 1 and wrap cyclically up to the configured per-ring
// limit (at most 65535), matching Linux XA_LIMIT(1, USHRT_MAX).
//
// +stateify savable
type personalityTable struct {
	nextID  uint16
	entries map[uint16]*auth.Credentials
}

func init() {
	RegisterRegisterOp(linux.IORING_REGISTER_PERSONALITY, func(t *kernel.Task, r *Ring, arg hostarch.Addr, nrArgs uint32) (int, error) {
		return r.registerPersonality(t, arg, nrArgs)
	})
	RegisterRegisterOp(linux.IORING_UNREGISTER_PERSONALITY, func(t *kernel.Task, r *Ring, arg hostarch.Addr, nrArgs uint32) (int, error) {
		return r.unregisterPersonality(t, arg, nrArgs)
	})
}

// registerPersonality captures t's immutable credentials in r's personality
// table and returns the allocated positive identifier.
//
// +checklocksexclude:r.tableMu
func (r *Ring) registerPersonality(t *kernel.Task, arg hostarch.Addr, nrArgs uint32) (int, error) {
	if t == nil || arg != 0 || nrArgs != 0 {
		return 0, linuxerr.EINVAL
	}
	creds := t.Credentials()
	if creds == nil {
		return 0, linuxerr.EINVAL
	}

	limit := r.registry.maxPersonalitiesLimit()
	if limit > math.MaxUint16 {
		limit = math.MaxUint16
	}

	r.tableMu.Lock()
	defer r.tableMu.Unlock()

	if len(r.personalities.entries) >= limit {
		return 0, linuxerr.EBUSY
	}
	if err := r.registry.tryReservePersonality(); err != nil {
		return 0, err
	}
	if r.personalities.entries == nil {
		r.personalities.entries = make(map[uint16]*auth.Credentials)
	}

	start := r.personalities.nextID
	if start == 0 || int(start) > limit {
		start = 1
	}
	id := start
	for {
		if _, used := r.personalities.entries[id]; !used {
			r.personalities.entries[id] = creds
			next := uint32(id) + 1
			if next > uint32(limit) {
				next = 1
			}
			r.personalities.nextID = uint16(next)
			return int(id), nil
		}
		next := uint32(id) + 1
		if next > uint32(limit) {
			next = 1
		}
		id = uint16(next)
		if id == start {
			r.registry.releasePersonality()
			return 0, linuxerr.EBUSY
		}
	}
}

// unregisterPersonality removes the registered credentials identified by
// nrArgs from r's personality table.
//
// +checklocksexclude:r.tableMu
func (r *Ring) unregisterPersonality(_ *kernel.Task, arg hostarch.Addr, nrArgs uint32) (int, error) {
	if arg != 0 || nrArgs == 0 || nrArgs > math.MaxUint16 {
		return 0, linuxerr.EINVAL
	}
	id := uint16(nrArgs)

	r.tableMu.Lock()
	if _, ok := r.personalities.entries[id]; !ok {
		r.tableMu.Unlock()
		return 0, linuxerr.EINVAL
	}
	delete(r.personalities.entries, id)
	if len(r.personalities.entries) == 0 {
		r.personalities.entries = nil
	}
	r.tableMu.Unlock()

	r.registry.releasePersonality()
	return 0, nil
}

// lookupPersonality returns the credentials registered under id on r.
//
// +checklocksexclude:r.tableMu
func (r *Ring) lookupPersonality(id uint16) (*auth.Credentials, error) {
	if id == 0 {
		return nil, linuxerr.EINVAL
	}
	r.tableMu.RLock()
	creds, ok := r.personalities.entries[id]
	r.tableMu.RUnlock()
	if !ok || creds == nil {
		return nil, linuxerr.EINVAL
	}
	return creds, nil
}

// resolveRequestCreds selects the registered personality credentials when
// persID is nonzero, or snapshots the submitting task's current credentials.
//
// +checklocksexclude:r.tableMu
func (r *Ring) resolveRequestCreds(ctx context.Context, t *kernel.Task, persID uint16) (*auth.Credentials, error) {
	if persID != 0 {
		return r.lookupPersonality(persID)
	}
	if t != nil {
		return t.Credentials(), nil
	}
	return auth.CredentialsFromContext(ctx), nil
}

// clearPersonalities drops all registered credentials during ring teardown.
//
// +checklocksexclude:r.tableMu
func (r *Ring) clearPersonalities() {
	r.tableMu.Lock()
	n := len(r.personalities.entries)
	r.personalities.entries = nil
	r.personalities.nextID = 0
	r.tableMu.Unlock()
	r.registry.releasePersonalitiesN(n)
}
