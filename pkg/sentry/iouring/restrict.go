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
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
)

const (
	// ioRingRegisterLast is one past the highest register opcode in
	// pkg/abi/linux/iouring_xplat.go (IORING_REGISTER_MEM_REGION = 34).
	ioRingRegisterLast = linux.IORING_REGISTER_MEM_REGION + 1

	// maxRestrictions matches Linux IORING_MAX_RESTRICTIONS (3 * IORING_OP_LAST).
	maxRestrictions = 3 * linux.IORING_OP_LAST

	restrictionByteSize = 16
)

// ringRestrictions stores the immutable per-ring allowlist installed by
// IORING_REGISTER_RESTRICTIONS while the ring is disabled.
//
// +stateify savable
type ringRestrictions struct {
	registered       bool
	registerOpMask   uint64
	sqeOpMask        [2]uint64
	sqeFlagsAllowed  uint8
	sqeFlagsRequired uint8
}

func init() {
	RegisterRegisterOp(linux.IORING_REGISTER_RESTRICTIONS, func(t *kernel.Task, r *Ring, arg hostarch.Addr, nrArgs uint32) (int, error) {
		return r.registerRestrictions(t, arg, nrArgs)
	})
}

// parseRestrictions decodes and validates raw restriction entries into a
// ringRestrictions value without mutating ring state.
func parseRestrictions(entries []linux.IOUringRestriction) (ringRestrictions, error) {
	out := ringRestrictions{
		registered: true,
	}
	for _, entry := range entries {
		// Match Linux v6.12 io_uring/register.c:133-162
		// (io_register_restrictions): neither entry.resv nor entry.resv2 is
		// validated, and repeated SQE flag entries overwrite prior masks.
		switch entry.Opcode {
		case linux.IORING_RESTRICTION_REGISTER_OP:
			if uint32(entry.OpOrFlags) >= ioRingRegisterLast {
				return ringRestrictions{}, linuxerr.EINVAL
			}
			out.registerOpMask |= uint64(1) << entry.OpOrFlags
		case linux.IORING_RESTRICTION_SQE_OP:
			if uint32(entry.OpOrFlags) >= linux.IORING_OP_LAST || int(entry.OpOrFlags) >= 128 {
				return ringRestrictions{}, linuxerr.EINVAL
			}
			out.sqeOpMask[entry.OpOrFlags/64] |= uint64(1) << (entry.OpOrFlags % 64)
		case linux.IORING_RESTRICTION_SQE_FLAGS_ALLOWED:
			out.sqeFlagsAllowed = entry.OpOrFlags
		case linux.IORING_RESTRICTION_SQE_FLAGS_REQUIRED:
			out.sqeFlagsRequired = entry.OpOrFlags
		default:
			return ringRestrictions{}, linuxerr.EINVAL
		}
	}
	return out, nil
}

// allowRegisterOp reports whether register opcode op satisfies the allowlist.
func (res *ringRestrictions) allowRegisterOp(op uint32) error {
	if op >= ioRingRegisterLast {
		return linuxerr.EINVAL
	}
	if res.registerOpMask&(uint64(1)<<op) == 0 {
		return linuxerr.EACCES
	}
	return nil
}

// allowSQE reports whether an SQE with opcode op and flags satisfies the
// installed opcode, required-flag, and allowed-flag rules.
func (res *ringRestrictions) allowSQE(op, flags uint8) bool {
	if uint32(op) >= linux.IORING_OP_LAST || int(op) >= 128 {
		return false
	}
	if res.sqeOpMask[op/64]&(uint64(1)<<(op%64)) == 0 {
		return false
	}
	if flags&res.sqeFlagsRequired != res.sqeFlagsRequired {
		return false
	}
	if flags&^(res.sqeFlagsAllowed|res.sqeFlagsRequired) != 0 {
		return false
	}
	return true
}

// registerRestrictions installs a one-time restriction allowlist on a disabled
// ring. Guest memory copies run outside all engine locks.
//
// +checklocksexclude:r.submitMu
func (r *Ring) registerRestrictions(t *kernel.Task, arg hostarch.Addr, nrArgs uint32) (int, error) {
	if t == nil {
		return 0, linuxerr.EINVAL
	}

	r.submitMu.Lock()
	if !r.disabled {
		r.submitMu.Unlock()
		return 0, linuxerr.EBADFD
	}
	if r.restrictions.registered {
		r.submitMu.Unlock()
		return 0, linuxerr.EBUSY
	}
	r.submitMu.Unlock()

	if arg == 0 || nrArgs > maxRestrictions {
		return 0, linuxerr.EINVAL
	}

	entries := make([]linux.IOUringRestriction, nrArgs)
	if nrArgs > 0 {
		buf := make([]byte, int(nrArgs)*restrictionByteSize)
		if _, err := t.CopyInBytes(arg, buf); err != nil {
			return 0, err
		}
		rem := buf
		for i := range entries {
			rem = entries[i].UnmarshalBytes(rem)
		}
	}

	parsed, err := parseRestrictions(entries)
	if err != nil {
		return 0, err
	}

	// Re-verify disabled and single-registration invariants under submitMu so a
	// racing ENABLE_RINGS or second REGISTER_RESTRICTIONS cannot violate them.
	r.submitMu.Lock()
	defer r.submitMu.Unlock()
	if !r.disabled {
		return 0, linuxerr.EBADFD
	}
	if r.restrictions.registered {
		return 0, linuxerr.EBUSY
	}
	r.restrictions = parsed
	return 0, nil
}

// enableRestrictionsLocked activates registered restrictions permanently when
// IORING_REGISTER_ENABLE_RINGS transitions r out of the disabled state.
//
// +checklocks:r.submitMu
func (r *Ring) enableRestrictionsLocked() {
	if !r.restrictions.registered {
		return
	}
	r.restricted = true
	snap := r.restrictions
	r.activeRestrictions.Store(&snap)
}

// enforceRegisterRestriction rejects register opcodes disallowed by active
// restrictions. Active restrictions are immutable after ENABLE_RINGS.
func (r *Ring) enforceRegisterRestriction(op uint32) error {
	res := r.activeRestrictions.Load()
	if res == nil {
		return nil
	}
	return res.allowRegisterOp(op)
}

// enforceSQERestriction rejects SQEs whose opcode or flags violate active
// restrictions.
func (r *Ring) enforceSQERestriction(op, flags uint8) error {
	res := r.activeRestrictions.Load()
	if res == nil {
		return nil
	}
	if !res.allowSQE(op, flags) {
		return linuxerr.EACCES
	}
	return nil
}
