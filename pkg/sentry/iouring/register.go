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
	"fmt"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
)

// RegisterFunc implements one io_uring_register(2) opcode.
type RegisterFunc func(t *kernel.Task, r *Ring, arg hostarch.Addr, nrArgs uint32) (int, error)

// registerOpTable is a code-only registry filled once from package init.
var registerOpTable = make(map[uint32]RegisterFunc)

// RegisterRegisterOp registers fn for io_uring_register opcode op.
// Call it only from package init.
func RegisterRegisterOp(op uint32, fn RegisterFunc) {
	if _, exists := registerOpTable[op]; exists {
		panic(fmt.Sprintf("iouring: duplicate register opcode %d", op))
	}
	registerOpTable[op] = fn
}

func init() {
	RegisterRegisterOp(linux.IORING_REGISTER_ENABLE_RINGS, registerEnableRings)
}

// +checklocksexclude:r.submitMu
func registerEnableRings(t *kernel.Task, r *Ring, arg hostarch.Addr, nrArgs uint32) (int, error) {
	if arg != 0 || nrArgs != 0 {
		return 0, linuxerr.EINVAL
	}
	r.submitMu.Lock()
	if !r.disabled {
		r.submitMu.Unlock()
		return 0, linuxerr.EBADFD
	}
	if r.singleIssuer && r.issuerTask == nil {
		r.issuerTask = t
	}
	r.enableRestrictionsLocked()
	r.disabled = false
	r.submitMu.Unlock()
	r.startSQPoll()
	return 0, nil
}

// Register dispatches one io_uring_register(2) operation against r.
//
// +checklocksexclude:r.registerMu
// +checklocksexclude:r.submitMu
func (r *Ring) Register(t *kernel.Task, op uint32, arg hostarch.Addr, nrArgs uint32) (int, error) {
	switch op {
	case linux.IORING_REGISTER_ENABLE_RINGS, linux.IORING_REGISTER_RESTRICTIONS:
		if !r.isDisabled() {
			// Match Linux SYSCALL_DEFINE4(io_uring_register) ->
			// __io_uring_register: check SINGLE_ISSUER (-EEXIST) first, then
			// active restrictions (-EACCES), then already-enabled (-EBADFD).
			if err := r.CheckSingleIssuer(t); err != nil {
				return 0, err
			}
			if err := r.enforceRegisterRestriction(op); err != nil {
				return 0, err
			}
			return 0, linuxerr.EBADFD
		}
		r.registerMu.Lock()
		defer r.registerMu.Unlock()
		if !r.isDisabled() {
			if err := r.CheckSingleIssuer(t); err != nil {
				return 0, err
			}
			if err := r.enforceRegisterRestriction(op); err != nil {
				return 0, err
			}
			return 0, linuxerr.EBADFD
		}
		if op == linux.IORING_REGISTER_RESTRICTIONS {
			if err := r.CheckSingleIssuer(t); err != nil {
				return 0, err
			}
		}
	default:
		// Enabling is one-way. Only a disabled ring needs to exclude
		// concurrent changes to its restrictions during dispatch.
		if r.isDisabled() {
			r.registerMu.RLock()
			defer r.registerMu.RUnlock()
		}
		if err := r.CheckSingleIssuer(t); err != nil {
			return 0, err
		}
		if err := r.enforceRegisterRestriction(op); err != nil {
			return 0, err
		}
	}
	fn, ok := registerOpTable[op]
	if !ok {
		return 0, linuxerr.EINVAL
	}
	return fn(t, r, arg, nrArgs)
}
