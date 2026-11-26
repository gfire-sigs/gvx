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
	"time"

	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/sync"
)

const kernelRegistryKey = "gvx.iouring"

// Limits bounds io_uring resources for one sandbox.
//
// +stateify savable
type Limits struct {
	MaxRings                 int
	MaxInflight              int
	MaxWorkers               int
	MaxSQPollRings           int
	MaxRegisteredBufferBytes uint64
	SQPollIdleMax            time.Duration
}

// DefaultLimits returns the default per-sandbox io_uring resource bounds.
func DefaultLimits() Limits {
	return Limits{
		MaxRings:                 1024,
		MaxInflight:              65536,
		MaxWorkers:               64,
		MaxSQPollRings:           4,
		MaxRegisteredBufferBytes: 1 << 30,
		SQPollIdleMax:            time.Second,
	}
}

func normalizeLimits(l Limits) (Limits, error) {
	if l.MaxRings < 0 || l.MaxInflight < 0 || l.MaxWorkers < 0 || l.MaxSQPollRings < 0 || l.SQPollIdleMax < 0 {
		return Limits{}, linuxerr.EINVAL
	}
	def := DefaultLimits()
	if l.MaxRings == 0 {
		l.MaxRings = def.MaxRings
	}
	if l.MaxInflight == 0 {
		l.MaxInflight = def.MaxInflight
	}
	if l.MaxWorkers == 0 {
		l.MaxWorkers = def.MaxWorkers
	}
	if l.MaxSQPollRings == 0 {
		l.MaxSQPollRings = def.MaxSQPollRings
	}
	if l.MaxRegisteredBufferBytes == 0 {
		l.MaxRegisteredBufferBytes = def.MaxRegisteredBufferBytes
	}
	if l.SQPollIdleMax == 0 {
		l.SQPollIdleMax = def.SQPollIdleMax
	}
	return l, nil
}

// Registry tracks per-Kernel io_uring limits, active ring counts, and
// in-flight plus overflow CQE reservations.
//
// +stateify savable
type Registry struct {
	mu sync.Mutex `state:"nosave"`

	// +checklocks:mu
	limits Limits

	// +checklocks:mu
	rings int

	// +checklocks:mu
	inflight int
}

func newRegistry() *Registry {
	return &Registry{
		limits: DefaultLimits(),
	}
}

func registryFor(k *kernel.Kernel) *Registry {
	if k == nil {
		return nil
	}
	v := k.LoadOrStoreExtensionState(kernelRegistryKey, func() any {
		return newRegistry()
	})
	return v.(*Registry)
}

// SetLimits configures per-sandbox io_uring limits on k. Zero fields select
// defaults, and negative fields return EINVAL.
func SetLimits(k *kernel.Kernel, l Limits) error {
	if k == nil {
		return linuxerr.EINVAL
	}
	norm, err := normalizeLimits(l)
	if err != nil {
		return err
	}
	reg := registryFor(k)
	reg.mu.Lock()
	reg.limits = norm
	reg.mu.Unlock()
	return nil
}

// LimitsOf returns the active Limits for k, or DefaultLimits if k is nil.
func LimitsOf(k *kernel.Kernel) Limits {
	reg := registryFor(k)
	if reg == nil {
		return DefaultLimits()
	}
	reg.mu.Lock()
	defer reg.mu.Unlock()
	return reg.limits
}

// tryAcquireRing reserves one ring slot against MaxRings.
//
// +checklocksexclude:reg.mu
func (reg *Registry) tryAcquireRing() error {
	if reg == nil {
		return nil
	}
	reg.mu.Lock()
	defer reg.mu.Unlock()
	if reg.rings >= reg.limits.MaxRings {
		return linuxerr.ENOMEM
	}
	reg.rings++
	return nil
}

// releaseRing releases one ring slot back to the sandbox budget.
//
// +checklocksexclude:reg.mu
func (reg *Registry) releaseRing() {
	if reg == nil {
		return
	}
	reg.mu.Lock()
	if reg.rings > 0 {
		reg.rings--
	}
	reg.mu.Unlock()
}

// tryReserveInflight reserves one slot against MaxInflight before consuming an
// SQE. The slot stays reserved while the request runs or while its CQE waits in
// the overflow list.
//
// +checklocksexclude:reg.mu
func (reg *Registry) tryReserveInflight() error {
	if reg == nil {
		return nil
	}
	reg.mu.Lock()
	defer reg.mu.Unlock()
	if reg.inflight >= reg.limits.MaxInflight {
		return linuxerr.EBUSY
	}
	reg.inflight++
	return nil
}

// releaseInflight releases n reserved slots back to the sandbox budget.
//
// +checklocksexclude:reg.mu
func (reg *Registry) releaseInflight(n int) {
	if reg == nil || n <= 0 {
		return
	}
	reg.mu.Lock()
	reg.inflight -= n
	if reg.inflight < 0 {
		reg.inflight = 0
	}
	reg.mu.Unlock()
}

// ringCount returns the active ring count for tests and diagnostics.
//
// +checklocksexclude:reg.mu
func (reg *Registry) ringCount() int {
	if reg == nil {
		return 0
	}
	reg.mu.Lock()
	defer reg.mu.Unlock()
	return reg.rings
}

// inflightCount returns the reserved in-flight and overflow count.
//
// +checklocksexclude:reg.mu
func (reg *Registry) inflightCount() int {
	if reg == nil {
		return 0
	}
	reg.mu.Lock()
	defer reg.mu.Unlock()
	return reg.inflight
}
