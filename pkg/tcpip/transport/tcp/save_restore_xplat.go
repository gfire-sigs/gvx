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

package tcp

import (
	"z.gfire.dev/gvx/internal/weakmap"
	"z.gfire.dev/gvx/pkg/sync"
	"z.gfire.dev/gvx/pkg/tcpip"
	"z.gfire.dev/gvx/pkg/tcpip/stack"
)

// FreezeSave stops incoming segment queueing before any endpoint resets
// connections during checkpoint.
//
// +checklocksexclude:e.segmentQueue.mu
func (e *Endpoint) FreezeSave() {
	e.segmentQueue.freeze()
}

// restoreLoading holds the TCP restore barriers for one stack. The root
// stack waits for its endpoints before restoring child stacks. With shared
// barriers, a root listener could wait on a connected child endpoint that
// cannot call Done until the root wait returns.
type restoreLoading struct {
	connected  sync.WaitGroup
	listen     sync.WaitGroup
	connecting sync.WaitGroup
}

// restoreLoadings maps stacks to their restore barriers. Unlike a one-shot
// rungvx restore, an embedded host using DisableHostLockdown can restore and
// destroy stacks repeatedly in one process.
//
// The map uses weak keys, and the barriers do not reference their stacks.
// GC removes entries for unreachable stacks. An explicit Delete could race
// a late Done that looks up the same barrier.
var restoreLoadings weakmap.Map[stack.Stack, *restoreLoading]

// loadingGroups returns the restore barriers owned by st, creating them on
// first use. st must be a restored endpoint's non-nil owning stack.
func loadingGroups(st *stack.Stack) *restoreLoading {
	g, _ := restoreLoadings.LoadOrStore(st, func() *restoreLoading {
		return &restoreLoading{}
	})
	return g
}

// PrepareSave terminates connected endpoints whose route does not support
// save/restore before Stack.beforeSave serializes the transport demuxer and
// port table.
//
// +checklocksexclude:e.segmentQueue.mu
// +checklocksexclude:e.pendingProcessingMu
func (e *Endpoint) PrepareSave() {
	e.segmentQueue.freeze()

	e.mu.Lock()
	epState := e.EndpointState()
	if (epState.connected() || epState.handshake()) &&
		!e.stack.GetAllowConnectedOnSave() &&
		!e.route.HasSaveRestoreCapability() &&
		e.stack.GetRemoveConf() &&
		!e.stack.AllowLiveTCPMigration() {
		e.terminateAtRestore = false
		logDisconnect()
		e.resetConnectionLocked(&tcpip.ErrConnectionAborted{})
		e.mu.Unlock()
		e.purgeSegmentQueue()
		e.Close()
		return
	}
	closed := epState.closed()
	e.mu.Unlock()
	if closed {
		e.purgeSegmentQueue()
	}
}

// FinishRestore purges queued segments on endpoints that transitioned to a
// closed or error state during restore.
//
// +checklocksexclude:e.segmentQueue.mu
func (e *Endpoint) FinishRestore() {
	e.mu.Lock()
	closed := e.EndpointState().closed()
	e.mu.Unlock()
	if closed {
		e.purgeSegmentQueue()
	}
}

// +checklocksexclude:e.segmentQueue.mu
func (e *Endpoint) purgeSegmentQueue() {
	for {
		s := e.segmentQueue.dequeue()
		if s == nil {
			break
		}
		s.DecRef()
	}
}
