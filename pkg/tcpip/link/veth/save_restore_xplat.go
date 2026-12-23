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

package veth

// Restore re-arms the shared packet backlog channel on a restored veth pair
// while leaving v.paused true (set by veth.afterLoad, with closed v.done).
// Packets written during Stack.Restore (such as TCP restore probes) buffer
// safely until Phase 2 calls ResumeLinkEndpoints after every namespace finishes
// restoring, at which point upstream veth.Resume starts the worker goroutine.
//
// +checklocksexclude:e.veth.mu
func (e *Endpoint) Restore() {
	if e == nil || e.veth == nil {
		return
	}
	v := e.veth
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.closed || v.backlogQueue != nil {
		return
	}
	v.backlogQueue = make(chan vethPacket, DefaultBacklogSize)
}
