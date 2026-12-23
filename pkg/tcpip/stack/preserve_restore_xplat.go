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

package stack

import (
	"slices"

	"z.gfire.dev/gvx/pkg/tcpip"
)

type restorableLinkEndpoint interface {
	Restore()
}

type nestedLinkEndpoint interface {
	Child() LinkEndpoint
}

type pausableClock interface {
	Pause()
	Resume()
}

func (s *Stack) pauseClock() {
	s.fib.clockPauseMu.Lock()
	defer s.fib.clockPauseMu.Unlock()
	if s.fib.clockPaused {
		return
	}
	if pc, ok := s.clock.(pausableClock); ok {
		pc.Pause()
	}
	for _, pc := range s.fib.extraClocks {
		pc.Pause()
	}
	s.fib.clockPaused = true
}

func (s *Stack) resumeClock() {
	s.fib.clockPauseMu.Lock()
	defer s.fib.clockPauseMu.Unlock()
	if !s.fib.clockPaused {
		return
	}
	s.fib.clockPaused = false
	for _, pc := range s.fib.extraClocks {
		pc.Resume()
	}
	if pc, ok := s.clock.(pausableClock); ok {
		pc.Resume()
	}
}

func (s *Stack) resumePausedProtocols() {
	if s.fib.protocolsPaused.Swap(false) {
		for _, p := range s.transportProtocols {
			p.proto.Resume()
		}
	}
}

// PauseLinkEndpoints pauses background workers of link endpoints that
// implement PausableLinkEndpoint.
func (s *Stack) PauseLinkEndpoints() {
	for _, ep := range s.pausableLinkEndpoints() {
		ep.Pause()
	}
}

// PauseProtocolsAndClock pauses clocks and transport protocol background
// workers. Repeated calls without an intervening Resume are idempotent.
func (s *Stack) PauseProtocolsAndClock() {
	s.pauseClock()
	if !s.fib.protocolsPaused.Swap(true) {
		for _, p := range s.transportProtocols {
			p.proto.Pause()
		}
	}
}

// ResumeProtocolsAndClock clears stale neighbor pending packets, resumes
// endpoints, runs resume hooks, resumes paused transport protocols, and
// finally resumes clocks, leaving pausable link endpoints paused for Phase 2.
func (s *Stack) ResumeProtocolsAndClock() {
	s.mu.Lock()
	for _, nic := range s.preservedNICs {
		for _, resolver := range nic.linkAddrResolvers {
			resolver.neigh.mu.Lock()
			for _, entry := range resolver.neigh.mu.cache {
				entry.mu.Lock()
				entry.mu.pendingPackets = nil
				entry.mu.Unlock()
			}
			resolver.neigh.mu.Unlock()
		}
	}
	eps := s.resumableEndpoints
	s.resumableEndpoints = nil
	s.mu.Unlock()
	for _, e := range eps {
		e.Resume()
	}
	s.runResumeHooks()
	s.resumePausedProtocols()
	s.resumeClock()
}

// ResumeLinkEndpoints resumes background workers of link endpoints that
// implement PausableLinkEndpoint.
func (s *Stack) ResumeLinkEndpoints() {
	for _, ep := range s.pausableLinkEndpoints() {
		ep.Resume()
	}
}

func (s *Stack) resumePausedOnClose() {
	s.resumePausedProtocols()
	s.resumeClock()
}

func (s *Stack) clearExtraClocks() {
	s.fib.clockPauseMu.Lock()
	if !s.fib.clockPaused {
		s.fib.extraClocks = nil
	}
	s.fib.clockPauseMu.Unlock()
}

func (s *Stack) resetConfigClocks() {
	s.clearExtraClocks()
	s.mu.Lock()
	it := s.tables
	s.mu.Unlock()
	if it != nil {
		it.mu.Lock()
		var itClock tcpip.Clock
		if !it.modified && s.clock != nil {
			it.connections.clock = s.clock
		} else if it.modified && it.connections.clock != s.clock {
			itClock = it.connections.clock
		}
		it.mu.Unlock()
		s.addExtraClock(itClock)
	}
	if s.NFTables() != nil {
		s.fib.clockPauseMu.Lock()
		nftClock := s.fib.nftClock
		s.fib.clockPauseMu.Unlock()
		s.addExtraPausableClock(nftClock)
	} else {
		s.fib.clockPauseMu.Lock()
		s.fib.nftClock = nil
		s.fib.clockPauseMu.Unlock()
	}
}

func (s *Stack) addExtraPausableClock(pc pausableClock) {
	if pc == nil || any(pc) == any(s.clock) {
		return
	}
	s.fib.clockPauseMu.Lock()
	if !slices.Contains(s.fib.extraClocks, pc) {
		s.fib.extraClocks = append(s.fib.extraClocks, pc)
		if s.fib.clockPaused {
			pc.Pause()
		}
	}
	s.fib.clockPauseMu.Unlock()
}

func (s *Stack) addExtraClock(c tcpip.Clock) {
	if c == nil || c == s.clock {
		return
	}
	pc, ok := c.(pausableClock)
	if !ok {
		return
	}
	s.addExtraPausableClock(pc)
}

func (s *Stack) rebindReplacedConfig(st *Stack) {
	if st == nil || st == s {
		return
	}
	s.clearExtraClocks()
	s.mu.Lock()
	it := s.tables
	s.mu.Unlock()
	var itClock tcpip.Clock
	if it != nil && s.clock != nil {
		it.mu.Lock()
		if !it.modified {
			// Unmodified tables skip ConnTrack and have no reaper, so
			// rebinding connections.clock is race-free.
			it.connections.clock = s.clock
		} else if it.connections.clock != s.clock {
			itClock = it.connections.clock
		}
		it.mu.Unlock()
	}
	var stExtras []pausableClock
	st.fib.clockPauseMu.Lock()
	if len(st.fib.extraClocks) > 0 {
		stExtras = slices.Clone(st.fib.extraClocks)
	}
	stNFTClock := st.fib.nftClock
	st.fib.clockPauseMu.Unlock()

	if st.NFTables() != nil {
		if stNFTClock == nil && st.clock != nil && st.clock != s.clock {
			stNFTClock, _ = st.clock.(pausableClock)
		}
	} else {
		stNFTClock = nil
	}
	s.fib.clockPauseMu.Lock()
	s.fib.nftClock = stNFTClock
	s.fib.clockPauseMu.Unlock()

	s.addExtraClock(st.clock)
	s.addExtraClock(itClock)
	s.addExtraPausableClock(stNFTClock)
	for _, pc := range stExtras {
		s.addExtraPausableClock(pc)
	}
}

func (s *Stack) initRestoreState() {
	s.fib.protocolsStarted.Store(true)
}

func (s *Stack) shouldRestoreProtocols() bool {
	return !s.fib.protocolsStarted.Swap(true)
}

// SetChildStackCallbacks registers callbacks invoked when s pauses, resumes,
// or restores.
func (s *Stack) SetChildStackCallbacks(pause, resume, restore func()) {
	s.mu.Lock()
	s.fib.childPause = pause
	s.fib.childResume = resume
	s.fib.childRestore = restore
	s.mu.Unlock()
}

// SetChildLinkCallbacks registers callbacks invoked to pause or resume child
// stack link endpoints separately from protocol and clock transitions.
func (s *Stack) SetChildLinkCallbacks(pauseLinks, resumeLinks func()) {
	s.mu.Lock()
	s.fib.childPauseLinks = pauseLinks
	s.fib.childResumeLinks = resumeLinks
	s.mu.Unlock()
}

func (s *Stack) pauseChildLinkEndpoints() {
	s.mu.RLock()
	fn := s.fib.childPauseLinks
	s.mu.RUnlock()
	if fn != nil {
		fn()
	}
}

func (s *Stack) resumeChildLinkEndpoints() {
	s.mu.RLock()
	fn := s.fib.childResumeLinks
	s.mu.RUnlock()
	if fn != nil {
		fn()
	}
}

// AddAsyncLoading registers delta asynchronous transport restore goroutines
// owned by s.
func (s *Stack) AddAsyncLoading(delta int) {
	s.fib.asyncLoading.Add(delta)
}

// DoneAsyncLoading marks one asynchronous transport restore goroutine owned by
// s as complete.
func (s *Stack) DoneAsyncLoading() {
	s.fib.asyncLoading.Done()
}

// WaitAsyncLoading waits for every asynchronous transport restore goroutine
// owned by s to finish.
func (s *Stack) WaitAsyncLoading() {
	s.fib.asyncLoading.Wait()
}

func (s *Stack) pauseChildStacks() {
	s.mu.RLock()
	fn := s.fib.childPause
	s.mu.RUnlock()
	if fn != nil {
		fn()
	}
}

func (s *Stack) resumeChildStacks() {
	s.mu.RLock()
	fn := s.fib.childResume
	s.mu.RUnlock()
	if fn != nil {
		fn()
	}
}

func (s *Stack) finishRestoredEndpoints() {
	ext := s.ensureExtState()
	ext.mu.Lock()
	eps := ext.restoredEndpoints
	ext.restoredEndpoints = nil
	ext.mu.Unlock()
	for _, ep := range eps {
		if p, ok := ep.(postRestoreTransportEndpoint); ok {
			p.FinishRestore()
		}
	}
}

func (s *Stack) restoreChildStacks() {
	s.mu.RLock()
	fn := s.fib.childRestore
	s.mu.RUnlock()
	if fn != nil {
		fn()
	}
}

func isVirtualPreservedNIC(n *nic) bool {
	if n == nil {
		return false
	}
	if n.kind != "" {
		return true
	}
	if ep, ok := n.NetworkLinkEndpoint.(LinkEndpoint); ok && isPreservedEndpoint(ep) {
		return true
	}
	_, isBridge := n.NetworkLinkEndpoint.(*BridgeEndpoint)
	return isBridge
}

func isPreservableNIC(n *nic) bool {
	return isVirtualPreservedNIC(n) || (n != nil && n.NetworkLinkEndpoint != nil && n.IsLoopback() && n.NetworkLinkEndpoint.Capabilities()&CapabilitySaveRestore != 0)
}

// +checklocks:s.mu
func (s *Stack) maybePreserveNICLocked(id tcpip.NICID, n *nic) {
	if isPreservableNIC(n) {
		s.preservedNICs[id] = n
	}
}

// +checklocks:s.mu
func (s *Stack) resetPreservedConfigLocked() {
	s.fib.restoredNICs = nil
	for id, nic := range s.preservedNICs {
		if !isVirtualPreservedNIC(nic) {
			delete(s.preservedNICs, id)
		}
	}
	s.filterPreservedRoutesLocked()
	s.refreshNICLinkEPsLocked()
}

// +checklocks:s.mu
func (s *Stack) filterPreservedRoutesLocked() {
	if len(s.preservedRoutes) == 0 {
		return
	}
	kept := s.preservedRoutes[:0]
	for _, r := range s.preservedRoutes {
		if _, ok := s.preservedNICs[r.NIC]; ok || r.TableID() != tcpip.RouteTableMain || r.RouteType() != tcpip.RouteTypeUnicast {
			kept = append(kept, r)
		}
	}
	s.preservedRoutes = kept
}

// +checklocks:s.mu
func (s *Stack) prepareRestoreLocked() {
	if s.nics == nil {
		s.nics = make(map[tcpip.NICID]*nic)
	}
	if s.tables == nil {
		s.tables = DefaultTables(s.clock, s.insecureRNG)
	}
	ext := s.ensureExtState()
	ext.mu.Lock()
	ext.restoredEndpoints = append(ext.restoredEndpoints[:0], s.restoredEndpoints...)
	ext.mu.Unlock()
	s.refreshNICLinkEPsLocked()
}

func restoreLinkEndpoint(ep NetworkLinkEndpoint) {
	for ep != nil {
		if r, ok := ep.(restorableLinkEndpoint); ok {
			r.Restore()
			return
		}
		n, ok := ep.(nestedLinkEndpoint)
		if !ok {
			return
		}
		ep = n.Child()
	}
}

// +checklocks:s.mu
func (s *Stack) restorePreservedNICLocked(id tcpip.NICID, n *nic) bool {
	if existing := s.nics[id]; existing != nil && existing != n {
		delete(s.preservedNICs, id)
		s.filterPreservedRoutesLocked()
		return false
	}
	if s.fib.restoredNICs != nil && s.fib.restoredNICs[id] == n {
		if s.nics[id] == nil {
			n.stack = s
			s.nics[id] = n
			s.nicsChanged()
			n.NetworkLinkEndpoint.SetOnCloseAction(func() {
				s.RemoveNIC(id)
			})
		}
		return false
	}
	if s.fib.restoredNICs == nil {
		s.fib.restoredNICs = make(map[tcpip.NICID]*nic)
	}
	s.fib.restoredNICs[id] = n
	restoreLinkEndpoint(n.NetworkLinkEndpoint)
	if n.IsLoopback() {
		s.loopbackNIC = n
	} else if s.externalNetworkingDisabled {
		n.disable()
	}
	for s.nicIDGen.Load() < int32(id) {
		s.nicIDGen.Add(1)
	}
	return true
}
