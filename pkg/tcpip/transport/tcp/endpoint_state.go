// Copyright 2018 The gVisor Authors.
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
	"context"
	"fmt"
	"net/netip"

	"z.gfire.dev/gvx/pkg/atomicbitops"
	"z.gfire.dev/gvx/pkg/log"
	"z.gfire.dev/gvx/pkg/sync"
	"z.gfire.dev/gvx/pkg/tcpip"
	"z.gfire.dev/gvx/pkg/tcpip/header"
	"z.gfire.dev/gvx/pkg/tcpip/seqnum"
	"z.gfire.dev/gvx/pkg/tcpip/stack"
)

// logDisconnectOnce ensures we don't spam logs when many connections are terminated.
var logDisconnectOnce sync.Once

func logDisconnect() {
	logDisconnectOnce.Do(func() {
		log.Infof("One or more TCP connections terminated during save restore")
	})
}

// beforeSave is invoked by stateify.
//
// +checklocksexclude:e.segmentQueue.mu
// +checklocksexclude:e.pendingProcessingMu
func (e *Endpoint) beforeSave() {
	// Stop incoming packets.
	e.segmentQueue.freeze()

	e.mu.Lock()
	defer e.mu.Unlock()

	epState := e.EndpointState()
	switch {
	case epState == StateInitial || epState == StateBound:
	case epState.connected() || epState.handshake():
		// Terminate valid connections only for restore.
		if !e.stack.GetAllowConnectedOnSave() && !e.route.HasSaveRestoreCapability() {
			if e.stack.GetRemoveConf() {
				// Terminate the endpoint when resume=false.
				e.terminateAtRestore = false
				if !e.stack.AllowLiveTCPMigration() {
					logDisconnect()
					e.resetConnectionLocked(&tcpip.ErrConnectionAborted{})
					e.mu.Unlock()
					e.Close()
					e.mu.Lock()
				}
			} else {
				// This is set only when resume=true, the termination
				// of this endpoint will happen during restore of the
				// saved snapshot.
				e.terminateAtRestore = true
			}
		}
		fallthrough
	case epState == StateListen:
		// Nothing to do.
	case epState.closed():
		// Nothing to do.
	default:
		panic(fmt.Sprintf("endpoint in unknown state %v", e.EndpointState()))
	}

	e.stack.RegisterResumableEndpoint(e)
}

// saveEndpoints is invoked by stateify.
func (a *acceptQueue) saveEndpoints() []*Endpoint {
	acceptedEndpoints := make([]*Endpoint, a.endpoints.Len())
	for i, e := 0, a.endpoints.Front(); e != nil; i, e = i+1, e.Next() {
		acceptedEndpoints[i] = e.Value.(*Endpoint)
	}
	return acceptedEndpoints
}

// loadEndpoints is invoked by stateify.
func (a *acceptQueue) loadEndpoints(_ context.Context, acceptedEndpoints []*Endpoint) {
	for _, ep := range acceptedEndpoints {
		a.endpoints.PushBack(ep)
	}
}

// saveState is invoked by stateify.
func (e *Endpoint) saveState() EndpointState {
	return e.EndpointState()
}

// loadState is invoked by stateify.
func (e *Endpoint) loadState(_ context.Context, epState EndpointState) {
	// Directly update the state here rather than using e.setEndpointState
	// as the endpoint is still being loaded and the stack reference is not
	// yet initialized.
	e.state.Store(uint32(epState))
}

// afterLoad is invoked by stateify.
func (e *Endpoint) afterLoad(ctx context.Context) {
	// RacyLoad() can be used because we are initializing e.
	e.origEndpointState = e.state.RacyLoad()
	epState := EndpointState(e.origEndpointState)

	// e.stack is now available. state.Load runs all afterLoad hooks before
	// Restore, so each Add on this stack precedes any Wait or Done.
	// The connected barrier also covers endpoints closing an established
	// connection.
	g := loadingGroups(e.stack)
	if epState.connected() {
		g.connected.Add(1)
	}
	switch {
	case epState == StateListen:
		g.listen.Add(1)
	case epState.connecting():
		g.connecting.Add(1)
	}

	// Restore the endpoint to InitialState as it will be moved to
	// its origEndpointState during Restore.
	e.state = atomicbitops.FromUint32(uint32(StateInitial))
	e.stack.RegisterRestoredEndpoint(e)
}

// closeEndpointAtRestore closes a connected or connecting endpoint marked
// for termination and calls Done on its stack's barrier.
func (e *Endpoint) closeEndpointAtRestore() {
	e.mu.Lock()
	defer e.mu.Unlock()

	epState := EndpointState(e.origEndpointState)
	if !epState.connected() && !epState.connecting() {
		log.Debugf("endpoint was marked to terminate at restore in a wrong state, ID: %+v state: %v", e.ID, epState)
		return
	}

	log.Debugf("terminating TCP connection during restore, ID: %+v state: %v", e.ID, epState)

	// Put the endpoint in the error state and do cleanup. Do not
	// attempt to send RST as route will be nil.
	e.purgeReadQueue()
	if epState.connected() {
		e.purgeWriteQueue()
		e.purgePendingRcvQueue()
		e.cleanupLocked()
	}
	e.state.Store(uint32(StateError))
	e.closeNoShutdownLocked()
	tcpip.DeleteDanglingEndpoint(e)

	g := loadingGroups(e.stack)
	if epState.connected() {
		g.connected.Done()
	} else if epState.connecting() {
		g.connecting.Done()
	}
}

// Restore implements tcpip.RestoredEndpoint.Restore.
//
// Within each stack, restore connected endpoints before listeners so they
// can reserve their ports. Restore listeners before connecting endpoints
// so pending connections can find their listeners. Restore bound endpoints
// last to avoid port conflicts.
//
// +checklocksexclude:e.segmentQueue.mu
// +checklocksexclude:e.pendingProcessingMu
func (e *Endpoint) Restore(_ *stack.Stack) {
	if !e.EndpointState().closed() {
		e.keepalive.timer.init(e, e.keepaliveTimerExpired)
	}
	if snd := e.snd; snd != nil {
		snd.resendTimer.init(e, e.snd.retransmitTimerExpired)
		snd.reorderTimer.init(e, e.snd.rc.reorderTimerExpired)
		snd.probeTimer.init(e, e.snd.probeTimerExpired)
		snd.corkTimer.init(e, e.snd.corkTimerExpired)
		snd.ackTimer.init(e, e.snd.ackTimerExpired)
	}
	e.ops.InitHandler(e, e.stack, GetTCPSendBufferLimits, GetTCPReceiveBufferLimits)
	e.segmentQueue.thaw()

	e.mu.Lock()
	id := e.ID
	terminateAtRestore := e.terminateAtRestore
	e.mu.Unlock()

	bind := func() {
		e.mu.Lock()
		defer e.mu.Unlock()
		e.isPortReserved = true

		// Mark endpoint as bound.
		e.setEndpointState(StateBound)
	}

	if terminateAtRestore && !e.stack.AllowLiveTCPMigration() {
		e.closeEndpointAtRestore()
		return
	}

	g := loadingGroups(e.stack)
	epState := EndpointState(e.origEndpointState)
	switch {
	case epState.connected():
		if e.stack.AllowLiveTCPMigration() {
			// Handle dual stack addresses.
			netProto := e.NetProto
			switch e.TransportEndpointInfo.ID.Local.Addr().BitLen() {
			case header.IPv4AddressSizeBits:
				netProto = header.IPv4ProtocolNumber
			case header.IPv6AddressSizeBits:
				netProto = header.IPv6ProtocolNumber
			}
			// Get the new local NIC for source IP and do a FindRoute here to
			// identify if the network config is same. Then only attempt restore,
			// else close the connection on our end.
			r, err := e.stack.FindRoute(0, e.TransportEndpointInfo.ID.Local.Addr(), e.TransportEndpointInfo.ID.Remote.Addr(), netProto, false /* multicastLoop */)
			if err != nil {
				e.closeEndpointAtRestore()
				log.Infof("Cannot find the route %+v", e.TransportEndpointInfo.ID)
				return
			}
			e.boundNICID = r.NICID()
			r.Release()
		}
		bind()
		if !e.connectingAddress.IsValid() {
			e.connectingAddress = e.TransportEndpointInfo.ID.Remote.Addr()
			// This endpoint is accepted by netstack but not yet by
			// the app. If the endpoint is IPv6 but the remote
			// address is IPv4, we need to connect as IPv6 so that
			// dual-stack mode can be properly activated.
			if e.NetProto == header.IPv6ProtocolNumber && e.TransportEndpointInfo.ID.Remote.Addr().BitLen() != header.IPv6AddressSizeBits {
				e.connectingAddress = netip.AddrFrom16(e.TransportEndpointInfo.ID.Remote.Addr().As16())
			}
		}
		// Reset the scoreboard to reinitialize the sack information as
		// we do not restore SACK information.
		e.scoreboard.Reset()
		// Unregister the endpoint before registering again during Connect.
		e.stack.UnregisterTransportEndpoint(e.effectiveNetProtos, header.TCPProtocolNumber, e.TransportEndpointInfo.ID, e, e.boundPortFlags, e.boundBindToDevice)
		e.mu.Lock()
		err := e.connect(tcpip.FullAddress{NIC: e.boundNICID, Addr: e.connectingAddress, Port: e.TransportEndpointInfo.ID.Remote.Port()}, false /* handshake */)
		if _, ok := err.(*tcpip.ErrConnectStarted); !ok {
			log.Warningf("TCP endpoint connect failed for connected endpoint with ID: %+v err: %v", id, err)
			e.mu.Unlock()
			e.Close()
			g.connected.Done()
			return
		}
		e.state.Store(e.origEndpointState)
		log.Infof("connect success: %+v", e.TransportEndpointInfo.ID)
		// For FIN-WAIT-2 and TIME-WAIT we need to start the appropriate timers so
		// that the socket is closed correctly.
		switch epState {
		case StateFinWait2:
			e.maybeStartFinWait2TimerLocked()
		case StateTimeWait:
			e.timeWaitTimer = e.stack.Clock().AfterFunc(e.getTimeWaitDuration(), e.timeWaitTimerExpired)
		}

		if e.ops.GetCorkOption() {
			// Rearm the timer if TCP_CORK is enabled which will
			// drain all the segments in the queue after restore.
			e.snd.corkTimer.enable(MinRTO)
		}
		// Rearm the retransmission timer, which also drives zero-window
		// probing and stands in for any RACK timer that was pending at save.
		if e.snd.writeNext != nil && e.snd.SndWnd == 0 {
			e.snd.enableZeroWindowProbing()
		} else if e.snd.SndUna != e.snd.SndNxt {
			e.snd.resendTimer.enable(e.snd.RTO)
		}
		if e.snd.resendTimer.enabled() {
			// The sender waits on the peer's ACKs, and ACKs that arrived
			// after save are lost. A probe makes the peer reply with its
			// current ACK and window, so the sender does not wait for the
			// timer, which would resend data that the peer may already
			// have and reset the congestion window. A peer in this stack
			// drops segments until its own restore, so the probe is sent
			// once all endpoints are restored.
			e.protocol.mu.Lock()
			e.protocol.restoreProbes = append(e.protocol.restoreProbes, e)
			e.protocol.mu.Unlock()
		}
		e.rcv.delayedACK = e.protocol.delayedACKEnabled()
		if e.rcv.RcvNxt != e.snd.MaxSentAck {
			// Rearm the timer for an ACK that was delayed at save.
			e.snd.ackTimer.enable(delayedAckTimeout)
		}
		e.mu.Unlock()
		e.requeueOnRestore()
		g.connected.Done()
	case epState == StateListen:
		e.stack.AddAsyncLoading(1)
		go func() {
			g.connected.Wait()
			e.LockUser()
			// All endpoints will be moved to initial state after
			// restore. Set endpoint to its original listen state.
			e.setEndpointState(StateListen)
			// Initialize the listening context.
			rcvWnd := seqnum.Size(e.receiveBufferAvailable())
			e.listenCtx = newListenContext(e.stack, e.protocol, e, rcvWnd, e.ops.GetV6Only(), e.NetProto)
			e.UnlockUser()
			e.requeueOnRestore()
			g.listen.Done()
			e.stack.DoneAsyncLoading()
		}()
	case epState == StateConnecting:
		// Initial SYN hasn't been sent yet so initiate a connect.
		e.stack.AddAsyncLoading(1)
		go func() {
			g.connected.Wait()
			g.listen.Wait()
			bind()
			err := e.Connect(tcpip.FullAddress{NIC: e.boundNICID, Addr: e.connectingAddress, Port: e.TransportEndpointInfo.ID.Remote.Port()})
			if _, ok := err.(*tcpip.ErrConnectStarted); !ok {
				log.Warningf("TCP endpoint connect failed for connecting endpoint with ID: %+v err: %v", id, err)
				e.Close()
			}
			g.connecting.Done()
			e.stack.DoneAsyncLoading()
		}()
	case epState == StateSynSent || epState == StateSynRecv:
		e.stack.AddAsyncLoading(1)
		go func() {
			g.connected.Wait()
			g.listen.Wait()
			// Initial SYN has been sent/received so we should bind the
			// ports start the retransmit timer for the SYNs and let it
			// naturally complete the connection.
			bind()
			e.mu.Lock()
			e.setEndpointState(epState)
			r, err := e.stack.FindRoute(e.boundNICID, e.TransportEndpointInfo.ID.Local.Addr(), e.TransportEndpointInfo.ID.Remote.Addr(), e.effectiveNetProtos[0], false /* multicastLoop */)
			if err != nil {
				e.mu.Unlock()
				log.Warningf("FindRoute failed when restoring endpoint w/ ID: %+v err: %v", id, err)
				e.Close()
				g.connecting.Done()
				e.stack.DoneAsyncLoading()
				return
			}
			e.route = r
			timer, err := newBackoffTimer(e.stack.Clock(), InitialRTO, MaxRTO, timerHandler(e, e.h.retransmitHandlerLocked))
			if err != nil {
				panic(fmt.Sprintf("newBackOffTimer(_, %s, %s, _) failed: %s", InitialRTO, MaxRTO, err))
			}
			e.h.retransmitTimer = timer
			g.connecting.Done()
			e.stack.DoneAsyncLoading()
			e.mu.Unlock()
			e.requeueOnRestore()
		}()
	case epState == StateBound:
		e.stack.AddAsyncLoading(1)
		go func() {
			g.connected.Wait()
			g.listen.Wait()
			g.connecting.Wait()
			bind()
			e.stack.DoneAsyncLoading()
		}()
	case epState == StateClose:
		e.mu.Lock()
		e.isPortReserved = false
		e.state.Store(uint32(StateClose))
		e.mu.Unlock()
		e.stack.CompleteTransportEndpointCleanup(e)
		tcpip.DeleteDanglingEndpoint(e)
	case epState == StateError:
		e.state.Store(uint32(StateError))
		e.stack.CompleteTransportEndpointCleanup(e)
		tcpip.DeleteDanglingEndpoint(e)
	}
}

// Resume implements tcpip.ResumableEndpoint.Resume.
//
// +checklocksexclude:e.segmentQueue.mu
func (e *Endpoint) Resume() {
	e.segmentQueue.thaw()
}

// sendRestoreProbe sends an ACK probe to the peer if the endpoint is still
// connected, has a route, and still waits on its peer. The retransmission timer
// covers a probe that fails to send.
//
// +checklocksexclude:e.mu
func (e *Endpoint) sendRestoreProbe() {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.EndpointState().connected() && e.route != nil && e.snd.resendTimer.enabled() {
		e.snd.sendAckProbe()
	}
}

// requeueOnRestore re-adds the endpoint to its processor's run-queue if it has
// queued segments. The run-queue is not saved across checkpoint/restore.
//
// +checklocksexclude:e.segmentQueue.mu
// +checklocksexclude:e.pendingProcessingMu
func (e *Endpoint) requeueOnRestore() {
	if e.segmentQueue.empty() || e.isOwnedByUser() {
		return
	}
	e.protocol.dispatcher.selectProcessor(e.TransportEndpointInfo.ID).queueEndpoint(e)
}
