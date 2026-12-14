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

package tun

import (
	"runtime"

	"z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/tcpip"
	"z.gfire.dev/gvx/pkg/tcpip/stack"
	"z.gfire.dev/gvx/pkg/waiter"
)

// This file implements IFF_MULTI_QUEUE attachment limits, TUNSETQUEUE attach
// and detach transitions, and Linux-compatible poll readiness for /dev/net/tun.

// maxTapQueues matches Linux drivers/net/tun.c:MAX_TAP_QUEUES.
const maxTapQueues = 256

func yieldForNICRemoval() {
	runtime.Gosched()
}

func (e *tunEndpoint) isClosed() bool {
	return e.closed.Load()
}

// WritePackets drops outbound packets when no queue is attached, matching
// Linux drivers/net/tun.c:tun_net_xmit().
func (e *tunEndpoint) WritePackets(pkts stack.PacketBufferList) (int, tcpip.Error) {
	if e.closed.Load() {
		return 0, &tcpip.ErrClosedForSend{}
	}
	if e.numQueues.Load() == 0 {
		return 0, nil
	}
	return e.Endpoint.WritePackets(pkts)
}

// +checklocks:e.mu
func (e *tunEndpoint) drainLocked() {
	// Bound the drain to currently queued packets so a concurrent WritePackets
	// cannot spin indefinitely while e.mu is held.
	for range e.NumQueued() {
		pkt := e.Read()
		if pkt == nil {
			break
		}
		pkt.DecRef()
	}
}

// +checklocks:e.mu
func (e *tunEndpoint) removeDeviceLocked(dev *Device) {
	for i, existing := range e.devices {
		if existing == dev {
			last := len(e.devices) - 1
			e.devices[i] = e.devices[last]
			e.devices[last] = nil
			e.devices = e.devices[:last]
			return
		}
	}
}

// +checklocksexclude:e.mu
func (e *tunEndpoint) clearDevicesAndDecRef(ctx context.Context) {
	e.mu.Lock()
	e.devices = nil
	e.mu.Unlock()
	e.DecRef(ctx)
}

// attachExistingNIC validates and attaches dev to an existing tunEndpoint. It
// returns (false, nil) when the endpoint is closing or raced with removal.
//
// +checklocksexclude:endpoint.mu
func attachExistingNIC(endpoint *tunEndpoint, flags Flags, dev *Device) (bool, error) {
	endpoint.mu.Lock()
	defer endpoint.mu.Unlock()
	if endpoint.closed.Load() || endpoint.dying {
		return false, nil
	}
	if endpoint.isTap != flags.TAP || endpoint.multiQueue != flags.MultiQueue {
		return false, linuxerr.EINVAL
	}
	if !endpoint.multiQueue && endpoint.numQueues.Load() >= 1 {
		return false, linuxerr.EBUSY
	}
	if int(endpoint.numQueues.Load())+endpoint.numDisabled >= maxTapQueues {
		return false, linuxerr.E2BIG
	}
	if !endpoint.TryIncRef() {
		return false, nil
	}
	if endpoint.numQueues.Load() == 0 {
		endpoint.drainLocked()
	}
	endpoint.numQueues.Add(1)
	endpoint.devices = append(endpoint.devices, dev)
	return true, nil
}

// SetIffWithName services TUNSETIFF ioctl(2) and atomically returns the
// assigned interface name so concurrent detach cannot clear the response.
//
// +checklocksexclude:d.mu
func (d *Device) SetIffWithName(ctx context.Context, s *stack.Stack, name string, flags Flags) (string, error) {
	return d.setIff(ctx, s, name, flags)
}

// GetIff atomically snapshots the attached interface name and flags for
// TUNGETIFF, returning EBADFD when unattached, detached, or closed.
//
// +checklocksexclude:d.mu
func (d *Device) GetIff() (string, Flags, error) {
	d.mu.RLock()
	defer d.mu.RUnlock()
	if d.endpoint == nil || d.endpoint.isClosed() {
		return "", Flags{}, linuxerr.EBADFD
	}
	return d.endpoint.name, d.flags, nil
}

// releaseEndpoint drops d's attached or detached endpoint reference.
//
// +checklocksexclude:d.mu
func (d *Device) releaseEndpoint(ctx context.Context) {
	d.mu.Lock()
	var ep *tunEndpoint
	switch {
	case d.endpoint != nil:
		ep = d.endpoint
		ep.RemoveNotify(d.notifyHandle)
		d.notifyHandle = nil
		d.endpoint = nil
		ep.mu.Lock()
		ep.removeDeviceLocked(d)
		if ep.numQueues.Add(-1) == 0 {
			ep.drainLocked()
		}
		if !ep.persistent && ep.numQueues.Load() == 0 && ep.numDisabled == 0 {
			ep.dying = true
		}
		ep.mu.Unlock()
	case d.detached != nil:
		ep = d.detached
		d.detached = nil
		ep.mu.Lock()
		ep.numDisabled--
		if !ep.persistent && ep.numQueues.Load() == 0 && ep.numDisabled == 0 {
			ep.dying = true
		}
		ep.mu.Unlock()
	}
	d.mu.Unlock()

	if ep != nil {
		ep.DecRef(ctx)
	}
}

// AttachQueue services TUNSETQUEUE(IFF_ATTACH_QUEUE), matching Linux
// drivers/net/tun.c:tun_set_queue().
//
// +checklocksexclude:d.mu
func (d *Device) AttachQueue() error {
	d.mu.Lock()
	ep := d.detached
	if ep == nil {
		d.mu.Unlock()
		return linuxerr.EINVAL
	}
	ep.mu.Lock()
	if ep.closed.Load() {
		ep.mu.Unlock()
		d.mu.Unlock()
		return linuxerr.EINVAL
	}
	if ep.numQueues.Load() == 0 {
		ep.drainLocked()
	}
	ep.numDisabled--
	ep.numQueues.Add(1)
	ep.devices = append(ep.devices, d)
	ep.mu.Unlock()
	d.endpoint = ep
	d.detached = nil
	d.notifyHandle = ep.AddNotify(d)
	hasQueued := ep.NumQueued() > 0
	closed := ep.isClosed()
	d.mu.Unlock()

	if closed {
		d.Notify(waiter.EventErr | waiter.EventHUp)
		return nil
	}
	events := waiter.WritableEvents
	if hasQueued {
		events |= waiter.ReadableEvents
	}
	d.Notify(events)
	return nil
}

// DetachQueue services TUNSETQUEUE(IFF_DETACH_QUEUE), matching Linux
// drivers/net/tun.c:tun_set_queue().
//
// +checklocksexclude:d.mu
func (d *Device) DetachQueue() error {
	d.mu.Lock()
	ep := d.endpoint
	if ep == nil || !d.flags.MultiQueue {
		d.mu.Unlock()
		return linuxerr.EINVAL
	}
	ep.mu.Lock()
	if ep.closed.Load() {
		ep.mu.Unlock()
		d.mu.Unlock()
		return linuxerr.EINVAL
	}
	ep.removeDeviceLocked(d)
	ep.numDisabled++
	if ep.numQueues.Add(-1) == 0 {
		ep.drainLocked()
	}
	ep.mu.Unlock()
	ep.RemoveNotify(d.notifyHandle)
	d.notifyHandle = nil
	d.endpoint = nil
	d.detached = ep
	d.mu.Unlock()

	d.Notify(waiter.EventErr)
	return nil
}

// readiness implements Device.Readiness, returning EventErr when unattached,
// detached, or closed to match Linux drivers/net/tun.c:tun_chr_poll().
//
// +checklocksexclude:d.mu
func (d *Device) readiness(mask waiter.EventMask) waiter.EventMask {
	d.mu.RLock()
	endpoint := d.endpoint
	d.mu.RUnlock()
	if endpoint == nil || endpoint.isClosed() {
		return waiter.EventErr
	}
	if mask&waiter.ReadableEvents != 0 && endpoint.NumQueued() == 0 {
		mask &= ^waiter.ReadableEvents
	}
	return mask & (waiter.ReadableEvents | waiter.WritableEvents)
}
