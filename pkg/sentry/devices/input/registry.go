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

// Package input gives the guest its event files, /dev/input/eventN, and the
// table of the input devices of one sandbox.
//
// The package copies bytes between guest memory and the evdev core in
// pkg/sentry/devices/input/evdev. The core holds the devices, the clients, and
// the event queues. The package registers one character device for each event
// number. It has no path name for them, because the init process of the guest
// makes the nodes from the uevents of the devices.
package input

import (
	"fmt"
	"maps"
	"runtime"
	"slices"
	"sync/atomic"
	"weak"

	"z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/sentry/devices/input/evdev"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
	"z.gfire.dev/gvx/pkg/sync"
)

const (
	// Major is the major number of the event files.
	Major = 13
	// FirstMinor is the minor number of event0. Event number M has the minor FirstMinor+M.
	FirstMinor = 64
	// MaxDevices is the number of event numbers, and so the number of devices that a table holds.
	MaxDevices = 32
	// SysfsDir is the sysfs path of the folder of the input devices, without the
	// mount point. The folder of the device inputN is SysfsDir and "/inputN".
	// The DEVPATH of each uevent and the folders of sysfs share this path.
	SysfsDir = "/devices/virtual/input"

	// groupName is the name that /proc/devices shows for the event files.
	groupName = "input"
	// eventPerms is the mode that the init process gives to an event node.
	eventPerms = 0o660
)

// Registry is the table of the input devices of one sandbox. It gives each
// device an input number and an event number.
//
// The lock of the table guards the numbers and the slots only. No function
// calls a function of a device or a waiter callback while it holds that lock.
type Registry struct {
	mu sync.Mutex
	// nextInput is the number of the next input device. It never goes down.
	nextInput int // +checklocks:mu
	// slots holds the device of each event number, or nil for a free number.
	slots [MaxDevices]*Handle // +checklocks:mu
	// sender sends the kernel events of the devices. SetEventSender sets it.
	sender atomic.Pointer[eventSender]
}

// registries holds the table of each VFS. The map holds the VFS objects weakly,
// so a VFS that a test drops frees its entry. A table holds no VFS. An open
// client does: the notify function of the client holds its file description, and
// that file description holds its mount. The VFS stays alive until Release closes the client.
var registries struct {
	mu sync.Mutex
	m  map[weak.Pointer[vfs.VirtualFilesystem]]*Registry
}

// Of returns the table of the sandbox of v. Each VFS has its own table, and the
// first call for a VFS creates it.
func Of(v *vfs.VirtualFilesystem) *Registry {
	key := weak.Make(v)
	registries.mu.Lock()
	defer registries.mu.Unlock()
	if r, ok := registries.m[key]; ok {
		return r
	}
	if registries.m == nil {
		registries.m = make(map[weak.Pointer[vfs.VirtualFilesystem]]*Registry)
	}
	r := &Registry{}
	registries.m[key] = r
	runtime.AddCleanup(v, func(key weak.Pointer[vfs.VirtualFilesystem]) {
		registries.mu.Lock()
		defer registries.mu.Unlock()
		delete(registries.m, key)
	}, key)
	return r
}

// Register registers the 32 event minors of v: the character devices with the
// major 13 and the minors 64 to 95. They have no path name, so the VFS makes no
// node for them. The group is input, and the mode is 0660.
//
// When one minor fails, Register unregisters the minors that it registered, and
// it leaves the minors of other owners. A failed call therefore changes nothing.
func Register(v *vfs.VirtualFilesystem) error {
	for m := range MaxDevices {
		minor := uint32(FirstMinor + m)
		err := v.RegisterDevice(vfs.CharDevice, Major, minor, eventDevice{minor: minor}, &vfs.RegisterDeviceOptions{
			GroupName: groupName,
			FilePerms: eventPerms,
		})
		if err != nil {
			for done := range m {
				prev := uint32(FirstMinor + done)
				v.UnregisterDevice(vfs.CharDevice, Major, prev, eventDevice{minor: prev})
			}
			return fmt.Errorf("input: register the event file %d:%d: %w", Major, minor, err)
		}
	}
	return nil
}

// Handle is one device of a table. The creator of a device holds its handle.
type Handle struct {
	reg *Registry
	// input and event are the numbers of the device. They never change.
	input, event int
	dev          *evdev.Device
	// caps is the description of the device with the SYN type bit set, as the
	// kernel gives it. Nobody changes it after Add.
	caps evdev.Caps
	// sendMu orders Resend against the start of a removal. Resend holds it for
	// reading while it reads removing and sends the events. RemoveThen holds it
	// for writing while it sets removing.
	sendMu sync.RWMutex
	// removing is set once, when the removal of the device starts.
	removing atomic.Bool
}

// DeviceInfo describes one device of a table.
type DeviceInfo struct {
	// InputName is the name of the input device, such as input0.
	InputName string
	// EventName is the name of the event file, such as event0.
	EventName string
	// Minor is the minor number of the event file. It is FirstMinor plus the event number.
	Minor uint32
	// Caps is a copy of the description of the device. The type bit map has the
	// SYN bit, and the other bit maps are as the creator gave them.
	Caps evdev.Caps
	// Removing is true after the removal of the device started. The table lists
	// the device until its remove events left. A reader of the table must treat
	// such a device as gone.
	Removing bool
}

// Add makes a device with the description caps. It takes the lowest free event
// number and the next input number of the table. It returns the error of
// evdev.NewDevice for a bad description, and ENOSPC when the table holds
// MaxDevices devices. A failed call takes no number. The table keeps its own
// copy of caps.
func (r *Registry) Add(caps evdev.Caps) (*Handle, error) {
	dev, err := evdev.NewDevice(caps)
	if err != nil {
		return nil, err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	event := slices.Index(r.slots[:], nil)
	if event < 0 {
		return nil, linuxerr.ENOSPC
	}
	h := &Handle{
		reg:   r,
		input: r.nextInput,
		event: event,
		dev:   dev,
		caps:  kernelCaps(caps),
	}
	r.nextInput++
	r.slots[event] = h
	return h, nil
}

// kernelCaps returns a copy of c with the SYN bit in the type bit map. The
// kernel sets this bit for every device.
func kernelCaps(c evdev.Caps) evdev.Caps {
	out := cloneCaps(c)
	if len(out.Types) == 0 {
		out.Types = []byte{0}
	}
	out.Types[evdev.EvSyn/8] |= 1 << (evdev.EvSyn % 8)
	return out
}

// cloneCaps returns a copy of c that shares no slice and no map with c.
func cloneCaps(c evdev.Caps) evdev.Caps {
	out := c
	for _, m := range []*[]byte{&out.Types, &out.Keys, &out.Rels, &out.Abs, &out.Msc, &out.Sw, &out.Led, &out.Snd, &out.Ff, &out.Props} {
		*m = slices.Clone(*m)
	}
	if c.AbsInfo != nil {
		out.AbsInfo = make(map[uint16]evdev.AbsInfo, len(c.AbsInfo))
		maps.Copy(out.AbsInfo, c.AbsInfo)
	}
	return out
}

// InputName returns the name of the input device, "input" and its number.
func (h *Handle) InputName() string { return fmt.Sprintf("input%d", h.input) }

// EventName returns the name of the event file, "event" and its number.
func (h *Handle) EventName() string { return fmt.Sprintf("event%d", h.event) }

// Minor returns the minor number of the event file.
func (h *Handle) Minor() uint32 { return uint32(FirstMinor + h.event) }

// Device returns the evdev device. The creator injects events into it.
func (h *Handle) Device() *evdev.Device { return h.dev }

// Remove destroys the device, so that each client gets ENODEV and a wake-up. It
// then frees the event number. The input number stays in use. A second call does nothing.
//
// The device wakes its clients while Remove holds no lock of the table.
func (h *Handle) Remove() {
	h.RemoveThen(nil)
}

// RemoveThen destroys the device, so that each client gets ENODEV and a wake-up.
// It then calls fn, and it frees the event number only after fn returns. The
// input number stays in use. A nil fn does nothing.
//
// The invariant: an event number is free only after the remove events of its
// last device left. The caller sends those events in fn. Without this order,
// another device could take the number at once and send its add event before the
// late remove event, and the init process of the guest would then delete the node
// of the new device. The table still lists the device while fn runs, but every open of
// its event file gives ENODEV.
//
// RemoveThen sets the Removing mark of the device before it calls fn. It waits
// for a Resend of the device that is sending events, so the remove events leave
// after the events of that Resend.
//
// RemoveThen holds no lock of the table while the device wakes its clients and
// while fn runs, so fn can call the table. Call it once for each device. A second
// call calls fn again.
func (h *Handle) RemoveThen(fn func()) {
	h.dev.Destroy()
	h.sendMu.Lock()
	h.removing.Store(true)
	h.sendMu.Unlock()
	// The number is freed even when fn panics.
	defer h.freeEventNumber()
	if fn != nil {
		fn()
	}
}

// freeEventNumber makes the event number of h free for the next Add.
func (h *Handle) freeEventNumber() {
	r := h.reg
	r.mu.Lock()
	defer r.mu.Unlock()
	// A later device can hold the number already, so the slot must still hold h.
	if r.slots[h.event] == h {
		r.slots[h.event] = nil
	}
}

// Devices returns a copy of the description of each device. The order is the
// order of the event numbers. The caller can change the result.
func (r *Registry) Devices() []DeviceInfo {
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []DeviceInfo
	for _, h := range r.slots {
		if h == nil {
			continue
		}
		out = append(out, DeviceInfo{
			InputName: h.InputName(),
			EventName: h.EventName(),
			Minor:     h.Minor(),
			Caps:      cloneCaps(h.caps),
			Removing:  h.removing.Load(),
		})
	}
	return out
}

// Resend sends the two kernel events of action again for the device with the
// input name inputName. It sends the events in the order of the uevents of
// Add and Remove: the event file first for the remove action, and the input
// device first for every other action. It gives ENOENT when the table has no
// such device, and when the removal of the device started.
//
// Resend holds the send lock of that one device while it calls the sender, so a
// removal that starts later waits for the events of Resend. No event of a Resend
// then follows the remove events of its device. Resend holds no lock of the table.
func (r *Registry) Resend(ctx context.Context, inputName, action string) error {
	h := r.find(inputName)
	if h == nil {
		return linuxerr.ENOENT
	}
	h.sendMu.RLock()
	defer h.sendMu.RUnlock()
	if h.removing.Load() {
		return linuxerr.ENOENT
	}
	r.sendUevents(ctx, action, h)
	return nil
}

// find returns the device with the input name, or nil when the table has none.
func (r *Registry) find(inputName string) *Handle {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, h := range r.slots {
		if h != nil && h.InputName() == inputName {
			return h
		}
	}
	return nil
}

// device returns the evdev device of the event minor, or nil when no device has it.
func (r *Registry) device(minor uint32) *evdev.Device {
	event := int(minor) - FirstMinor
	if event < 0 || event >= MaxDevices {
		return nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if h := r.slots[event]; h != nil {
		return h.dev
	}
	return nil
}
