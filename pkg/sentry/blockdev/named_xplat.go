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

package blockdev

import (
	"errors"
	"fmt"
	"slices"
	"strings"

	gvcontext "z.gfire.dev/gvx/pkg/context"
)

// ErrExist is the error of Registry.AddNamed when the name or the number of a
// disk is in use.
var ErrExist = errors.New("blockdev: name or number in use")

const (
	// maxNamedNameLen is the longest name of a named disk, in bytes. Linux
	// keeps the name and its terminating zero byte in 32 bytes.
	maxNamedNameLen = 31
	// maxNamedOrder is the largest Order of a named disk.
	maxNamedOrder = 1<<20 - 1
)

// NamedOptions describe a disk for Registry.AddNamed.
type NamedOptions struct {
	// Name is the kernel name of the disk, such as loop0. It has 1 to 31 bytes
	// and no slash.
	Name string
	// Major and Minor are the device numbers of the disk.
	Major, Minor uint32
	// Order is the position of the disk after the virtio disks. It is 0 to
	// 1<<20-1.
	Order int
	// Stats holds the counters of the disk. Nil makes new counters.
	Stats *Stats
	// Sectors returns the capacity in sectors of 512 bytes. Each call of
	// Device.Sectors calls it. Nil means a capacity of 0.
	Sectors func() uint64
	// ReadOnly reports whether the Sentry never writes the disk. Each call of
	// Device.IsReadOnly calls it. Nil means writable.
	ReadOnly func() bool
	// Backing returns the state of the file behind the disk. It returns false when
	// no file is bound, and then the disk has no loop folder. Sysfs calls it under
	// a lock of its file system, so the function takes no lock of the VFS. Nil
	// means that the disk has no file.
	Backing func() (BackingInfo, bool)
	// BackingPath returns the path of the file behind the disk, as seen from the
	// root of the reading task. It returns the empty string when the reader cannot
	// name the file. Sysfs calls it with no lock of its own held. Nil means that the
	// disk has no path.
	BackingPath func(ctx gvcontext.Context) (string, error)
}

// BackingInfo is the state of the file behind a named disk. Sysfs shows it in the
// loop folder of the disk.
type BackingInfo struct {
	// Offset is the byte offset of the disk in the file.
	Offset uint64
	// SizeLimit is the size of the disk in bytes. Zero means no limit.
	SizeLimit uint64
	// AutoClear, PartScan, and DirectIO are the flags of the disk.
	AutoClear, PartScan, DirectIO bool
}

// validateNamed validates the options of AddNamed. It rejects an empty name, a
// name that is too long, a name with a slash, and an Order out of range.
func validateNamed(opts NamedOptions) error {
	switch {
	case opts.Name == "":
		return errors.New("blockdev: empty disk name")
	case len(opts.Name) > maxNamedNameLen:
		return fmt.Errorf("blockdev: disk name %q has more than %d bytes", opts.Name, maxNamedNameLen)
	case strings.Contains(opts.Name, "/"):
		return fmt.Errorf("blockdev: disk name %q has a slash", opts.Name)
	case opts.Order < 0 || opts.Order > maxNamedOrder:
		return fmt.Errorf("blockdev: disk order %d is not in 0 to %d", opts.Order, maxNamedOrder)
	}
	return nil
}

// AddNamed adds a disk with a fixed name and number. It returns ErrExist when
// the name or the number is used by a virtio disk or a named disk.
func (r *Registry) AddNamed(opts NamedOptions) (*Device, error) {
	if err := validateNamed(opts); err != nil {
		return nil, err
	}
	r.attach()
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, d := range r.devices {
		if d.Name == opts.Name || (d.Major == opts.Major && d.Minor == opts.Minor) {
			return nil, ErrExist
		}
	}
	stats := opts.Stats
	if stats == nil {
		stats = NewStats(nil)
	}
	d := &Device{
		Name:          opts.Name,
		Major:         opts.Major,
		Minor:         opts.Minor,
		Stats:         stats,
		reg:           r,
		named:         true,
		order:         opts.Order,
		sectorsFn:     opts.Sectors,
		readOnlyFn:    opts.ReadOnly,
		backingFn:     opts.Backing,
		backingPathFn: opts.BackingPath,
	}
	stats.dev.Store(d)
	r.devices = append(r.devices, d)
	// A duplicate Order is allowed. The stable sort keeps the earlier disk first.
	slices.SortStableFunc(r.devices, compareDevices)
	return d, nil
}

// Named reports whether d came from Registry.AddNamed.
func (d *Device) Named() bool {
	return d.named
}

// IsReadOnly reports whether the Sentry never writes d. A named disk calls its
// ReadOnly function on each call. Other disks report the ReadOnly field.
func (d *Device) IsReadOnly() bool {
	if d.named && d.readOnlyFn != nil {
		return d.readOnlyFn()
	}
	return d.ReadOnly
}

// Backing returns the state of the file behind d. It returns false when no file
// is bound, or when d has no backing function. Only a named disk has one.
func (d *Device) Backing() (BackingInfo, bool) {
	if d.backingFn == nil {
		return BackingInfo{}, false
	}
	return d.backingFn()
}

// BackingPath returns the path of the file behind d, as seen from the root of the
// reader in ctx. It returns the empty string when the reader cannot name the file,
// or when d has no backing function.
func (d *Device) BackingPath(ctx gvcontext.Context) (string, error) {
	if d.backingPathFn == nil {
		return "", nil
	}
	return d.backingPathFn(ctx)
}

// eventSenderBox holds the event sender of a Registry. The box is behind an
// atomic pointer, so SendEvent reads the sender without a lock.
type eventSenderBox struct {
	fn func(ctx gvcontext.Context, d *Device, action string)
}

// SetEventSender sets the function that sends a kernel event for a disk. A nil
// fn removes the sender.
func (r *Registry) SetEventSender(fn func(ctx gvcontext.Context, d *Device, action string)) {
	if fn == nil {
		r.sender.Store(nil)
		return
	}
	r.sender.Store(&eventSenderBox{fn: fn})
}

// SendEvent sends a kernel event with the action for d. Without a sender, and
// for a nil d, it does nothing.
func (r *Registry) SendEvent(ctx gvcontext.Context, d *Device, action string) {
	if r == nil || d == nil {
		return
	}
	box := r.sender.Load()
	if box == nil {
		return
	}
	box.fn(ctx, d, action)
}
