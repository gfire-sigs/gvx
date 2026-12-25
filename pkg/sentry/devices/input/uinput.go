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

package input

import (
	"bytes"
	"encoding/binary"
	"fmt"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/sentry/arch"
	"z.gfire.dev/gvx/pkg/sentry/devices/input/evdev"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/sentry/kernel/auth"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
	"z.gfire.dev/gvx/pkg/sync"
	"z.gfire.dev/gvx/pkg/usermem"
	"z.gfire.dev/gvx/pkg/waiter"
)

// The identity of /dev/uinput.
const (
	// uinputMinor is the minor number of /dev/uinput in the misc major.
	uinputMinor = 223
	// uinputPath is the name of the device node.
	uinputPath = "uinput"
	// uinputGroup is the name that /proc/devices shows for the device.
	uinputGroup = "misc"
	// uinputPerms is the mode of the device node.
	uinputPerms = 0o600
)

// The ioctl numbers of /dev/uinput on a Linux kernel. The set bit
// calls take the bit as the value of the argument, not as a pointer.
const (
	uinputGetVersion = 0x8004552d
	uinputSetEvBit   = 0x40045564
	uinputSetKeyBit  = 0x40045565
	uinputSetRelBit  = 0x40045566
	uinputSetAbsBit  = 0x40045567
	uinputSetPropBit = 0x4004556e
	uinputAbsSetup   = 0x401c5504
	uinputDevSetup   = 0x405c5503
	uinputCreate     = 0x5501
	uinputDestroy    = 0x5502
	// uinputGetSysname is the number of the get name call with the size 0. The call
	// takes the size of its buffer from the size field of the number.
	uinputGetSysname = 0x8000552c

	// uinputVersion is the version that the get version call writes.
	uinputVersion = 5
	// uinputAbsSetupBytes is the size of the argument of the axis setup call: a 16-bit
	// axis code, 2 bytes of padding, and 6 signed 32-bit values.
	uinputAbsSetupBytes = 28
	// uinputDevSetupBytes is the size of the argument of the device setup call: 4 IDs
	// of 16 bits, a name of 80 bytes, and 4 bytes that gvx ignores.
	uinputDevSetupBytes = 92
	// uinputMaxRecords is the largest number of records that one write takes.
	uinputMaxRecords = 256
)

// The sizes in bytes of the bit maps that a setup builds. The sizes are the bit
// counts 32, 768, 16, 64, and 32 of the set bit calls, divided by 8.
const (
	setupTypeBytes = 4
	setupKeyBytes  = 96
	setupRelBytes  = 2
	setupAbsBytes  = 8
	setupPropBytes = 4
	// setupAxes is the number of absolute axes.
	setupAxes = setupAbsBytes * 8
)

// RegisterUinput registers /dev/uinput in v, with the misc major 10 and the minor
// 223. The path name is uinput, the group is misc, and the mode is 0600. The
// device makes its input devices in the table of the VFS of the open.
func RegisterUinput(v *vfs.VirtualFilesystem) error {
	err := v.RegisterDevice(vfs.CharDevice, linux.MISC_MAJOR, uinputMinor, uinputDevice{}, &vfs.RegisterDeviceOptions{
		GroupName: uinputGroup,
		Pathname:  uinputPath,
		FilePerms: uinputPerms,
	})
	if err != nil {
		return fmt.Errorf("input: register /dev/uinput: %w", err)
	}
	return nil
}

// uinputDevice implements vfs.Device for /dev/uinput.
type uinputDevice struct{}

// Open implements vfs.Device.Open. Every open mode succeeds, and each open has its
// own empty setup.
func (uinputDevice) Open(ctx context.Context, mnt *vfs.Mount, vfsd *vfs.Dentry, opts vfs.OpenOptions) (*vfs.FileDescription, error) {
	fd := &uinputFD{reg: Of(mnt.Filesystem().VirtualFilesystem())}
	if err := fd.vfsfd.Init(fd, opts.Flags, auth.CredentialsFromContext(ctx), mnt, vfsd, &vfs.FileDescriptionOptions{
		UseDentryMetadata: true,
		SpecialFile:       true,
	}); err != nil {
		return nil, err
	}
	return &fd.vfsfd, nil
}

// uinputSetup holds the calls that a file made before its create call. It holds
// no lock, because the file guards it.
type uinputSetup struct {
	types [setupTypeBytes]byte
	keys  [setupKeyBytes]byte
	rels  [setupRelBytes]byte
	abs   [setupAbsBytes]byte
	props [setupPropBytes]byte
	// absInfo holds the axis setup of each axis, and absSet has bit n set when the
	// call set up axis n. The create call keeps the info of the axes that have their bit.
	absInfo [setupAxes]evdev.AbsInfo
	absSet  uint64
	id      evdev.ID
	name    string
	// named is set by the device setup call. The create call needs it.
	named bool
}

// setBit sets the bit v of the map that the set bit call cmd names. It gives
// EINVAL for a bit that is not below the bit count of the map.
func (s *uinputSetup) setBit(cmd uint32, v uint64) error {
	var bits []byte
	switch cmd {
	case uinputSetEvBit:
		bits = s.types[:]
	case uinputSetKeyBit:
		bits = s.keys[:]
	case uinputSetRelBit:
		bits = s.rels[:]
	case uinputSetAbsBit:
		bits = s.abs[:]
	case uinputSetPropBit:
		bits = s.props[:]
	default:
		return linuxerr.EINVAL
	}
	if v >= uint64(len(bits))*8 {
		return linuxerr.EINVAL
	}
	bits[v/8] |= 1 << (v % 8)
	return nil
}

// absSetup stores the axis setup in the 28 bytes of in. An axis of 64 or more
// gives ERANGE, and a minimum above the maximum gives EINVAL.
func (s *uinputSetup) absSetup(in []byte) error {
	code := binary.LittleEndian.Uint16(in)
	if code >= setupAxes {
		return linuxerr.ERANGE
	}
	// The values follow the 2 bytes of the code and 2 bytes of padding.
	value := func(i int) int32 { return int32(binary.LittleEndian.Uint32(in[4+4*i:])) }
	info := evdev.AbsInfo{
		Value:      value(0),
		Minimum:    value(1),
		Maximum:    value(2),
		Fuzz:       value(3),
		Flat:       value(4),
		Resolution: value(5),
	}
	if info.Minimum > info.Maximum {
		return linuxerr.EINVAL
	}
	s.absInfo[code] = info
	s.absSet |= 1 << code
	// Linux uinput_abs_setup sets the axis capability bit automatically.
	s.abs[code/8] |= 1 << (code % 8)
	return nil
}

// devSetup stores the IDs and the name of the 92 bytes of in. The name ends at its
// first zero byte and must be non-empty (matching Linux uinput_dev_setup). A name
// of 80 bytes without a zero byte keeps its first 79 bytes, because the core
// allows at most evdev.NameMax-1 bytes.
func (s *uinputSetup) devSetup(in []byte) error {
	name := in[8 : 8+evdev.NameMax]
	if i := bytes.IndexByte(name, 0); i >= 0 {
		name = name[:i]
	}
	if len(name) == 0 {
		return linuxerr.EINVAL
	}
	s.id = evdev.ID{
		Bustype: binary.LittleEndian.Uint16(in[0:]),
		Vendor:  binary.LittleEndian.Uint16(in[2:]),
		Product: binary.LittleEndian.Uint16(in[4:]),
		Version: binary.LittleEndian.Uint16(in[6:]),
	}
	s.name = string(name[:min(len(name), evdev.NameMax-1)])
	s.named = true
	return nil
}

// caps returns the description of the device that the setup makes. It shares the
// bit maps with the setup, so the caller must use it before the setup changes.
// The bit map of an event type whose type bit is not set is empty. The kernel
// clears it at the create call. On a Linux kernel, a key bit without the KEY type
// bit gives the type bits 01 and key bits that are all zero. An axis
// keeps its info only when its bit is set, because the core rejects the info of an
// axis without its bit.
func (s *uinputSetup) caps() evdev.Caps {
	c := evdev.Caps{
		Name:  s.name,
		ID:    s.id,
		Types: s.types[:],
		Props: s.props[:],
	}
	typeSet := func(typ uint16) bool { return bitSet(s.types[:], int(typ)) }
	if typeSet(evdev.EvKey) {
		c.Keys = s.keys[:]
	}
	if typeSet(evdev.EvRel) {
		c.Rels = s.rels[:]
	}
	if typeSet(evdev.EvAbs) {
		c.Abs = s.abs[:]
		for axis := range setupAxes {
			if s.absSet&(1<<axis) != 0 && bitSet(s.abs[:], axis) {
				if c.AbsInfo == nil {
					c.AbsInfo = make(map[uint16]evdev.AbsInfo)
				}
				c.AbsInfo[uint16(axis)] = s.absInfo[axis]
			}
		}
	}
	return c
}

// uinputFD is one open of /dev/uinput. It is in the setup state, the created
// state, or, after a destroy call, an empty setup state. It implements
// vfs.FileDescriptionImpl.
//
// The lock mu guards the setup, the device, and the turn. No function calls the
// event sender, a notify function of the core, or a waiter callback while it
// holds mu. The lock order is mu, then the lock of the table.
type uinputFD struct {
	vfsfd vfs.FileDescription
	vfs.FileDescriptionDefaultImpl
	vfs.DentryMetadataFileDescriptionImpl
	vfs.NoLockFD

	// reg is the table of the sandbox. It never changes.
	reg *Registry

	mu sync.Mutex
	// setup holds the calls before the create call. A destroy call clears it.
	setup uinputSetup // +checklocks:mu
	// device is the created device, or nil in the setup state.
	device *Handle // +checklocks:mu
	// turn is closed when the last create or destroy call has sent its events. A
	// later call waits for it, so the events of the calls stay in the order of the
	// calls. It is nil before the first call.
	turn chan struct{} // +checklocks:mu
}

var _ vfs.FileDescriptionImpl = (*uinputFD)(nil)

// Release implements vfs.FileDescriptionImpl.Release. It removes a created device,
// with the two remove events.
func (fd *uinputFD) Release(ctx context.Context) {
	fd.destroy(ctx)
}

// Read implements vfs.FileDescriptionImpl.Read. The file has no data to read: it
// gives ENODEV before the create call and ErrWouldBlock after it, as on a Linux
// kernel. A blocking read then waits until a signal. A destroy call does not
// wake a blocked read, and the read stays blocked, as it does on Linux. A probe
// on a Linux kernel found the read still blocked 1 s after the destroy call. This
// file keeps no waiter list, so no wake-up exists.
func (fd *uinputFD) Read(context.Context, usermem.IOSequence, vfs.ReadOptions) (int64, error) {
	if !fd.created() {
		return 0, linuxerr.ENODEV
	}
	return 0, linuxerr.ErrWouldBlock
}

// created reports whether the file is in the created state.
func (fd *uinputFD) created() bool {
	fd.mu.Lock()
	defer fd.mu.Unlock()
	return fd.device != nil
}

// Readiness implements waiter.Waitable.Readiness. A read never has data, so the
// file is never readable. A write is always possible. The file is not
// epollable, so epoll_ctl gives EPERM, where Linux accepts the file. The image
// does not add /dev/uinput to an epoll set, so this is a limit of gvx.
func (fd *uinputFD) Readiness(mask waiter.EventMask) waiter.EventMask {
	return mask & (waiter.EventOut | waiter.EventWrNorm)
}

// Write implements vfs.FileDescriptionImpl.Write. A write of 0 bytes gives 0,
// before and after the create call, as on a Linux kernel. Any other
// write gives EINVAL before the create call and for a buffer of less than one
// record. Otherwise it takes whole records of 24 bytes, at most 256, and it
// ignores the bytes after the last whole record. It injects the records into the
// device with one call of Inject, and it returns the bytes of the records that it
// took.
//
// A copy that faults still injects the whole records before the fault, and the
// write gives EFAULT. On a Linux kernel, 72 bytes with 48 mapped inject 2 records
// and give EFAULT. The result is 0 with the error, not a partial count, because
// the write system call turns a partial count into a success and hides the EFAULT.
func (fd *uinputFD) Write(ctx context.Context, src usermem.IOSequence, opts vfs.WriteOptions) (int64, error) {
	size := src.NumBytes()
	if size == 0 {
		return 0, nil
	}
	fd.mu.Lock()
	h := fd.device
	fd.mu.Unlock()
	if h == nil {
		return 0, linuxerr.EINVAL
	}
	count := min(size/evdev.RecordSize, uinputMaxRecords)
	if count == 0 {
		return 0, linuxerr.EINVAL
	}
	buf := make([]byte, count*evdev.RecordSize)
	n, err := src.TakeFirst64(count*evdev.RecordSize).CopyIn(ctx, buf)
	if whole := n / evdev.RecordSize; whole > 0 {
		evs := make([]evdev.Event, whole)
		for i := range evs {
			evs[i] = evdev.UnmarshalEvent(buf[i*evdev.RecordSize:])
		}
		var clock evdev.Clock
		if k := kernel.KernelFromContext(ctx); k != nil {
			clock = KernelClock(k)
		}
		h.Device().Inject(evs, clock)
	}
	if err != nil {
		return 0, err
	}
	return int64(n / evdev.RecordSize * evdev.RecordSize), nil
}

// Ioctl implements vfs.FileDescriptionImpl.Ioctl. The code below names each
// call. A setup call after the create call gives EINVAL, also when its argument
// is not valid or not mapped. Any call that the code does not name gives EINVAL.
func (fd *uinputFD) Ioctl(ctx context.Context, uio usermem.IO, sysno uintptr, args arch.SyscallArguments) (uintptr, error) {
	cmd := args[1].Uint()
	arg := uint64(args[2].Value)
	switch cmd {
	case uinputGetVersion:
		return 0, copyOutBytes(ctx, uio, arg, []byte{uinputVersion, 0, 0, 0})
	case uinputSetEvBit, uinputSetKeyBit, uinputSetRelBit, uinputSetAbsBit, uinputSetPropBit:
		return 0, fd.setBit(cmd, arg)
	case uinputAbsSetup, uinputDevSetup:
		return 0, fd.setupCall(ctx, uio, cmd, arg)
	case uinputCreate:
		return 0, fd.create(ctx)
	case uinputDestroy:
		fd.destroy(ctx)
		return 0, nil
	}
	if cmd&^(ioctlSizeMask<<ioctlSizeShift) == uinputGetSysname {
		return fd.sysname(ctx, uio, arg, int(cmd>>ioctlSizeShift&ioctlSizeMask))
	}
	return 0, linuxerr.EINVAL
}

// copyInBytes copies n bytes from guest memory at addr.
func copyInBytes(ctx context.Context, uio usermem.IO, addr uint64, n int) ([]byte, error) {
	b := make([]byte, n)
	if _, err := uio.CopyIn(ctx, hostarch.Addr(addr), b, usermem.IOOpts{}); err != nil {
		return nil, linuxerr.EFAULT
	}
	return b, nil
}

// copyOutBytes copies b to guest memory at addr.
func copyOutBytes(ctx context.Context, uio usermem.IO, addr uint64, b []byte) error {
	if _, err := uio.CopyOut(ctx, hostarch.Addr(addr), b, usermem.IOOpts{}); err != nil {
		return linuxerr.EFAULT
	}
	return nil
}

// setBit runs a set bit call.
func (fd *uinputFD) setBit(cmd uint32, v uint64) error {
	fd.mu.Lock()
	defer fd.mu.Unlock()
	if fd.device != nil {
		return linuxerr.EINVAL
	}
	return fd.setup.setBit(cmd, v)
}

// setupCall runs the axis setup call or the device setup call, with the argument
// at addr in guest memory. After the create call it gives EINVAL before it copies
// the argument, so an unmapped argument does not give EFAULT. A create call can
// run while the copy runs, so the call reads the state again under the lock.
func (fd *uinputFD) setupCall(ctx context.Context, uio usermem.IO, cmd uint32, addr uint64) error {
	if fd.created() {
		return linuxerr.EINVAL
	}
	size := uinputAbsSetupBytes
	if cmd == uinputDevSetup {
		size = uinputDevSetupBytes
	}
	in, err := copyInBytes(ctx, uio, addr, size)
	if err != nil {
		return err
	}
	fd.mu.Lock()
	defer fd.mu.Unlock()
	if fd.device != nil {
		return linuxerr.EINVAL
	}
	if cmd == uinputAbsSetup {
		return fd.setup.absSetup(in)
	}
	return fd.setup.devSetup(in)
}

// nextTurn starts the turn of a call that sends events. It returns the channel
// that the previous call closes when it has sent its events, or nil, and the
// channel that the caller must close when it has sent its own events.
//
// +checklocks:fd.mu
func (fd *uinputFD) nextTurn() (prev, mine chan struct{}) {
	prev = fd.turn
	mine = make(chan struct{})
	fd.turn = mine
	return prev, mine
}

// create runs the create call. It gives EINVAL without a device setup and after
// a create call. It adds the device to the table, and then it sends the two add
// events after the turn of the previous call. The file is in the created state
// before the events leave, so a guest that reads an event can ask for the name.
//
// After its turn, the call waits until each uevent reader that got the add
// events took them, for a limited time. The listener of the guest then had the
// chance to make the device node, which the caller uses right after the call. A
// Linux kernel gives no such order. The wait ends early on an interrupt, and the
// call succeeds in every case, because the device exists.
func (fd *uinputFD) create(ctx context.Context) error {
	fd.mu.Lock()
	if fd.device != nil || !fd.setup.named {
		fd.mu.Unlock()
		return linuxerr.EINVAL
	}
	h, err := fd.reg.Add(fd.setup.caps())
	if err != nil {
		fd.mu.Unlock()
		return err
	}
	fd.device = h
	prev, mine := fd.nextTurn()
	fd.mu.Unlock()

	if wait := fd.sendInTurn(ctx, prev, mine, h); wait != nil {
		wait(ctx)
	}
	return nil
}

// sendInTurn sends the add events of h after the turn prev, and then it ends
// the turn mine. It returns the wait function of the events, or nil.
func (fd *uinputFD) sendInTurn(ctx context.Context, prev, mine chan struct{}, h *Handle) func(context.Context) {
	defer close(mine)
	if prev != nil {
		<-prev
	}
	return fd.reg.sendUevents(ctx, "add", h)
}

// destroy runs the destroy call, and Release runs it too. It always clears the
// setup. It removes a created device and sends the two remove events after the
// turn of the previous call.
func (fd *uinputFD) destroy(ctx context.Context) {
	fd.mu.Lock()
	h := fd.device
	fd.device = nil
	fd.setup = uinputSetup{}
	if h == nil {
		fd.mu.Unlock()
		return
	}
	prev, mine := fd.nextTurn()
	fd.mu.Unlock()

	defer close(mine)
	if prev != nil {
		<-prev
	}
	// The table frees the event number after the remove events left. Another file
	// then cannot take the number while the remove events are still to come.
	h.RemoveThen(func() { fd.reg.sendUevents(ctx, "remove", h) })
}

// sysname runs the get name call for a buffer of size bytes. It gives ENOENT
// before the create call. Otherwise it copies the name of the input device and
// its zero byte. A buffer that is too short gets the first bytes and a zero byte
// at its end. The result is the number of bytes that the call copied. A buffer of
// 0 bytes gets nothing, which is a choice of gvx.
func (fd *uinputFD) sysname(ctx context.Context, uio usermem.IO, addr uint64, size int) (uintptr, error) {
	fd.mu.Lock()
	h := fd.device
	fd.mu.Unlock()
	if h == nil {
		return 0, linuxerr.ENOENT
	}
	name := append([]byte(h.InputName()), 0)
	if len(name) > size {
		name = name[:size]
		if size > 0 {
			name[size-1] = 0
		}
	}
	if len(name) == 0 {
		return 0, nil
	}
	if err := copyOutBytes(ctx, uio, addr, name); err != nil {
		return 0, err
	}
	return uintptr(len(name)), nil
}
