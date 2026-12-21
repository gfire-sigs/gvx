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
	"testing"

	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/sentry/devices/input/evdev"
)

// The tests of this file follow a probe on a Linux kernel. EVIOCGMTSLOTS has
// the read direction. The kernel first reads a 4-byte axis code at the start of
// its argument. It writes the values of the slots after the code.

// mtSlotsCmd is EVIOCGMTSLOTS(size): the read direction, the type 'E', the
// number 0x0a, and the size.
func mtSlotsCmd(size int) uint32 { return 2<<30 | uint32(size)<<16 | 0x45<<8 | 0x0a }

// slotTouchCaps is a touch screen with 10 slots: the slot axis 0..9, the axes
// 0x35 and 0x39, and the key 0x14a.
func slotTouchCaps() evdev.Caps {
	return evdev.Caps{
		Name:  "probe mt b",
		Types: bitmap(1, 3),
		Keys:  bitmap(0x14a),
		Abs:   bitmap(0, 1, 0x2f, 0x35, 0x36, 0x39),
		AbsInfo: map[uint16]evdev.AbsInfo{
			0x2f: {Maximum: 9},
			0x35: {Maximum: 32767},
			0x36: {Maximum: 32767},
			0x39: {Maximum: 65535},
		},
	}
}

// mtValuesBytes encodes values as 32-bit little-endian numbers.
func mtValuesBytes(values ...int32) []byte {
	var b []byte
	for _, v := range values {
		b = binary.LittleEndian.AppendUint32(b, uint32(v))
	}
	return b
}

func TestEventFileEviocgmtslotsCopies(t *testing.T) {
	f, reg := newInputFixture(t)
	h := mustAdd(t, reg, slotTouchCaps())
	fd := f.mustOpen(t, f.a, minorEvent0, flagsNonblock)
	const bufSize = 512
	buf := f.a.scratch + 0x200
	untouched := func(n int) []byte { return bytes.Repeat([]byte{0xee}, n) }

	// call runs the call on a buffer that holds the code, and 0xee after it. It
	// expects the code at the start of the buffer after the call, then want,
	// and 0xee in the rest.
	call := func(t *testing.T, size int, code uint32, wantErr error, want []byte) {
		t.Helper()
		start := untouched(bufSize)
		binary.LittleEndian.PutUint32(start, code)
		f.a.put(t, buf, start)
		ret, err := f.a.ioctl(fd, mtSlotsCmd(size), buf)
		if err != wantErr || ret != 0 {
			t.Errorf("size %d, code %#x: ioctl = %d, %v; want 0 and %v", size, code, ret, err, wantErr)
		}
		wantMem := untouched(bufSize)
		binary.LittleEndian.PutUint32(wantMem, code)
		copy(wantMem[4:], want)
		if got := f.a.get(t, buf, bufSize); !bytes.Equal(got, wantMem) {
			t.Errorf("size %d, code %#x: guest memory after the call:\n got % x\nwant % x", size, code, got[:64], wantMem[:64])
		}
	}

	t.Run("the values land after the code", func(t *testing.T) {
		tracking := mtValuesBytes(-1, -1, -1, -1, -1, -1, -1, -1, -1, -1)
		call(t, 44, 0x39, nil, tracking)
		// A size of 48 holds 11 slots, and the device has 10. The 11th value is not written.
		call(t, 48, 0x39, nil, tracking)
		call(t, 0x3fff, 0x39, nil, tracking)
		call(t, 20, 0x39, nil, tracking[:16])
		call(t, 8, 0x39, nil, tracking[:4])
		// A code in the range without its bit gives zeros.
		call(t, 44, 0x3a, nil, make([]byte, 40))
		h.Device().Inject([]evdev.Event{ev(typABS, 0x2f, 2), ev(typABS, 0x35, 77), ev(typSYN, 0, 0)}, fixedClock(1, 1))
		call(t, 44, 0x35, nil, mtValuesBytes(0, 0, 77, 0, 0, 0, 0, 0, 0, 0))
	})

	t.Run("a size below 8 writes nothing", func(t *testing.T) {
		// A valid code gives the result 0. The code bytes stay.
		for _, size := range []int{0, 1, 3, 4, 5, 7} {
			call(t, size, 0x39, nil, nil)
		}
	})

	t.Run("an error writes nothing", func(t *testing.T) {
		for _, code := range []uint32{0x00, 0x2e, 0x2f, 0x3e, 0x40, 0x01000039} {
			call(t, 44, code, linuxerr.EINVAL, nil)
		}
	})
}

func TestEventFileEviocgmtslotsFaults(t *testing.T) {
	f, reg := newInputFixture(t)
	h := mustAdd(t, reg, slotTouchCaps())
	fd := f.mustOpen(t, f.a, minorEvent0, flagsNonblock)
	end := f.a.guardedEnd(t)

	// wantCall runs one call and verifies its error. The result is always 0.
	wantCall := func(name string, cmd uint32, arg hostarch.Addr, wantErr error) {
		t.Helper()
		if ret, err := f.a.ioctl(fd, cmd, arg); err != wantErr || ret != 0 {
			t.Errorf("%s: ioctl = %d, %v; want 0 and %v", name, ret, err, wantErr)
		}
	}
	tests := []struct {
		name string
		cmd  uint32
		arg  hostarch.Addr
	}{
		{"the code is at an unmapped address", mtSlotsCmd(44), unmapped},
		{"the code is at a null address", mtSlotsCmd(44), 0},
		{"the code is at a null address and the size is 0", mtSlotsCmd(0), 0},
		{"the code is at an unmapped address and the size is 3", mtSlotsCmd(3), unmapped},
		{"half of the code is mapped", mtSlotsCmd(44), end - 2},
	}
	for _, tc := range tests {
		wantCall(tc.name, tc.cmd, tc.arg, linuxerr.EFAULT)
	}

	// The values end at the last mapped byte. One more value faults.
	f.a.put(t, end-44, append(mtValuesBytes(0x39), bytes.Repeat([]byte{0xee}, 40)...))
	wantCall("a call that ends at the end of the mapping", mtSlotsCmd(44), end-44, nil)
	want := append(mtValuesBytes(0x39), mtValuesBytes(-1, -1, -1, -1, -1, -1, -1, -1, -1, -1)...)
	if got := f.a.get(t, end-44, 44); !bytes.Equal(got, want) {
		t.Errorf("guest memory after the call:\n got % x\nwant % x", got, want)
	}
	f.a.put(t, end-4, mtValuesBytes(0x39))
	wantCall("a value that falls outside the mapping", mtSlotsCmd(8), end-4, linuxerr.EFAULT)
	// A size below 8 writes no value, so a code at the last 4 bytes is enough.
	for _, size := range []int{0, 3, 4, 7} {
		wantCall(fmt.Sprintf("size %d with the code at the last 4 bytes", size), mtSlotsCmd(size), end-4, nil)
	}

	// Another type and another direction never copy the code in, so the result is
	// the result of the core for an unknown call.
	for _, tc := range []struct {
		name string
		cmd  uint32
	}{
		{"the type F", 2<<30 | 44<<16 | 0x46<<8 | 0x0a},
		{"the write direction", 1<<30 | 44<<16 | 0x45<<8 | 0x0a},
		{"no direction", 44<<16 | 0x45<<8 | 0x0a},
	} {
		wantCall(tc.name, tc.cmd, unmapped, linuxerr.EINVAL)
	}

	// A removed device gives ENODEV before any copy, so a bad address gives ENODEV too.
	h.Remove()
	for _, arg := range []hostarch.Addr{unmapped, 0, end - 4} {
		wantCall(fmt.Sprintf("a call after Remove with the argument %#x", arg), mtSlotsCmd(44), arg, linuxerr.ENODEV)
	}
}

func TestEventFileEviocgmtslotsWithoutSlots(t *testing.T) {
	f, reg := newInputFixture(t)
	mustAdd(t, reg, uinputdCaps())
	fd := f.mustOpen(t, f.a, minorEvent0, flagsNonblock)
	buf := f.a.scratch
	start := bytes.Repeat([]byte{0xee}, 64)
	binary.LittleEndian.PutUint32(start, 0x39)
	f.a.put(t, buf, start)
	if ret, err := f.a.ioctl(fd, mtSlotsCmd(44), buf); err != linuxerr.EINVAL || ret != 0 {
		t.Errorf("a device without slots: ioctl = %d, %v; want 0 and EINVAL", ret, err)
	}
	if got := f.a.get(t, buf, 64); !bytes.Equal(got, start) {
		t.Errorf("guest memory after the call:\n got % x\nwant % x", got, start)
	}
	// The kernel reads the code before it finds that the device has no slots.
	// In a Linux probe, a null pointer and the address 8 give errno 14. So a bad
	// address gives EFAULT, and not EINVAL.
	for _, arg := range []hostarch.Addr{unmapped, 0, 8} {
		if ret, err := f.a.ioctl(fd, mtSlotsCmd(44), arg); err != linuxerr.EFAULT || ret != 0 {
			t.Errorf("a device without slots with the argument %#x: ioctl = %d, %v; want 0 and EFAULT", arg, ret, err)
		}
	}
}

// TestUinputSlotDeviceAnswersEviocgmtslots makes a guest device with the slot
// axis 0..9 through /dev/uinput. The device has 10 slots, and each starts with
// the tracking ID -1.
func TestUinputSlotDeviceAnswersEviocgmtslots(t *testing.T) {
	f := newUinputFixture(t)
	r := f.newRig(t)
	r.mustVal(uicSetEvbit, 3)
	for _, axis := range []uint64{0x2f, 0x35, 0x39} {
		r.mustVal(uicSetAbsbit, axis)
	}
	r.must(uicAbsSetup, absSetupBytes(0x2f, evdev.AbsInfo{Maximum: 9}))
	r.must(uicAbsSetup, absSetupBytes(0x35, evdev.AbsInfo{Maximum: 32767}))
	r.must(uicAbsSetup, absSetupBytes(0x39, evdev.AbsInfo{Maximum: 65535}))
	r.must(uicDevSetup, devSetupBytes(evdev.ID{}, []byte("guest touch")))
	r.must(uicDevCreate, nil)
	fd := f.mustOpen(t, f.a, f.reg.Devices()[0].Minor, flagsNonblock)
	buf := f.a.scratch

	mtValues := func(code uint32) []byte {
		t.Helper()
		start := bytes.Repeat([]byte{0xee}, 44)
		binary.LittleEndian.PutUint32(start, code)
		f.a.put(t, buf, start)
		if ret, err := f.a.ioctl(fd, mtSlotsCmd(44), buf); err != nil || ret != 0 {
			t.Fatalf("EVIOCGMTSLOTS(%#x) = %d, %v, want 0", code, ret, err)
		}
		return f.a.get(t, buf+4, 40)
	}
	if got, want := mtValues(0x39), mtValuesBytes(-1, -1, -1, -1, -1, -1, -1, -1, -1, -1); !bytes.Equal(got, want) {
		t.Errorf("values of 0x39 after the create call:\n got % x\nwant % x", got, want)
	}
	if got, want := mtValues(0x35), make([]byte, 40); !bytes.Equal(got, want) {
		t.Errorf("values of 0x35 after the create call:\n got % x\nwant % x", got, want)
	}

	// The guest writes slot 1 with a tracking ID and a position. The event file
	// gets the slot event in front of the first axis of the slot.
	written := recordBytes(ev(typABS, 0x2f, 1), ev(typABS, 0x39, 7), ev(typABS, 0x35, 5), ev(typSYN, 0, 0))
	if n, err := r.write(written); n != int64(len(written)) || err != nil {
		t.Fatalf("write = %d, %v, want %d", n, err, len(written))
	}
	got := f.drain(t, f.a, fd)
	var gotEvents []evdev.Event
	for ; len(got) >= evdev.RecordSize; got = got[evdev.RecordSize:] {
		gotEvents = append(gotEvents, evdev.UnmarshalEvent(got))
	}
	wantEvents := []evdev.Event{ev(typABS, 0x2f, 1), ev(typABS, 0x39, 7), ev(typABS, 0x35, 5), ev(typSYN, 0, 0)}
	if len(gotEvents) != len(wantEvents) {
		t.Fatalf("the event file gave %+v, want %+v", gotEvents, wantEvents)
	}
	for i := range wantEvents {
		if gotEvents[i] != wantEvents[i] {
			t.Errorf("event %d = %+v, want %+v", i, gotEvents[i], wantEvents[i])
		}
	}
	if got, want := mtValues(0x39), mtValuesBytes(-1, 7, -1, -1, -1, -1, -1, -1, -1, -1); !bytes.Equal(got, want) {
		t.Errorf("values of 0x39 after the write:\n got % x\nwant % x", got, want)
	}
	if got, want := mtValues(0x35), mtValuesBytes(0, 5, 0, 0, 0, 0, 0, 0, 0, 0); !bytes.Equal(got, want) {
		t.Errorf("values of 0x35 after the write:\n got % x\nwant % x", got, want)
	}

	// The axis info of the slot axis has the range of the slots and the last slot that was sent.
	f.a.put(t, buf, bytes.Repeat([]byte{0xee}, 24))
	if ret, err := f.a.ioctl(fd, cmdGetAbs0+0x2f, buf); err != nil || ret != 0 {
		t.Fatalf("EVIOCGABS(0x2f) = %d, %v, want 0", ret, err)
	}
	if got, want := f.a.get(t, buf, 24), absBytes(1, 0, 9, 0, 0, 0); !bytes.Equal(got, want) {
		t.Errorf("axis info of 0x2f:\n got % x\nwant % x", got, want)
	}
}
