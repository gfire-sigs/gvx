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

package evdev

import (
	"bytes"
	"encoding/hex"
	"testing"

	"z.gfire.dev/gvx/pkg/errors/linuxerr"
)

// TestIoctlResultsMatchLinux has one row for each result that a Linux kernel
// gave. The device is the device of uinputd.
func TestIoctlResultsMatchLinux(t *testing.T) {
	zero := func(n int) []byte { return make([]byte, n) }
	// linuxKeyBits is the key bit map that the Linux kernel gave for the device
	// of uinputd.
	linuxKeyBits, err := hex.DecodeString("feffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff00000000000000000004")
	if err != nil {
		t.Fatal(err)
	}
	keyBits := padded(96, linuxKeyBits)
	tests := []struct {
		name    string
		pre     []Event // Events that a test injects before the call.
		cmd     uint32
		arg     uint64
		in      []byte
		wantOut []byte
		wantRet uintptr
		wantErr error
	}{
		// The calls of the input reader.
		{name: "get name with 79 bytes", cmd: 0x804f4506, wantOut: append([]byte("redroid vinput"), 0), wantRet: 15},
		{name: "get version", cmd: 0x80044501, wantOut: []byte{0x01, 0x00, 0x01, 0x00}},
		{name: "get IDs", cmd: 0x80084502, wantOut: zero(8)},
		{name: "get physical path", cmd: 0x804f4507, wantErr: linuxerr.ENOENT},
		{name: "get unique ID", cmd: 0x804f4508, wantErr: linuxerr.ENOENT},
		{name: "get key bits", cmd: 0x80604521, wantOut: keyBits, wantRet: 96},
		{name: "get absolute axis bits", cmd: 0x80084523, wantOut: []byte{0x03, 0, 0, 0, 0, 0, 0x60, 0}, wantRet: 8},
		{name: "get relative axis bits", cmd: 0x80024522, wantOut: []byte{0x03, 0x01}, wantRet: 2},
		{name: "get switch bits", cmd: 0x80034525, wantOut: zero(3), wantRet: 3},
		{name: "get LED bits", cmd: 0x80024531, wantOut: zero(2), wantRet: 2},
		{name: "get force feedback bits", cmd: 0x80104535, wantOut: zero(16), wantRet: 16},
		{name: "get misc bits", cmd: 0x80014524, wantOut: zero(1), wantRet: 1},
		{name: "get properties", cmd: 0x80044509, wantOut: []byte{0x02, 0, 0, 0}, wantRet: 4},
		{name: "set key repeat", cmd: 0x40084503, in: zero(8), wantErr: linuxerr.ENOSYS},
		{name: "set clock 1", cmd: 0x400445a0, in: []byte{1, 0, 0, 0}},
		{name: "get key state", cmd: 0x80604518, wantOut: zero(96), wantRet: 96},
		{name: "get switch state", cmd: 0x8003451b, wantOut: zero(3), wantRet: 3},
		{name: "get axis 0 info", cmd: 0x80184540, wantOut: absBytes(0, 0, 720, 0, 0, 0)},
		{name: "get axis 1 info", cmd: 0x80184541, wantOut: absBytes(0, 0, 1280, 0, 0, 0)},
		{name: "get axis 53 info", cmd: 0x80184575, wantOut: absBytes(0, 0, 720, 0, 0, 0)},
		{name: "get axis 54 info", cmd: 0x80184576, wantOut: absBytes(0, 0, 1280, 0, 0, 0)},

		// Calls of a first probe run on a Linux kernel.
		{name: "get key repeat", cmd: 0x80084503, wantErr: linuxerr.ENOSYS},
		{name: "set clock 99", cmd: 0x400445a0, in: []byte{99, 0, 0, 0}, wantErr: linuxerr.EINVAL},
		{name: "set clock 0", cmd: 0x400445a0, in: []byte{0, 0, 0, 0}},
		{name: "set clock 7", cmd: 0x400445a0, in: []byte{7, 0, 0, 0}},
		{name: "get key state with 2 bytes", cmd: 0x80024518, wantOut: zero(2), wantRet: 2},
		{name: "get key bits with 200 bytes", cmd: 0x80c84521, wantOut: keyBits, wantRet: 96},
		{name: "unknown call", cmd: 0x4004ff00, wantErr: linuxerr.EINVAL},
		{
			name: "key state after key 0x14a with value 1",
			pre:  []Event{key(0x14a, 1), syn()},
			cmd:  0x80604518, wantOut: padded(96, bitmap(0x14a)), wantRet: 96,
		},
		{
			name: "axis 0 info after the value 100",
			pre:  []Event{abs(0, 100), syn()},
			cmd:  0x80184540, wantOut: absBytes(100, 0, 720, 0, 0, 0),
		},

		// Calls of a third probe run on a Linux kernel.
		{name: "axis 2 info without its bit", cmd: 0x80184542, wantOut: zero(24)},
		{name: "get name with 5 bytes", cmd: 0x80054506, wantOut: []byte("redro"), wantRet: 5},
		{name: "get event type bits with 8 bytes", cmd: 0x80084520, wantOut: []byte{0x0f, 0, 0, 0, 0, 0, 0, 0}, wantRet: 8},

		// A type without a bit map gives no data. This is a choice of gvx.
		{name: "get bit map of the type REP", cmd: 0x80084534},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			d := newDev(t)
			c := openClient(t, d, nil)
			if len(tc.pre) > 0 {
				d.Inject(tc.pre, fixedClock(1, 1))
			}
			out, ret, err := c.Ioctl(tc.cmd, tc.arg, tc.in)
			if err != tc.wantErr {
				t.Errorf("error = %v, want %v", err, tc.wantErr)
			}
			if ret != tc.wantRet {
				t.Errorf("ret = %d, want %d", ret, tc.wantRet)
			}
			if !bytes.Equal(out, tc.wantOut) {
				t.Errorf("out = % x, want % x", out, tc.wantOut)
			}
		})
	}
}

func TestSetClockChangesTheClockOfThatClient(t *testing.T) {
	d := newDev(t)
	c1 := openClient(t, d, nil)
	c2 := openClient(t, d, nil)
	if _, ret, err := c1.Ioctl(cmdSetClock, 0, []byte{7, 0, 0, 0}); err != nil || ret != 0 {
		t.Fatalf("set clock 7: %d, %v", ret, err)
	}
	// An invalid id leaves the clock as it was.
	if _, _, err := c1.Ioctl(cmdSetClock, 0, []byte{99, 0, 0, 0}); err != linuxerr.EINVAL {
		t.Fatalf("set clock 99 = %v, want EINVAL", err)
	}
	d.Inject(frame(1), func(id int32) (int64, int64) { return int64(id) + 100, 0 })
	if got := drain(t, c1); len(got) != 2 || got[0].sec != 107 {
		t.Errorf("client with clock 7 got %+v, want the time 107", got)
	}
	if got := drain(t, c2); len(got) != 2 || got[0].sec != 100 {
		t.Errorf("client with the default clock got %+v, want the time 100", got)
	}
}

func TestIoctlLayouts(t *testing.T) {
	// The report gives only zero IDs, so this device tests the byte order and the field order.
	d, err := NewDevice(Caps{
		Name:  "layout",
		Phys:  "usb-0/input1",
		Uniq:  "ABC",
		ID:    ID{Bustype: 0x0201, Vendor: 0x0403, Product: 0x0605, Version: 0x0807},
		Types: bitmap(0, 3),
		Abs:   bitmap(0, 2),
		AbsInfo: map[uint16]AbsInfo{
			0: {Value: 1, Minimum: -2, Maximum: 3, Fuzz: 4, Flat: 5, Resolution: 6},
			2: {Maximum: 9},
		},
	})
	if err != nil {
		t.Fatalf("NewDevice: %v", err)
	}
	c := openClient(t, d, nil)
	tests := []struct {
		name    string
		cmd     uint32
		wantOut []byte
		wantRet uintptr
	}{
		{"IDs", 0x80084502, []byte{1, 2, 3, 4, 5, 6, 7, 8}, 0},
		{"axis info", 0x80184540, absBytes(1, -2, 3, 4, 5, 6), 0},
		{"axis 2 info has only its maximum", 0x80184542, absBytes(0, 0, 9, 0, 0, 0), 0},
		{"physical path", 0x804f4507, []byte("usb-0/input1\x00"), 13},
		{"physical path with 5 bytes", 0x80054507, []byte("usb-0"), 5},
		{"unique ID", 0x804f4508, []byte("ABC\x00"), 4},
		{"name with 0 bytes", 0x80004506, nil, 0},
		{"name with the exact size", 0x80074506, []byte("layout\x00"), 7},
	}
	for _, tc := range tests {
		out, ret, err := c.Ioctl(tc.cmd, 0, nil)
		if err != nil || ret != tc.wantRet || !bytes.Equal(out, tc.wantOut) {
			t.Errorf("%s: Ioctl(%#x) = % x, %d, %v; want % x, %d, nil", tc.name, tc.cmd, out, ret, err, tc.wantOut, tc.wantRet)
		}
	}
}

// TestIoctlRejectsOtherCalls follows the rule that any other call
// gives EINVAL. The calls with a fixed size must have that size.
func TestIoctlRejectsOtherCalls(t *testing.T) {
	tests := []struct {
		name string
		cmd  uint32
		in   []byte
	}{
		{"type byte F", 0x80044601, nil},
		{"type byte 0", 0x80040001, nil},
		{"call number 0", 0x80044500, nil},
		{"version with the write direction", 0x40044501, nil},
		{"version with 8 bytes", 0x80084501, nil},
		{"IDs with 4 bytes", 0x80044502, nil},
		{"name with the write direction", 0x40044506, nil},
		{"state with the write direction", 0x40604518, nil},
		{"bit map with the write direction", 0x40604521, nil},
		{"axis info with 16 bytes", 0x80104540, nil},
		{"axis info with the write direction", 0x40184540, nil},
		{"axis number 64", 0x80184580, nil},
		{"grab with the read direction", 0x80044590, nil},
		{"set clock with 8 bytes", 0x400845a0, []byte{1, 0, 0, 0, 0, 0, 0, 0}},
		{"set clock with the read direction", 0x800445a0, []byte{1, 0, 0, 0}},
		{"set clock without data", 0x400445a0, nil},
		{"set clock with 3 bytes", 0x400445a0, []byte{1, 0, 0}},
		{"key repeat with no direction", 0x00004503, nil},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			c := openClient(t, newDev(t), nil)
			if out, ret, err := c.Ioctl(tc.cmd, 1, tc.in); err != linuxerr.EINVAL || len(out) != 0 || ret != 0 {
				t.Errorf("Ioctl(%#x) = % x, %d, %v; want no data, 0, EINVAL", tc.cmd, out, ret, err)
			}
		})
	}
}

// TestIoctlNeverPanics calls every call number with every direction, several
// sizes, and several lengths of input. Guest input must not cause a panic.
func TestIoctlNeverPanics(t *testing.T) {
	c := openClient(t, newDev(t), nil)
	sizes := []uint32{0, 1, 3, 4, 8, 24, 79, 96, 200, 0x3fff}
	inputs := [][]byte{nil, {1}, {1, 0, 0, 0}, make([]byte, 8)}
	args := []uint64{0, 1, 1 << 63}
	calls := 0
	for dir := range uint32(4) {
		for nr := range uint32(256) {
			for _, size := range sizes {
				cmd := dir<<30 | size<<16 | 'E'<<8 | nr
				for _, in := range inputs {
					for _, arg := range args {
						calls++
						verifyIoctlBounds(t, c, cmd, arg, in)
					}
				}
			}
		}
	}
	if want := 4 * 256 * len(sizes) * len(inputs) * len(args); calls != want {
		t.Errorf("the test made %d calls, want %d", calls, want)
	}
}

// verifyIoctlBounds runs one call. It verifies that the result is not longer than
// the largest map, and that an error comes without data.
func verifyIoctlBounds(t *testing.T, c *Client, cmd uint32, arg uint64, in []byte) {
	t.Helper()
	out, ret, err := c.Ioctl(cmd, arg, in)
	if len(out) > 96 || int(ret) > len(out) {
		t.Fatalf("Ioctl(%#x) = %d bytes, %d, %v; the result is too long", cmd, len(out), ret, err)
	}
	if err != nil && (len(out) != 0 || ret != 0) {
		t.Fatalf("Ioctl(%#x) = %d bytes, %d, %v; an error comes with data", cmd, len(out), ret, err)
	}
}
