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
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/sentry/devices/input/evdev"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
)

// TestSetupEncodersMatchRecordedBytes verifies that the encoders of uinput_test.go
// give the bytes that uinputd passed on a Linux kernel, where the layouts
// agree. The other tests then use the encoders for values that uinputd never passed.
func TestSetupEncodersMatchRecordedBytes(t *testing.T) {
	for _, tc := range []struct {
		axis    uint16
		maximum int32
	}{{0, 720}, {1, 1280}, {53, 720}, {54, 1280}} {
		if got, want := absSetupBytes(tc.axis, evdev.AbsInfo{Maximum: tc.maximum}), recordedAbsSetup(t, tc.axis); !bytes.Equal(got, want) {
			t.Errorf("axis %d: encoder gave\n % x\nrecorded\n % x", tc.axis, got, want)
		}
	}
	// The encoder fills the last 4 bytes of the device setup with 0xff, to show that
	// the parse ignores them. The recorded bytes have zeros there.
	got, want := devSetupBytes(evdev.ID{}, []byte("redroid vinput"))[:88], recordedDevSetup(t)[:88]
	if !bytes.Equal(got, want) {
		t.Errorf("device setup: encoder gave\n % x\nrecorded\n % x", got, want)
	}
}

// TestUinputParsesTheRecordedSetup gives the recorded setup bytes of uinputd to the
// calls, and it reads the result from the table.
func TestUinputParsesTheRecordedSetup(t *testing.T) {
	f := newUinputFixture(t)
	r := f.newRig(t)
	r.setUpUinputd()
	r.must(uicDevCreate, nil)
	caps := f.reg.Devices()[0].Caps
	if caps.Name != "redroid vinput" || caps.ID != (evdev.ID{}) {
		t.Errorf("name and ID = %q, %+v, want redroid vinput and zero IDs", caps.Name, caps.ID)
	}
	want := map[uint16]evdev.AbsInfo{
		0:  {Maximum: 720},
		1:  {Maximum: 1280},
		53: {Maximum: 720},
		54: {Maximum: 1280},
	}
	if len(caps.AbsInfo) != len(want) {
		t.Errorf("the device has %d axes with info, want %d: %v", len(caps.AbsInfo), len(want), caps.AbsInfo)
	}
	for axis, info := range want {
		if got := caps.AbsInfo[axis]; got != info {
			t.Errorf("axis %d info = %+v, want %+v", axis, got, info)
		}
	}
}

// getBytes runs a read call on the event file fd on worker a. The buffer has the
// size of the call, and the call must succeed.
func (f *uinputFixture) getBytes(t *testing.T, fd *vfs.FileDescription, cmd uint32) []byte {
	t.Helper()
	size := int(cmd >> 16 & 0x3fff)
	f.a.put(t, f.a.scratch, bytes.Repeat([]byte{0xee}, size))
	if _, err := f.a.ioctl(fd, cmd, f.a.scratch); err != nil {
		t.Fatalf("call %#x: %v", cmd, err)
	}
	return f.a.get(t, f.a.scratch, size)
}

// TestUinputCreateClearsMapsOfUnsetTypes verifies that the create call clears the
// bit map of each event type whose type bit is not set. On a Linux kernel, a create
// call after a key bit without the KEY type bit gives the type bits
// 0100000000000000. The key bits are all zero. The calls of the event file
// and the fields of the uevent then agree.
func TestUinputCreateClearsMapsOfUnsetTypes(t *testing.T) {
	const cmdGetTypeBits uint32 = 0x80084520
	synOnly := []byte{0x01, 0, 0, 0, 0, 0, 0, 0}
	zero := func(n int) []byte { return make([]byte, n) }
	// Bit 0x1e is bit 6 of byte 3.
	keyBit0x1e := append([]byte{0, 0, 0, 0x40}, zero(92)...)

	for _, tc := range []struct {
		name      string
		setUp     func(r *uinputRig)
		wantTypes []byte
		wantKeys  []byte
		wantRels  []byte
		wantAbs   []byte
		wantAxis0 []byte
		// wantFields lists the type fields that the uevent of the input device holds.
		wantFields []string
	}{
		{
			name: "a key bit without the KEY type bit",
			setUp: func(r *uinputRig) {
				r.mustVal(uicSetKeybit, 0x1e)
				r.must(uicDevSetup, devSetupBytes(evdev.ID{}, []byte("key")))
			},
			wantTypes: synOnly, wantKeys: zero(96), wantRels: zero(2), wantAbs: zero(8), wantAxis0: zero(24),
		},
		{
			name: "relative and absolute bits without their type bits",
			setUp: func(r *uinputRig) {
				r.mustVal(uicSetRelbit, 0)
				r.mustVal(uicSetAbsbit, 0)
				r.must(uicAbsSetup, absSetupBytes(0, evdev.AbsInfo{Maximum: 100}))
				r.must(uicDevSetup, devSetupBytes(evdev.ID{}, []byte("axes")))
			},
			wantTypes: synOnly, wantKeys: zero(96), wantRels: zero(2), wantAbs: zero(8), wantAxis0: zero(24),
		},
		{
			name: "only the types with their bits keep their maps",
			setUp: func(r *uinputRig) {
				// The KEY type bit is set, and the REL and ABS type bits are not.
				r.mustVal(uicSetEvbit, 1)
				r.mustVal(uicSetKeybit, 0x1e)
				r.mustVal(uicSetRelbit, 0)
				r.mustVal(uicSetAbsbit, 0)
				r.must(uicAbsSetup, absSetupBytes(0, evdev.AbsInfo{Maximum: 100}))
				r.must(uicDevSetup, devSetupBytes(evdev.ID{}, []byte("mixed")))
			},
			wantTypes: []byte{0x03, 0, 0, 0, 0, 0, 0, 0},
			wantKeys:  keyBit0x1e,
			wantRels:  zero(2), wantAbs: zero(8), wantAxis0: zero(24),
			wantFields: []string{"KEY=40000000"},
		},
		{
			name: "every map stays when its type bit is set",
			setUp: func(r *uinputRig) {
				for _, v := range []uint64{1, 2, 3} {
					r.mustVal(uicSetEvbit, v)
				}
				r.mustVal(uicSetKeybit, 0x1e)
				r.mustVal(uicSetRelbit, 0)
				r.mustVal(uicSetAbsbit, 0)
				r.must(uicAbsSetup, absSetupBytes(0, evdev.AbsInfo{Maximum: 100}))
				r.must(uicDevSetup, devSetupBytes(evdev.ID{}, []byte("all")))
			},
			wantTypes: []byte{0x0f, 0, 0, 0, 0, 0, 0, 0},
			wantKeys:  keyBit0x1e,
			wantRels:  []byte{0x01, 0}, wantAbs: []byte{0x01, 0, 0, 0, 0, 0, 0, 0}, wantAxis0: absBytes(0, 0, 100, 0, 0, 0),
			wantFields: []string{"KEY=40000000", "REL=1", "ABS=1"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newUinputFixture(t)
			r := f.newRig(t)
			var log ueventLog
			f.reg.SetEventSender(log.send)
			tc.setUp(r)
			r.must(uicDevCreate, nil)
			fd := f.mustOpen(t, f.a, f.reg.Devices()[0].Minor, flagsNonblock)

			for _, c := range []struct {
				name string
				cmd  uint32
				want []byte
			}{
				{"type bits", cmdGetTypeBits, tc.wantTypes},
				{"key bits", cmdGetKeyBits, tc.wantKeys},
				{"relative axis bits", cmdGetRelBits, tc.wantRels},
				{"absolute axis bits", cmdGetAbsBits, tc.wantAbs},
				{"axis 0 info", cmdGetAbs0, tc.wantAxis0},
			} {
				if got := f.getBytes(t, fd, c.cmd); !bytes.Equal(got, c.want) {
					t.Errorf("%s of the event file:\n got % x\nwant % x", c.name, got, c.want)
				}
			}

			// The uevent of the input device agrees with the calls: it has a field for a
			// type only when the type bit is set.
			events := log.all()
			if len(events) != 2 {
				t.Fatalf("the create call sent %d events, want 2", len(events))
			}
			var gotFields []string
			for _, field := range events[0] {
				for _, key := range []string{"KEY=", "REL=", "ABS=", "MSC=", "LED=", "SND=", "FF=", "SW="} {
					if strings.HasPrefix(field, key) {
						gotFields = append(gotFields, field)
					}
				}
			}
			if !slices.Equal(gotFields, tc.wantFields) {
				t.Errorf("the uevent has the type fields %q, want %q", gotFields, tc.wantFields)
			}
			if wantEV := "EV=" + FormatBitmap(tc.wantTypes); !slices.Contains(events[0], wantEV) {
				t.Errorf("the uevent fields %q lack %q", events[0], wantEV)
			}
		})
	}
}

// TestUinputEventNumberIsFreedAfterTheRemoveEvents runs the destroy call or the
// release of one file while another file creates a device. The first file holds
// the event number 0. The sender holds its first remove event, and then the second
// file creates its device. Until the remove events of the first device left, no
// other device may take the event number 0: the init process of the guest would
// delete the node of the new device when the late remove event arrives. So no
// remove event after the add event of the second device names its event file.
func TestUinputEventNumberIsFreedAfterTheRemoveEvents(t *testing.T) {
	const removeTime = 10 * time.Second
	removeLimit := time.NewTimer(removeTime)
	defer removeLimit.Stop()
	for _, tc := range []struct {
		name   string
		remove func(a *uinputRig) error
	}{
		{"destroy call", func(a *uinputRig) error { _, _, err := a.call(uicDevDestroy, nil); return err }},
		{"release of the file", func(a *uinputRig) error { a.closeFile(); return nil }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newUinputFixture(t)
			a := f.newRig(t)
			a.setUpSmall()
			a.must(uicDevCreate, nil)
			b := f.newRigOn(t, f.b)
			b.setUpSmall()

			var log ueventLog
			held := make(chan struct{})
			release := make(chan struct{})
			var releaseOnce sync.Once
			unblock := func() { releaseOnce.Do(func() { close(release) }) }
			t.Cleanup(unblock)
			var first atomic.Bool
			f.reg.SetEventSender(func(ctx context.Context, fields []string) func(context.Context) {
				if strings.HasPrefix(fields[0], "remove@") && first.CompareAndSwap(false, true) {
					close(held)
					<-release
				}
				return log.send(ctx, fields)
			})
			removeDone := make(chan error, 1)
			go func() { removeDone <- tc.remove(a) }()
			waitFor(t, held, "the first remove event of the first file")

			// The remove events of the first device are still to come.
			var createErr error
			within(t, "the create call of the second file", func() { _, _, createErr = b.call(uicDevCreate, nil) })
			unblock()
			removeLimit.Reset(removeTime)
			select {
			case err := <-removeDone:
				if err != nil {
					t.Fatalf("remove of the first device: %v", err)
				}
			case <-removeLimit.C:
				t.Fatal("the removal of the first device did not return")
			}
			if createErr != nil {
				t.Fatalf("create of the second device: %v", createErr)
			}

			devnameOf := func(fields []string) string {
				for _, field := range fields {
					if name, ok := strings.CutPrefix(field, "DEVNAME="); ok {
						return name
					}
				}
				return ""
			}
			var newName string
			for i, fields := range log.all() {
				switch {
				case strings.HasPrefix(fields[0], "add@") && devnameOf(fields) != "":
					newName = devnameOf(fields)
				case strings.HasPrefix(fields[0], "remove@") && newName != "" && devnameOf(fields) == newName:
					t.Errorf("event %d removes %s after the add event of the second device with the same name", i, newName)
				}
			}
			if newName == "" {
				t.Fatalf("the log has no add event of the second device: %q", log.all())
			}
			// The first device is gone, and the table holds the second one only.
			infos := f.reg.Devices()
			if len(infos) != 1 || infos[0].Caps.Name != "one key" || infos[0].InputName != "input1" {
				t.Errorf("the table holds %+v, want the second device, input1", infos)
			}
		})
	}
}
