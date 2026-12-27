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
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/sentry/devices/input/evdev"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
	"z.gfire.dev/gvx/pkg/usermem"
	"z.gfire.dev/gvx/pkg/waiter"
)

// The numbers of /dev/uinput on a Linux kernel. The tests write them
// as literals, so a wrong constant of the package fails a test.
const (
	// majorMisc and minorUinput name /dev/uinput.
	majorMisc   = 10
	minorUinput = 223
	// typREL is the type of the relative axis events.
	typREL uint16 = 2
)

// The ioctl numbers of /dev/uinput.
const (
	uicGetVersion uint32 = 0x8004552d
	uicSetEvbit   uint32 = 0x40045564
	uicSetKeybit  uint32 = 0x40045565
	uicSetRelbit  uint32 = 0x40045566
	uicSetAbsbit  uint32 = 0x40045567
	uicSetPropbit uint32 = 0x4004556e
	uicAbsSetup   uint32 = 0x401c5504
	uicDevSetup   uint32 = 0x405c5503
	uicDevCreate  uint32 = 0x5501
	uicDevDestroy uint32 = 0x5502
	// uicSysname65 gets the name with a buffer of 65 bytes (0x41), as uinputd does.
	uicSysname65 uint32 = 0x8041552c
	// uicSysname3 is the same call with a buffer of 3 bytes.
	uicSysname3 uint32 = 0x8003552c
	// uicSysname0 is the same call with a buffer of 0 bytes.
	uicSysname0 uint32 = 0x8000552c
	// uicSysname1, uicSysname6, uicSysname7, and uicSysname8 are the same call with
	// a buffer of 1, 6, 7, and 8 bytes.
	uicSysname1 uint32 = 0x8001552c
	uicSysname6 uint32 = 0x8006552c
	uicSysname7 uint32 = 0x8007552c
	uicSysname8 uint32 = 0x8008552c
	// uicUnknown and uicUnknownRead are the two unknown calls of a Linux probe.
	uicUnknown     uint32 = 0x5599
	uicUnknownRead uint32 = 0x80045599
	// uicSetMscbit is UI_SET_MSCBIT, a set bit call that the device does not support.
	uicSetMscbit uint32 = 0x40045568
)

// absSetupBytes encodes the 28 bytes of an axis setup: the axis code, 2 bytes of
// padding, and the 6 signed 32-bit values of info.
func absSetupBytes(code uint16, info evdev.AbsInfo) []byte {
	b := make([]byte, 28)
	binary.LittleEndian.PutUint16(b, code)
	for i, v := range []int32{info.Value, info.Minimum, info.Maximum, info.Fuzz, info.Flat, info.Resolution} {
		binary.LittleEndian.PutUint32(b[4+4*i:], uint32(v))
	}
	return b
}

// devSetupBytes encodes the 92 bytes of a device setup: 4 IDs of 16 bits, a name
// of 80 bytes, and 4 bytes. The name has the bytes of name
// and zeros after them, up to 80 bytes. The last 4 bytes are 0xff.
func devSetupBytes(id evdev.ID, name []byte) []byte {
	b := make([]byte, 92)
	for i, v := range []uint16{id.Bustype, id.Vendor, id.Product, id.Version} {
		binary.LittleEndian.PutUint16(b[2*i:], v)
	}
	copy(b[8:88], name)
	copy(b[88:], []byte{0xff, 0xff, 0xff, 0xff})
	return b
}

// The argument bytes that the unmodified uinputd passed, as a stub on a Linux
// kernel recorded them. They are the real producer of the layouts of the
// two setup calls. The tests that need the setup of uinputd use these bytes, and
// the encoders above serve the tests that need other values.
const (
	// recordedDevSetupHead is the start of the device setup: 8 bytes of IDs and the
	// name. The recorded argument has zero bytes after it, up to 92 bytes.
	recordedDevSetupHead = "0000000000000000 726564726f69642076696e707574"
)

// recordedAbsSetups holds the axis setups of uinputd, by axis.
var recordedAbsSetups = map[uint16]string{
	0:  "000000000000000000000000d0020000000000000000000000000000",
	1:  "01000000000000000000000000050000000000000000000000000000",
	53: "350000000000000000000000d0020000000000000000000000000000",
	54: "36000000000000000000000000050000000000000000000000000000",
}

// recordedDevSetup returns the 92 bytes of the device setup of uinputd.
func recordedDevSetup(t testing.TB) []byte {
	t.Helper()
	b := append(mustHex(t, recordedDevSetupHead), make([]byte, 92)...)[:92]
	return b
}

// recordedAbsSetup returns the 28 bytes of the axis setup of uinputd for axis.
func recordedAbsSetup(t testing.TB, axis uint16) []byte {
	t.Helper()
	b := mustHex(t, recordedAbsSetups[axis])
	if len(b) != 28 {
		t.Fatalf("the recorded setup of axis %d has %d bytes, want 28", axis, len(b))
	}
	return b
}

// recordBytes returns the 24-byte records of evs, all with the time 0.
func recordBytes(evs ...evdev.Event) []byte {
	b := make([]byte, evdev.RecordSize*len(evs))
	for i, e := range evs {
		evdev.Record{Event: e}.Marshal(b[i*evdev.RecordSize:])
	}
	return b
}

// uinputFixture is the fixture of the input tests with /dev/uinput registered.
type uinputFixture struct {
	*ipFixture
	reg *Registry
	// end holds, for each worker, the address after the last mapped byte of its
	// guarded buffer. A copy that goes past the size of a call faults there.
	end map[*ipWorker]hostarch.Addr
}

// newUinputFixture returns a started kernel whose VFS has the event files and
// /dev/uinput, and the table of that VFS.
func newUinputFixture(t *testing.T) *uinputFixture {
	t.Helper()
	f, reg := newInputFixture(t)
	if err := RegisterUinput(f.vfsObj); err != nil {
		t.Fatalf("RegisterUinput: %v", err)
	}
	return &uinputFixture{
		ipFixture: f,
		reg:       reg,
		end:       map[*ipWorker]hostarch.Addr{f.a: f.a.guardedEnd(t), f.b: f.b.guardedEnd(t)},
	}
}

// openUinput opens /dev/uinput on the task of worker w the way the open system
// call does. A file description that opens is released at the end of the test,
// unless the test releases it first.
func (f *ipFixture) openUinput(w *ipWorker, flags uint32) (*vfs.FileDescription, error) {
	var fd *vfs.FileDescription
	var err error
	w.run(func(task *kernel.Task) {
		fd, err = f.vfsObj.OpenDeviceSpecialFile(task, f.root.Mount(), f.root.Dentry(), vfs.CharDevice, majorMisc, minorUinput, &vfs.OpenOptions{Flags: flags})
	})
	if err != nil {
		return nil, err
	}
	return f.track(fd), nil
}

// write writes n bytes from guest memory at addr to fd, as one call of the write
// system call.
func (w *ipWorker) write(fd *vfs.FileDescription, addr hostarch.Addr, n int) (int64, error) {
	var got int64
	var err error
	w.run(func(task *kernel.Task) {
		src, e := task.SingleIOSequence(addr, n, usermem.IOOpts{})
		if e != nil {
			err = e
			return
		}
		got, err = fd.Write(task, src, vfs.WriteOptions{})
	})
	return got, err
}

// uinputRig is an open /dev/uinput file, with the guest memory that its calls use.
type uinputRig struct {
	t  *testing.T
	f  *uinputFixture
	w  *ipWorker
	fd *vfs.FileDescription
}

// newRig opens /dev/uinput without blocking, as uinputd does, on worker a.
func (f *uinputFixture) newRig(t *testing.T) *uinputRig {
	t.Helper()
	return f.newRigOn(t, f.a)
}

// newRigOn opens /dev/uinput without blocking on worker w.
func (f *uinputFixture) newRigOn(t *testing.T, w *ipWorker) *uinputRig {
	t.Helper()
	fd, err := f.openUinput(w, flagsNonblock)
	if err != nil {
		t.Fatalf("open of /dev/uinput: %v", err)
	}
	return &uinputRig{t: t, f: f, w: w, fd: fd}
}

// onWorker returns a rig for the same file description that worker w runs.
func (r *uinputRig) onWorker(w *ipWorker) *uinputRig {
	return &uinputRig{t: r.t, f: r.f, w: w, fd: r.fd}
}

// call runs the call cmd with a pointer argument. The buffer of the call has the
// size that cmd gives. It ends at the guarded end of guest memory, and it holds 0xee
// except for the bytes of in at its start. A copy of more bytes than the size faults.
// call returns the result, the buffer after the call, and the error. A call with
// size 0 gets the argument 0.
func (r *uinputRig) call(cmd uint32, in []byte) (uintptr, []byte, error) {
	r.t.Helper()
	size := int(cmd >> 16 & 0x3fff)
	if size == 0 {
		ret, err := r.w.ioctl(r.fd, cmd, 0)
		return ret, nil, err
	}
	addr := r.f.end[r.w] - hostarch.Addr(size)
	start := bytes.Repeat([]byte{0xee}, size)
	copy(start, in)
	r.w.put(r.t, addr, start)
	ret, err := r.w.ioctl(r.fd, cmd, addr)
	return ret, r.w.get(r.t, addr, size), err
}

// val runs the call cmd with the value v as its argument.
func (r *uinputRig) val(cmd uint32, v uint64) (uintptr, error) {
	r.t.Helper()
	return r.w.ioctl(r.fd, cmd, hostarch.Addr(v))
}

// must runs a pointer call that must give 0. It returns the buffer after the call.
func (r *uinputRig) must(cmd uint32, in []byte) []byte {
	r.t.Helper()
	ret, out, err := r.call(cmd, in)
	if err != nil || ret != 0 {
		r.t.Fatalf("call %#x = %d, %v, want 0 and no error", cmd, ret, err)
	}
	return out
}

// mustVal runs a value call that must give 0.
func (r *uinputRig) mustVal(cmd uint32, v uint64) {
	r.t.Helper()
	if ret, err := r.val(cmd, v); err != nil || ret != 0 {
		r.t.Fatalf("call %#x with %#x = %d, %v, want 0 and no error", cmd, v, ret, err)
	}
}

// setUpUinputd makes the calls of uinputd before its create call, in the order of
// a probe on a Linux kernel.
func (r *uinputRig) setUpUinputd() {
	r.t.Helper()
	r.must(uicGetVersion, nil)
	for _, v := range []uint64{0, 1, 2, 3} {
		r.mustVal(uicSetEvbit, v)
	}
	r.mustVal(uicSetKeybit, 0x14a)
	for k := uint64(1); k < 256; k++ {
		r.mustVal(uicSetKeybit, k)
	}
	for _, v := range []uint64{0, 1, 8} {
		r.mustVal(uicSetRelbit, v)
	}
	for _, v := range []uint64{0, 1, 53, 54} {
		r.mustVal(uicSetAbsbit, v)
	}
	r.mustVal(uicSetPropbit, 1)
	for _, axis := range []uint16{0, 1, 53, 54} {
		r.must(uicAbsSetup, recordedAbsSetup(r.t, axis))
	}
	r.must(uicDevSetup, recordedDevSetup(r.t))
}

// setUpSmall makes the calls for a device of one key, like the devices of a
// Linux probe.
func (r *uinputRig) setUpSmall() {
	r.t.Helper()
	r.mustVal(uicSetEvbit, 1)
	r.mustVal(uicSetKeybit, 0x1e)
	r.must(uicDevSetup, devSetupBytes(evdev.ID{}, []byte("one key")))
}

// write puts b in the scratch memory of the worker and writes it to the file.
func (r *uinputRig) write(b []byte) (int64, error) {
	r.t.Helper()
	r.w.put(r.t, r.w.scratch, b)
	return r.w.write(r.fd, r.w.scratch, len(b))
}

// read reads n bytes from the file into the scratch memory of the worker.
func (r *uinputRig) read(n int) (int64, error) {
	r.t.Helper()
	return r.w.read(r.fd, r.w.scratch, n)
}

// closeFile releases the file description now, so that its device goes.
func (r *uinputRig) closeFile() {
	r.t.Helper()
	r.f.release(r.fd)
}

// sysname runs the get name call with a buffer of 65 bytes. It returns the name,
// without its zero byte, and the error.
func (r *uinputRig) sysname() (string, error) {
	r.t.Helper()
	ret, out, err := r.call(uicSysname65, nil)
	if err != nil {
		return "", err
	}
	if ret < 1 || ret > 65 {
		r.t.Fatalf("get name gave %d bytes, want 1 to 65", ret)
	}
	return strings.TrimSuffix(string(out[:ret]), "\x00"), nil
}

// drain reads every record that the event file holds. It returns the bytes.
func (f *uinputFixture) drain(t *testing.T, w *ipWorker, fd *vfs.FileDescription) []byte {
	t.Helper()
	var all []byte
	addr := w.scratch + 0x2000
	for {
		n, err := w.read(fd, addr, 4096)
		if err != nil {
			if !wouldBlock(err) {
				t.Fatalf("read of the event file: %v", err)
			}
			return all
		}
		all = append(all, w.get(t, addr, int(n))...)
	}
}

// uiRow is one call of the tables of this file. A call by value gets value as its
// argument. Other calls get a buffer that starts with in and holds 0xee after it.
// After the call the buffer must start with wantMem, or with in when wantMem is
// nil, and hold 0xee after that. A call that fails must change nothing.
type uiRow struct {
	name    string
	cmd     uint32
	byValue bool
	value   uint64
	in      []byte
	wantRet uintptr
	wantErr error
	wantMem []byte
}

// runRow runs one row.
func (r *uinputRig) runRow(t *testing.T, tc uiRow) {
	t.Helper()
	var ret uintptr
	var mem []byte
	var err error
	if tc.byValue {
		ret, err = r.val(tc.cmd, tc.value)
	} else {
		ret, mem, err = r.call(tc.cmd, tc.in)
	}
	if err != tc.wantErr {
		t.Errorf("error = %v, want %v", err, tc.wantErr)
	}
	if ret != tc.wantRet {
		t.Errorf("ret = %d, want %d", ret, tc.wantRet)
	}
	size := int(tc.cmd >> 16 & 0x3fff)
	if tc.byValue || size == 0 {
		return
	}
	want := bytes.Repeat([]byte{0xee}, size)
	if tc.wantMem != nil {
		copy(want, tc.wantMem)
	} else {
		copy(want, tc.in)
	}
	if !bytes.Equal(mem, want) {
		t.Errorf("guest memory after the call:\n got % x\nwant % x", mem, want)
	}
}

// runRows runs the rows in order as subtests.
func (r *uinputRig) runRows(t *testing.T, rows []uiRow) {
	t.Helper()
	for _, tc := range rows {
		t.Run(tc.name, func(t *testing.T) { r.runRow(t, tc) })
	}
}

// byValue returns a row for a call that takes a value.
func byValue(name string, cmd uint32, v uint64, wantErr error) uiRow {
	return uiRow{name: name, cmd: cmd, byValue: true, value: v, wantErr: wantErr}
}

// testBit reports whether bit n of the map m is set.
func testBit(m []byte, n int) bool {
	return n/8 < len(m) && m[n/8]&(1<<(n%8)) != 0
}

func TestRegisterUinput(t *testing.T) {
	f := newIpFixture(t)
	if err := RegisterUinput(f.vfsObj); err != nil {
		t.Fatalf("RegisterUinput: %v", err)
	}
	found := 0
	err := f.vfsObj.ForEachDevice(func(path string, kind vfs.DeviceKind, major, minor uint32, perms uint16) error {
		// The kernel registers devices of its own, which have other majors.
		if major != majorMisc {
			return nil
		}
		if minor != minorUinput {
			t.Errorf("RegisterUinput registered the device %d:%d, want only 10:223", major, minor)
			return nil
		}
		found++
		if kind != vfs.CharDevice || path != "uinput" || perms != 0o600 {
			t.Errorf("device 10:223 = kind %v, path %q, mode %#o, want a character device with the path uinput and mode 0600", kind, path, perms)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("ForEachDevice: %v", err)
	}
	if found != 1 {
		t.Errorf("found %d devices, want 1", found)
	}
	var devices bytes.Buffer
	if err := f.vfsObj.GenerateProcDevices(&devices); err != nil {
		t.Fatalf("GenerateProcDevices: %v", err)
	}
	if !strings.Contains(devices.String(), "10 misc") {
		t.Errorf("/proc/devices has no group misc for the major 10:\n%s", devices.String())
	}
	if err := RegisterUinput(f.vfsObj); err == nil {
		t.Error("a second RegisterUinput gave no error")
	}
}

func TestUinputCallsMatchLinux(t *testing.T) {
	t.Run("the calls of uinputd", func(t *testing.T) {
		f := newUinputFixture(t)
		r := f.newRig(t)
		var log ueventLog
		f.reg.SetEventSender(log.send)

		r.runRows(t, []uiRow{
			{name: "get version", cmd: uicGetVersion, wantMem: []byte{5, 0, 0, 0}},
			byValue("set event type 0", uicSetEvbit, 0, nil),
			byValue("set event type 1", uicSetEvbit, 1, nil),
			byValue("set event type 2", uicSetEvbit, 2, nil),
			byValue("set event type 3", uicSetEvbit, 3, nil),
			byValue("set key 0x14a", uicSetKeybit, 0x14a, nil),
		})
		t.Run("set the key codes 1 to 255", func(t *testing.T) {
			for k := uint64(1); k < 256; k++ {
				if ret, err := r.val(uicSetKeybit, k); err != nil || ret != 0 {
					t.Fatalf("set key %#x = %d, %v, want 0", k, ret, err)
				}
			}
		})
		r.runRows(t, []uiRow{
			byValue("set relative axis 0", uicSetRelbit, 0, nil),
			byValue("set relative axis 1", uicSetRelbit, 1, nil),
			byValue("set relative axis 8", uicSetRelbit, 8, nil),
			byValue("set absolute axis 0", uicSetAbsbit, 0, nil),
			byValue("set absolute axis 1", uicSetAbsbit, 1, nil),
			byValue("set absolute axis 53", uicSetAbsbit, 53, nil),
			byValue("set absolute axis 54", uicSetAbsbit, 54, nil),
			byValue("set property 1", uicSetPropbit, 1, nil),
			// The setup bytes are the recorded bytes of uinputd.
			{name: "axis 0 setup", cmd: uicAbsSetup, in: recordedAbsSetup(t, 0)},
			{name: "axis 1 setup", cmd: uicAbsSetup, in: recordedAbsSetup(t, 1)},
			{name: "axis 53 setup", cmd: uicAbsSetup, in: recordedAbsSetup(t, 53)},
			{name: "axis 54 setup", cmd: uicAbsSetup, in: recordedAbsSetup(t, 54)},
			{name: "device setup", cmd: uicDevSetup, in: recordedDevSetup(t)},
		})
		if got := len(log.all()); got != 0 {
			t.Errorf("the setup calls sent %d events, want 0", got)
		}
		r.runRows(t, []uiRow{
			{name: "create", cmd: uicDevCreate},
			// 7 bytes: "input0" and its zero byte. The rest of the buffer stays as it was.
			{name: "get the sysfs name", cmd: uicSysname65, wantRet: 7, wantMem: []byte("input0\x00")},
			{name: "destroy", cmd: uicDevDestroy},
		})
	})

	t.Run("before the create call", func(t *testing.T) {
		f := newUinputFixture(t)
		r := f.newRig(t)
		var log ueventLog
		f.reg.SetEventSender(log.send)

		r.runRows(t, []uiRow{
			{name: "get the sysfs name", cmd: uicSysname65, wantErr: linuxerr.ENOENT},
			{name: "unknown call 0x5599", cmd: uicUnknown, wantErr: linuxerr.EINVAL},
			{name: "unknown call 0x80045599", cmd: uicUnknownRead, in: []byte{1, 2, 3, 4}, wantErr: linuxerr.EINVAL},
			byValue("set event bit 0x20", uicSetEvbit, 0x20, linuxerr.EINVAL),
			byValue("set key bit 0x300", uicSetKeybit, 0x300, linuxerr.EINVAL),
			{name: "axis setup of axis 0x40", cmd: uicAbsSetup, in: absSetupBytes(0x40, evdev.AbsInfo{Maximum: 10}), wantErr: linuxerr.ERANGE},
			{name: "axis setup with the minimum 10 and the maximum 5", cmd: uicAbsSetup, in: absSetupBytes(0, evdev.AbsInfo{Minimum: 10, Maximum: 5}), wantErr: linuxerr.EINVAL},
			{name: "create without a device setup", cmd: uicDevCreate, wantErr: linuxerr.EINVAL},
			// 80 bytes of name and no zero byte.
			{name: "device setup with an 80 byte name", cmd: uicDevSetup, in: devSetupBytes(evdev.ID{}, bytes.Repeat([]byte("n"), 80))},
		})
		if n, err := r.read(96); n != 0 || err != linuxerr.ENODEV {
			t.Errorf("read before the create call = %d, %v, want 0 and ENODEV", n, err)
		}
		one := recordBytes(ev(typKEY, 0x1e, 1))
		if n, err := r.write(one); n != 0 || err != linuxerr.EINVAL {
			t.Errorf("write of one event before the create call = %d, %v, want 0 and EINVAL", n, err)
		}
		// On a Linux kernel, a write of 0 bytes gives 0 before the create call.
		if n, err := r.write(nil); n != 0 || err != nil {
			t.Errorf("write of 0 bytes before the create call = %d, %v, want 0 and no error", n, err)
		}
		if got := len(log.all()); got != 0 {
			t.Errorf("the calls before the create call sent %d events, want 0", got)
		}
	})

	t.Run("after the create call, sections 8 and 9", func(t *testing.T) {
		f := newUinputFixture(t)
		r := f.newRig(t)
		r.setUpSmall()
		r.must(uicDevCreate, nil)

		r.runRows(t, []uiRow{
			// 3 bytes: "in" and a zero byte.
			{name: "get the sysfs name with 3 bytes", cmd: uicSysname3, wantRet: 3, wantMem: []byte("in\x00")},
			byValue("set event bit", uicSetEvbit, 1, linuxerr.EINVAL),
			byValue("set key bit", uicSetKeybit, 0x1e, linuxerr.EINVAL),
			byValue("set relative axis bit", uicSetRelbit, 0, linuxerr.EINVAL),
			byValue("set absolute axis bit", uicSetAbsbit, 0, linuxerr.EINVAL),
			byValue("set property bit", uicSetPropbit, 0, linuxerr.EINVAL),
			{name: "axis setup", cmd: uicAbsSetup, in: absSetupBytes(0, evdev.AbsInfo{Maximum: 5}), wantErr: linuxerr.EINVAL},
			{name: "device setup", cmd: uicDevSetup, in: devSetupBytes(evdev.ID{}, []byte("again")), wantErr: linuxerr.EINVAL},
			{name: "create again", cmd: uicDevCreate, wantErr: linuxerr.EINVAL},
		})
		if n, err := r.read(96); n != 0 || !wouldBlock(err) {
			t.Errorf("read after the create call = %d, %v, want 0 and ErrWouldBlock (EAGAIN)", n, err)
		}
		// On a Linux kernel, a write of 10 bytes gives EINVAL, 48 bytes give 48, and 30 bytes give 24.
		two := recordBytes(ev(typKEY, 0x1e, 1), ev(typSYN, 0, 0))
		for _, tc := range []struct {
			name    string
			data    []byte
			wantN   int64
			wantErr error
		}{
			// On a Linux kernel, a write of 0 bytes gives 0 after the create call too.
			{"a write of 0 bytes", nil, 0, nil},
			{"a write of 10 bytes", two[:10], 0, linuxerr.EINVAL},
			{"a write of 48 bytes", two, 48, nil},
			{"a write of 30 bytes", two[:30], 24, nil},
		} {
			if n, err := r.write(tc.data); n != tc.wantN || err != tc.wantErr {
				t.Errorf("%s = %d, %v, want %d, %v", tc.name, n, err, tc.wantN, tc.wantErr)
			}
		}
		r.runRows(t, []uiRow{
			{name: "destroy", cmd: uicDevDestroy},
			{name: "destroy again", cmd: uicDevDestroy},
			{name: "get the sysfs name after the destroy call", cmd: uicSysname65, wantErr: linuxerr.ENOENT},
		})
		if n, err := r.read(96); n != 0 || err != linuxerr.ENODEV {
			t.Errorf("read after the destroy call = %d, %v, want 0 and ENODEV", n, err)
		}
	})
}

func TestUinputSetBitLimits(t *testing.T) {
	f := newUinputFixture(t)
	r := f.newRig(t)
	for _, tc := range []struct {
		name     string
		cmd      uint32
		lastGood uint64
		firstBad uint64
	}{
		{"event type", uicSetEvbit, 31, 32},
		{"key", uicSetKeybit, 767, 768},
		{"relative axis", uicSetRelbit, 15, 16},
		{"absolute axis", uicSetAbsbit, 63, 64},
		{"property", uicSetPropbit, 31, 32},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r.runRows(t, []uiRow{
				byValue("last valid bit", tc.cmd, tc.lastGood, nil),
				byValue("first invalid bit", tc.cmd, tc.firstBad, linuxerr.EINVAL),
				// The argument is a full 64-bit value, not a 32-bit one.
				byValue("a value with a high bit and a valid low part", tc.cmd, 1<<32|1, linuxerr.EINVAL),
				byValue("the largest value", tc.cmd, ^uint64(0), linuxerr.EINVAL),
			})
		})
	}
	t.Run("a set bit call that the device does not support", func(t *testing.T) {
		r.runRow(t, byValue("set misc bit", uicSetMscbit, 0, linuxerr.EINVAL))
	})

	// The last valid bits reach the device. The create call keeps the map of a type
	// only when the type bit is set, so the test sets the KEY, REL, and ABS type bits.
	for _, v := range []uint64{1, 2, 3} {
		r.mustVal(uicSetEvbit, v)
	}
	r.mustVal(uicSetKeybit, 767)
	r.must(uicDevSetup, devSetupBytes(evdev.ID{}, []byte("limits")))
	r.must(uicDevCreate, nil)
	caps := f.reg.Devices()[0].Caps
	for _, tc := range []struct {
		name string
		m    []byte
		bit  int
	}{
		{"event type 31", caps.Types, 31},
		{"key 767", caps.Keys, 767},
		{"relative axis 15", caps.Rels, 15},
		{"absolute axis 63", caps.Abs, 63},
		{"property 31", caps.Props, 31},
	} {
		if !testBit(tc.m, tc.bit) {
			t.Errorf("%s is not set in the device", tc.name)
		}
	}
}

func TestUinputAbsSetup(t *testing.T) {
	f := newUinputFixture(t)
	r := f.newRig(t)
	// The setup of axis 0 comes before its bit, and axis 5 never gets a bit.
	r.mustVal(uicSetEvbit, 3)
	r.must(uicAbsSetup, absSetupBytes(0, evdev.AbsInfo{Value: 10, Minimum: -5, Maximum: 720, Fuzz: 1, Flat: 2, Resolution: 3}))
	r.must(uicAbsSetup, absSetupBytes(5, evdev.AbsInfo{Value: 1, Minimum: 2, Maximum: 3, Fuzz: 4, Flat: 5, Resolution: 6}))
	r.mustVal(uicSetAbsbit, 0)
	r.mustVal(uicSetAbsbit, 63)
	r.must(uicAbsSetup, absSetupBytes(63, evdev.AbsInfo{Minimum: 7, Maximum: 7}))
	r.must(uicDevSetup, devSetupBytes(evdev.ID{}, []byte("axes")))
	r.runRows(t, []uiRow{
		{name: "axis 64 gives ERANGE", cmd: uicAbsSetup, in: absSetupBytes(64, evdev.AbsInfo{Maximum: 1}), wantErr: linuxerr.ERANGE},
		{name: "axis 0xffff gives ERANGE", cmd: uicAbsSetup, in: absSetupBytes(0xffff, evdev.AbsInfo{Maximum: 1}), wantErr: linuxerr.ERANGE},
		{name: "minimum above maximum gives EINVAL", cmd: uicAbsSetup, in: absSetupBytes(1, evdev.AbsInfo{Minimum: 6, Maximum: 5}), wantErr: linuxerr.EINVAL},
		{name: "a negative maximum below a negative minimum gives EINVAL", cmd: uicAbsSetup, in: absSetupBytes(1, evdev.AbsInfo{Minimum: -5, Maximum: -6}), wantErr: linuxerr.EINVAL},
		{name: "an equal minimum and maximum is valid", cmd: uicAbsSetup, in: absSetupBytes(1, evdev.AbsInfo{Minimum: 8, Maximum: 8})},
	})
	r.must(uicDevCreate, nil)
	fd := f.mustOpen(t, f.a, f.reg.Devices()[0].Minor, flagsNonblock)
	buf := f.a.scratch

	// The six values keep their order: value, minimum, maximum, fuzz, flat, resolution.
	// Linux UI_ABS_SETUP sets the axis bit automatically, so axis 5 keeps its info
	// even without a separate UI_SET_ABSBIT call.
	for _, tc := range []struct {
		name string
		cmd  uint32
		want []byte
	}{
		{"axis 0, set up before its bit", cmdGetAbs0, absBytes(10, -5, 720, 1, 2, 3)},
		{"axis 63", cmdGetAbs0 + 63, absBytes(0, 7, 7, 0, 0, 0)},
		{"axis 5, set up without separate UI_SET_ABSBIT", cmdGetAbs0 + 5, absBytes(1, 2, 3, 4, 5, 6)},
	} {
		f.a.put(t, buf, bytes.Repeat([]byte{0xee}, 24))
		if ret, err := f.a.ioctl(fd, tc.cmd, buf); err != nil || ret != 0 {
			t.Errorf("%s: ioctl = %d, %v, want 0", tc.name, ret, err)
		}
		if got := f.a.get(t, buf, 24); !bytes.Equal(got, tc.want) {
			t.Errorf("%s: axis info:\n got % x\nwant % x", tc.name, got, tc.want)
		}
	}
}

func TestUinputDevSetup(t *testing.T) {
	long := bytes.Repeat([]byte("n"), 79)
	for _, tc := range []struct {
		name string
		id   evdev.ID
		in   []byte
		want string
	}{
		{"a short name", evdev.ID{}, []byte("pad"), "pad"},
		{"79 bytes and the zero byte", evdev.ID{}, long, string(long)},
		// On a Linux kernel, 80 name bytes and no zero byte give 0. gvx keeps the first 79 bytes.
		{"80 bytes and no zero byte", evdev.ID{}, append(bytes.Clone(long), 'x'), string(long)},
		{"a zero byte inside the name", evdev.ID{}, []byte("ab\x00cd"), "ab"},
		{"the IDs", evdev.ID{Bustype: 3, Vendor: 0x1234, Product: 0x5678, Version: 1}, []byte("ids"), "ids"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newUinputFixture(t)
			r := f.newRig(t)
			r.mustVal(uicSetEvbit, 1)
			// The second setup replaces the first.
			r.must(uicDevSetup, devSetupBytes(evdev.ID{Bustype: 9}, []byte("first")))
			r.must(uicDevSetup, devSetupBytes(tc.id, tc.in))
			r.must(uicDevCreate, nil)
			info := f.reg.Devices()[0]
			if info.Caps.Name != tc.want {
				t.Errorf("name = %q, want %q", info.Caps.Name, tc.want)
			}
			if info.Caps.ID != tc.id {
				t.Errorf("ID = %+v, want %+v", info.Caps.ID, tc.id)
			}
			// The event file shows the same IDs as 4 numbers of 2 bytes, as on a Linux kernel.
			fd := f.mustOpen(t, f.a, info.Minor, flagsNonblock)
			f.a.put(t, f.a.scratch, bytes.Repeat([]byte{0xee}, 8))
			if _, err := f.a.ioctl(fd, cmdGetIDs, f.a.scratch); err != nil {
				t.Fatalf("get IDs: %v", err)
			}
			want := make([]byte, 8)
			for i, v := range []uint16{tc.id.Bustype, tc.id.Vendor, tc.id.Product, tc.id.Version} {
				binary.LittleEndian.PutUint16(want[2*i:], v)
			}
			if got := f.a.get(t, f.a.scratch, 8); !bytes.Equal(got, want) {
				t.Errorf("IDs of the event file = % x, want % x", got, want)
			}
		})
	}
	t.Run("empty name rejected with EINVAL", func(t *testing.T) {
		f := newUinputFixture(t)
		r := f.newRig(t)
		r.mustVal(uicSetEvbit, 1)
		r.runRow(t, uiRow{name: "empty name", cmd: uicDevSetup, in: devSetupBytes(evdev.ID{}, nil), wantErr: linuxerr.EINVAL})
		// Empty name must not mark the device as named, so UI_DEV_CREATE still fails.
		r.runRow(t, uiRow{name: "create after rejected empty name", cmd: uicDevCreate, wantErr: linuxerr.EINVAL})
	})
}

func TestUinputSysnameCutsToTheSize(t *testing.T) {
	f := newUinputFixture(t)
	r := f.newRig(t)
	r.setUpSmall()
	r.must(uicDevCreate, nil)
	// The name is "input0" and a zero byte, 7 bytes. A buffer that is shorter gets
	// the first bytes and a zero byte at its end (on a Linux kernel, 3 bytes give "in\0").
	r.runRows(t, []uiRow{
		{name: "3 bytes", cmd: uicSysname3, wantRet: 3, wantMem: []byte("in\x00")},
		{name: "1 byte", cmd: uicSysname1, wantRet: 1, wantMem: []byte{0}},
		{name: "6 bytes", cmd: uicSysname6, wantRet: 6, wantMem: []byte("input\x00")},
		{name: "7 bytes", cmd: uicSysname7, wantRet: 7, wantMem: []byte("input0\x00")},
		{name: "8 bytes", cmd: uicSysname8, wantRet: 7, wantMem: []byte("input0\x00")},
		{name: "65 bytes", cmd: uicSysname65, wantRet: 7, wantMem: []byte("input0\x00")},
		// A buffer of 0 bytes has no room for a byte. This is a choice of gvx: the call
		// gives 0 and touches no memory, and the null argument does not fault.
		{name: "0 bytes", cmd: uicSysname0},
	})
	r.runRow(t, uiRow{name: "a call with the direction of a write", cmd: 0x4041552c, in: []byte{1}, wantErr: linuxerr.EINVAL})
}

func TestUinputIoctlFaults(t *testing.T) {
	f := newUinputFixture(t)
	r := f.newRig(t)
	var log ueventLog
	f.reg.SetEventSender(log.send)
	// The address 0x10000 is not mapped.
	fault := func(cmd uint32) error {
		_, err := f.a.ioctl(r.fd, cmd, unmapped)
		return err
	}

	if err := fault(uicGetVersion); err != linuxerr.EFAULT {
		t.Errorf("get version into unmapped memory = %v, want EFAULT", err)
	}
	// A setup call that faults changes nothing, so the create call still needs a device setup.
	r.mustVal(uicSetEvbit, 1)
	if err := fault(uicAbsSetup); err != linuxerr.EFAULT {
		t.Errorf("axis setup from unmapped memory = %v, want EFAULT", err)
	}
	if err := fault(uicDevSetup); err != linuxerr.EFAULT {
		t.Errorf("device setup from unmapped memory = %v, want EFAULT", err)
	}
	if _, _, err := r.call(uicDevCreate, nil); err != linuxerr.EINVAL {
		t.Errorf("create after a failed device setup = %v, want EINVAL", err)
	}
	r.must(uicDevSetup, devSetupBytes(evdev.ID{}, []byte("fault")))
	r.must(uicDevCreate, nil)
	if err := fault(uicSysname65); err != linuxerr.EFAULT {
		t.Errorf("get name into unmapped memory = %v, want EFAULT", err)
	}
	// After the create call, a setup call gives EINVAL before it copies its
	// argument, so an unmapped argument does not give EFAULT.
	if err := fault(uicAbsSetup); err != linuxerr.EINVAL {
		t.Errorf("axis setup from unmapped memory after the create call = %v, want EINVAL", err)
	}
	if err := fault(uicDevSetup); err != linuxerr.EINVAL {
		t.Errorf("device setup from unmapped memory after the create call = %v, want EINVAL", err)
	}
	// A fault leaves the device as it was.
	if name, err := r.sysname(); err != nil || name != "input0" {
		t.Errorf("get name after a fault = %q, %v, want input0", name, err)
	}
	if got := len(log.all()); got != 2 {
		t.Errorf("the calls sent %d events, want 2 (the create call only)", got)
	}
}

func TestUinputCreateSendsUevents(t *testing.T) {
	f := newUinputFixture(t)
	r := f.newRig(t)
	var log ueventLog
	f.reg.SetEventSender(log.send)
	r.setUpUinputd()
	r.must(uicDevCreate, nil)

	// The create call sends the events before it returns: input first, then event.
	addInput, addEvent := eventsOfUinputd("add")
	got := log.all()
	want := [][]string{addInput, addEvent}
	if len(got) != len(want) {
		t.Fatalf("the create call sent %d events, want %d: %q", len(got), len(want), got)
	}
	for i := range want {
		if !equalFields(got[i], want[i]) {
			t.Errorf("event %d after the create call:\n got %q\nwant %q", i, got[i], want[i])
		}
	}

	// The destroy call sends the events in the opposite order: event first, then input.
	r.must(uicDevDestroy, nil)
	removeInput, removeEvent := eventsOfUinputd("remove")
	got = log.all()[2:]
	want = [][]string{removeEvent, removeInput}
	if len(got) != len(want) {
		t.Fatalf("the destroy call sent %d events, want %d: %q", len(got), len(want), got)
	}
	for i := range want {
		if !equalFields(got[i], want[i]) {
			t.Errorf("event %d after the destroy call:\n got %q\nwant %q", i, got[i], want[i])
		}
	}

	// A second destroy call sends nothing.
	r.must(uicDevDestroy, nil)
	if n := len(log.all()); n != 4 {
		t.Errorf("a second destroy call brought the events to %d, want 4", n)
	}
}

// equalFields reports whether two lists of fields are the same.
func equalFields(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// TestUinputDeviceAnswersTheInputReader makes the device of uinputd and runs the
// calls of the input reader on its event file.
func TestUinputDeviceAnswersTheInputReader(t *testing.T) {
	f := newUinputFixture(t)
	r := f.newRig(t)
	r.setUpUinputd()
	r.must(uicDevCreate, nil)
	fd := f.mustOpen(t, f.a, minorEvent0, flagsNonblock)
	buf := f.a.scratch

	for _, tc := range []struct {
		name    string
		cmd     uint32
		wantRet uintptr
		want    []byte
	}{
		{"get name", cmdGetName79, 15, append([]byte("redroid vinput"), 0)},
		{"get version", cmdGetVersion, 0, []byte{0x01, 0x00, 0x01, 0x00}},
		{"get IDs", cmdGetIDs, 0, make([]byte, 8)},
		{"get key bits", cmdGetKeyBits, 96, linuxKeyBits(t)},
		{"get absolute axis bits", cmdGetAbsBits, 8, []byte{0x03, 0, 0, 0, 0, 0, 0x60, 0}},
		{"get relative axis bits", cmdGetRelBits, 2, []byte{0x03, 0x01}},
		{"get axis 0 info", cmdGetAbs0, 0, absBytes(0, 0, 720, 0, 0, 0)},
		{"get axis 1 info", cmdGetAbs0 + 1, 0, absBytes(0, 0, 1280, 0, 0, 0)},
		{"get axis 53 info", cmdGetAbs0 + 53, 0, absBytes(0, 0, 720, 0, 0, 0)},
		{"get axis 54 info", cmdGetAbs0 + 54, 0, absBytes(0, 0, 1280, 0, 0, 0)},
	} {
		size := int(tc.cmd >> 16 & 0x3fff)
		f.a.put(t, buf, bytes.Repeat([]byte{0xee}, size))
		ret, err := f.a.ioctl(fd, tc.cmd, buf)
		if err != nil || ret != tc.wantRet {
			t.Errorf("%s = %d, %v, want %d", tc.name, ret, err, tc.wantRet)
		}
		want := bytes.Repeat([]byte{0xee}, size)
		copy(want, tc.want)
		if got := f.a.get(t, buf, size); !bytes.Equal(got, want) {
			t.Errorf("%s: bytes:\n got % x\nwant % x", tc.name, got, want)
		}
	}
	if _, err := f.a.ioctl(fd, cmdGetPhys, buf); err != linuxerr.ENOENT {
		t.Errorf("get physical path = %v, want ENOENT", err)
	}
}

func TestUinputWriteInjects(t *testing.T) {
	f := newUinputFixture(t)
	r := f.newRig(t)
	r.setUpUinputd()
	r.must(uicDevCreate, nil)
	minor := f.reg.Devices()[0].Minor

	realtime := f.mustOpen(t, f.a, minor, flagsNonblock)
	monotonic := f.mustOpen(t, f.a, minor, flagsNonblock)
	f.a.put(t, f.a.scratch+0x100, []byte{1, 0, 0, 0})
	if _, err := f.a.ioctl(monotonic, cmdSetClock, f.a.scratch+0x100); err != nil {
		t.Fatalf("set clock: %v", err)
	}

	// The 4 events of a Linux probe, with the time 1234 s and 567 us in
	// the records. The kernel ignores the time of a written record.
	wire := mustHex(t, touchDownWire)
	realBefore := f.k.RealtimeClock().Now().Nanoseconds()
	monoBefore := f.k.MonotonicClock().Now().Nanoseconds()
	if n, err := r.write(wire); n != 96 || err != nil {
		t.Fatalf("write of 4 events = %d, %v, want 96", n, err)
	}
	realAfter := f.k.RealtimeClock().Now().Nanoseconds()
	monoAfter := f.k.MonotonicClock().Now().Nanoseconds()

	check := func(name string, got []byte, before, after int64) {
		t.Helper()
		if len(got) != 96 {
			t.Fatalf("%s read %d bytes, want 96", name, len(got))
		}
		firstSec, firstUsec := le64(got[0:8]), le64(got[8:16])
		for i := range 4 {
			rec := got[24*i : 24*i+24]
			if !bytes.Equal(rec[16:], wire[24*i+16:24*i+24]) {
				t.Errorf("%s: record %d has the type, code, and value % x, want % x", name, i, rec[16:], wire[24*i+16:24*i+24])
			}
			if le64(rec[0:8]) != firstSec || le64(rec[8:16]) != firstUsec {
				t.Errorf("%s: record %d has another time than record 0", name, i)
			}
		}
		micros := int64(firstSec)*1_000_000 + int64(firstUsec)
		if micros < before/1000 || micros > after/1000 {
			t.Errorf("%s: time = %d us, want between %d and %d", name, micros, before/1000, after/1000)
		}
		if firstSec == 1234 {
			t.Errorf("%s: the time of the written record was kept", name)
		}
	}
	check("a client with CLOCK_REALTIME", f.drain(t, f.a, realtime), realBefore, realAfter)
	check("a client with CLOCK_MONOTONIC", f.drain(t, f.a, monotonic), monoBefore, monoAfter)
}

func TestUinputWriteTakesWholeRecordsUpToTheBound(t *testing.T) {
	f := newUinputFixture(t)
	r := f.newRig(t)
	r.setUpUinputd()
	r.must(uicDevCreate, nil)
	client := f.mustOpen(t, f.a, f.reg.Devices()[0].Minor, flagsNonblock)

	// 300 relative events with the values 1 to 300. A relative event with a value
	// other than 0 always passes, so each taken record gives one read record.
	var evs []evdev.Event
	for v := int32(1); v <= 300; v++ {
		evs = append(evs, ev(typREL, 0, v))
	}
	wire := recordBytes(evs...)
	if n, err := r.write(wire); n != 256*24 || err != nil {
		t.Fatalf("write of 300 records = %d, %v, want %d (256 records)", n, err, 256*24)
	}
	got := f.drain(t, f.a, client)
	if len(got) != 256*24 {
		t.Fatalf("read %d bytes, want %d", len(got), 256*24)
	}
	for i := range 256 {
		rec := got[24*i : 24*i+24]
		if v := int32(binary.LittleEndian.Uint32(rec[20:])); v != int32(i+1) {
			t.Fatalf("record %d has the value %d, want %d", i, v, i+1)
		}
		// One call of Inject gives one time to the 256 records.
		if !bytes.Equal(rec[:16], got[:16]) {
			t.Fatalf("record %d has another time than record 0", i)
		}
	}

	// The bytes after the last whole record are ignored, and they are not a record.
	two := recordBytes(ev(typREL, 0, 7), ev(typREL, 0, 8))
	for _, tc := range []struct {
		name    string
		data    []byte
		wantN   int64
		wantErr error
	}{
		{"a write of 23 bytes", two[:23], 0, linuxerr.EINVAL},
		{"a write of 24 bytes", two[:24], 24, nil},
		{"a write of 47 bytes", two[:47], 24, nil},
		{"a write of 25 bytes", two[:25], 24, nil},
	} {
		if n, err := r.write(tc.data); n != tc.wantN || err != tc.wantErr {
			t.Errorf("%s = %d, %v, want %d, %v", tc.name, n, err, tc.wantN, tc.wantErr)
		}
	}
	// Three of the four writes took one record each. The write of 23 bytes took none.
	if got := len(f.drain(t, f.a, client)); got != 3*24 {
		t.Errorf("the small writes gave %d bytes, want %d", got, 3*24)
	}
}

func TestUinputWriteFaults(t *testing.T) {
	f := newUinputFixture(t)
	r := f.newRig(t)
	r.setUpUinputd()
	r.must(uicDevCreate, nil)
	client := f.mustOpen(t, f.a, f.reg.Devices()[0].Minor, flagsNonblock)
	end := f.end[f.a]
	three := recordBytes(ev(typREL, 0, 1), ev(typREL, 0, 2), ev(typREL, 0, 3))

	// On a Linux kernel, a write of 72 bytes with only the first 48 mapped gives
	// EFAULT. The two whole records before the fault reach the
	// event file. The result is 0 and the error, not a partial count. The write
	// system call turns a partial count into a success, so the guest would not see
	// the EFAULT.
	for _, tc := range []struct {
		name      string
		mapped    int
		wantValue []int32
	}{
		{"48 of 72 bytes mapped", 48, []int32{1, 2}},
		{"30 of 72 bytes mapped", 30, []int32{1}},
		{"20 of 72 bytes mapped", 20, nil},
	} {
		f.a.put(t, end-hostarch.Addr(tc.mapped), three[:tc.mapped])
		if n, err := f.a.write(r.fd, end-hostarch.Addr(tc.mapped), 72); n != 0 || err != linuxerr.EFAULT {
			t.Errorf("%s: write = %d, %v, want 0 and EFAULT", tc.name, n, err)
		}
		var got []int32
		data := f.drain(t, f.a, client)
		for i := 0; i+evdev.RecordSize <= len(data); i += evdev.RecordSize {
			got = append(got, int32(binary.LittleEndian.Uint32(data[i+20:])))
		}
		if !slices.Equal(got, tc.wantValue) {
			t.Errorf("%s: the event file got the values %v, want %v", tc.name, got, tc.wantValue)
		}
	}
}

func TestUinputReadStates(t *testing.T) {
	f := newUinputFixture(t)
	r := f.newRig(t)
	for _, n := range []int{1, 24, 96} {
		if got, err := r.read(n); got != 0 || err != linuxerr.ENODEV {
			t.Errorf("read of %d bytes before the create call = %d, %v, want ENODEV", n, got, err)
		}
	}
	r.setUpSmall()
	r.must(uicDevCreate, nil)
	for _, n := range []int{1, 24, 96} {
		if got, err := r.read(n); got != 0 || !wouldBlock(err) {
			t.Errorf("read of %d bytes after the create call = %d, %v, want ErrWouldBlock", n, got, err)
		}
	}
	r.must(uicDevDestroy, nil)
	if got, err := r.read(96); got != 0 || err != linuxerr.ENODEV {
		t.Errorf("read after the destroy call = %d, %v, want ENODEV", got, err)
	}
}

func TestUinputReadiness(t *testing.T) {
	f := newUinputFixture(t)
	r := f.newRig(t)
	all := waiter.ReadableEvents | waiter.WritableEvents | waiter.EventErr | waiter.EventHUp
	// A read never has data, so the file is never readable. A write is always possible.
	want := waiter.EventOut | waiter.EventWrNorm
	if got := r.fd.Readiness(all); got != want {
		t.Errorf("readiness before the create call = %#x, want %#x", got, want)
	}
	r.setUpSmall()
	r.must(uicDevCreate, nil)
	if got := r.fd.Readiness(all); got != want {
		t.Errorf("readiness after the create call = %#x, want %#x", got, want)
	}
	// A mask without the write events gives no event.
	if got := r.fd.Readiness(waiter.ReadableEvents); got != 0 {
		t.Errorf("readiness for the read events = %#x, want 0", got)
	}
}

func TestUinputDestroyResetsTheSetup(t *testing.T) {
	f := newUinputFixture(t)
	r := f.newRig(t)
	r.setUpUinputd()
	r.must(uicDevCreate, nil)
	r.must(uicDevDestroy, nil)

	// The file is in an empty setup state: the old device setup is gone.
	if _, _, err := r.call(uicDevCreate, nil); err != linuxerr.EINVAL {
		t.Fatalf("create after the destroy call without a new setup = %v, want EINVAL", err)
	}
	r.setUpSmall()
	r.must(uicDevCreate, nil)
	caps := f.reg.Devices()[0].Caps
	// On a Linux kernel, a new device gets the new setup. The kernel sets the SYN bit.
	for _, tc := range []struct {
		name      string
		got, want string
	}{
		{"event types", FormatBitmap(caps.Types), "3"},
		{"keys", FormatBitmap(caps.Keys), "40000000"},
		{"relative axes", FormatBitmap(caps.Rels), "0"},
		{"absolute axes", FormatBitmap(caps.Abs), "0"},
		{"properties", FormatBitmap(caps.Props), "0"},
		{"name", caps.Name, "one key"},
	} {
		if tc.got != tc.want {
			t.Errorf("%s of the second device = %q, want %q", tc.name, tc.got, tc.want)
		}
	}
	if len(caps.AbsInfo) != 0 {
		t.Errorf("the second device has axis info %v, want none", caps.AbsInfo)
	}

	t.Run("a destroy call before the create call also clears the setup", func(t *testing.T) {
		r.must(uicDevDestroy, nil)
		r.mustVal(uicSetEvbit, 3)
		r.mustVal(uicSetAbsbit, 0)
		r.must(uicDevDestroy, nil)
		r.setUpSmall()
		r.must(uicDevCreate, nil)
		caps := f.reg.Devices()[0].Caps
		if got := FormatBitmap(caps.Abs); got != "0" {
			t.Errorf("absolute axes = %q, want 0", got)
		}
		if got := FormatBitmap(caps.Types); got != "3" {
			t.Errorf("event types = %q, want 3", got)
		}
	})
}

func TestUinputNumbering(t *testing.T) {
	f := newUinputFixture(t)
	create := func(t *testing.T) *uinputRig {
		t.Helper()
		r := f.newRig(t)
		r.setUpSmall()
		r.must(uicDevCreate, nil)
		return r
	}
	list := func() string {
		var parts []string
		for _, info := range f.reg.Devices() {
			parts = append(parts, fmt.Sprintf("%s/%s/%d", info.InputName, info.EventName, info.Minor))
		}
		return strings.Join(parts, " ")
	}

	// On Linux, two devices, a close of the first, and a new device give
	// input1, input2, and input3 with event0, event1, and event0. A device before them,
	// which goes at once, takes the number input0.
	first := create(t)
	first.closeFile()
	a := create(t)
	b := create(t)
	if got, want := list(), "input1/event0/64 input2/event1/65"; got != want {
		t.Fatalf("devices of the first two files = %q, want %q", got, want)
	}
	a.closeFile()
	if got, want := list(), "input2/event1/65"; got != want {
		t.Fatalf("devices after the close of the first file = %q, want %q", got, want)
	}
	c := create(t)
	if got, want := list(), "input3/event0/64 input2/event1/65"; got != want {
		t.Fatalf("devices after a new file = %q, want %q", got, want)
	}

	// A new device on the same descriptor after the destroy call gets the next input number
	// and the lowest free event number.
	c.must(uicDevDestroy, nil)
	c.setUpSmall()
	c.must(uicDevCreate, nil)
	if got, want := list(), "input4/event0/64 input2/event1/65"; got != want {
		t.Fatalf("devices after a destroy and a create on one file = %q, want %q", got, want)
	}
	if name, err := c.sysname(); err != nil || name != "input4" {
		t.Errorf("get name = %q, %v, want input4", name, err)
	}
	if name, err := b.sysname(); err != nil || name != "input2" {
		t.Errorf("get name of the other file = %q, %v, want input2", name, err)
	}
}

func TestUinputCreateFailsWhenTheTableIsFull(t *testing.T) {
	f := newUinputFixture(t)
	var handles []*Handle
	for range MaxDevices {
		h := mustAdd(t, f.reg, oneKeyCaps())
		t.Cleanup(h.Remove)
		handles = append(handles, h)
	}
	var log ueventLog
	f.reg.SetEventSender(log.send)
	r := f.newRig(t)
	r.setUpSmall()
	if _, _, err := r.call(uicDevCreate, nil); err != linuxerr.ENOSPC {
		t.Fatalf("the 33rd device = %v, want ENOSPC", err)
	}
	if got := len(log.all()); got != 0 {
		t.Errorf("a failed create call sent %d events, want 0", got)
	}
	if _, _, err := r.call(uicSysname65, nil); err != linuxerr.ENOENT {
		t.Errorf("get name after a failed create call = %v, want ENOENT", err)
	}
	// The file stays in the setup state, so the call works again when a slot is free.
	handles[5].Remove()
	r.must(uicDevCreate, nil)
	if got := len(log.all()); got != 2 {
		t.Errorf("the create call sent %d events, want 2", got)
	}
	if name, err := r.sysname(); err != nil || name != "input32" {
		t.Errorf("get name = %q, %v, want input32", name, err)
	}
}

func TestUinputReleaseRemovesDevice(t *testing.T) {
	f := newUinputFixture(t)
	r := f.newRig(t)
	var log ueventLog
	f.reg.SetEventSender(log.send)
	r.setUpUinputd()
	r.must(uicDevCreate, nil)
	client := f.mustOpen(t, f.a, minorEvent0, flagsNonblock)
	if got := len(log.all()); got != 2 {
		t.Fatalf("the create call sent %d events, want 2", got)
	}

	r.closeFile()
	removeInput, removeEvent := eventsOfUinputd("remove")
	got := log.all()[2:]
	want := [][]string{removeEvent, removeInput}
	if len(got) != len(want) {
		t.Fatalf("the release sent %d events, want %d: %q", len(got), len(want), got)
	}
	for i := range want {
		if !equalFields(got[i], want[i]) {
			t.Errorf("event %d of the release:\n got %q\nwant %q", i, got[i], want[i])
		}
	}
	// The client of the event file sees a removed device.
	if n, err := f.a.read(client, f.a.scratch, 96); n != 0 || err != linuxerr.ENODEV {
		t.Errorf("read of the event file after the release = %d, %v, want 0 and ENODEV", n, err)
	}
	if got, want := client.Readiness(waiter.EventIn|waiter.EventErr|waiter.EventHUp), waiter.EventIn|waiter.EventErr|waiter.EventHUp; got != want {
		t.Errorf("readiness of the event file after the release = %#x, want %#x", got, want)
	}
	if n := len(f.reg.Devices()); n != 0 {
		t.Errorf("the table holds %d devices after the release, want 0", n)
	}
	if _, err := f.openEvent(f.a, minorEvent0, flagsNonblock); err != linuxerr.ENODEV {
		t.Errorf("open of the event file after the release = %v, want ENODEV", err)
	}
}

func TestUinputReleaseWithoutDeviceSendsNothing(t *testing.T) {
	f := newUinputFixture(t)
	var log ueventLog
	f.reg.SetEventSender(log.send)

	never := f.newRig(t)
	never.closeFile()
	setupOnly := f.newRig(t)
	setupOnly.setUpSmall()
	setupOnly.closeFile()
	destroyed := f.newRig(t)
	destroyed.setUpSmall()
	destroyed.must(uicDevCreate, nil)
	destroyed.must(uicDevDestroy, nil)
	if got := len(log.all()); got != 4 {
		t.Fatalf("a create and a destroy call sent %d events, want 4", got)
	}
	destroyed.closeFile()
	if got := len(log.all()); got != 4 {
		t.Errorf("the release of a destroyed file brought the events to %d, want 4", got)
	}
}

func TestUinputTwoFilesHaveTwoDevices(t *testing.T) {
	f := newUinputFixture(t)
	a, b := f.newRig(t), f.newRig(t)
	a.setUpUinputd()
	b.setUpSmall()
	// A setup call of one file does not change the other file.
	if _, _, err := b.call(uicDevCreate, nil); err != nil {
		t.Fatalf("create of the small device: %v", err)
	}
	a.must(uicDevCreate, nil)
	infos := f.reg.Devices()
	if len(infos) != 2 {
		t.Fatalf("the table holds %d devices, want 2", len(infos))
	}
	if infos[0].Caps.Name != "one key" || infos[1].Caps.Name != "redroid vinput" {
		t.Errorf("the names are %q and %q, want one key and redroid vinput", infos[0].Caps.Name, infos[1].Caps.Name)
	}
	b.closeFile()
	if infos := f.reg.Devices(); len(infos) != 1 || infos[0].Caps.Name != "redroid vinput" {
		t.Errorf("after the close of the second file the table holds %v, want the device of the first file", infos)
	}
}

func TestUinputUeventsAreNotSentUnderALock(t *testing.T) {
	f := newUinputFixture(t)
	r := f.newRig(t)
	rb := r.onWorker(f.b)
	r.setUpSmall()

	// The sender calls the table, and the same file from another task. A lock of the
	// table or of the file held across the send makes one of the calls wait for ever.
	// The release closes the file, so the sender does not call the file then.
	type seen struct {
		devices int
		name    string
		err     error
	}
	var mu sync.Mutex
	var seenBy []seen
	var fileOpen atomic.Bool
	fileOpen.Store(true)
	f.reg.SetEventSender(func(_ context.Context, fields []string) func(context.Context) {
		devices := len(f.reg.Devices())
		s := seen{devices: devices}
		if fileOpen.Load() {
			// The call runs on its own goroutine and has a time limit. A create call that
			// holds the lock of the file cannot be left behind by a failed test.
			res := make(chan seen, 1)
			go func() {
				name, err := rb.sysname()
				res <- seen{devices, name, err}
			}()
			select {
			case s = <-res:
			case <-time.After(2 * time.Second):
				s.name = "the name call waits for the lock of the file"
			}
		}
		mu.Lock()
		seenBy = append(seenBy, s)
		mu.Unlock()
		return nil
	})
	var createErr, destroyErr error
	within(t, "the create call", func() { _, _, createErr = r.call(uicDevCreate, nil) })
	if createErr != nil {
		t.Fatalf("create: %v", createErr)
	}
	within(t, "the destroy call", func() { _, _, destroyErr = r.call(uicDevDestroy, nil) })
	if destroyErr != nil {
		t.Fatalf("destroy: %v", destroyErr)
	}
	r.setUpSmall()
	r.must(uicDevCreate, nil)
	fileOpen.Store(false)
	within(t, "the release", r.closeFile)

	mu.Lock()
	defer mu.Unlock()
	// The create call sends its events when the device is in the table and the file
	// shows it. The destroy call and the release send theirs after the file gave up
	// the device, so the name call gives ENOENT. The table still holds the device
	// then: it frees the event number after the remove events left, so that no other
	// file takes the number while those events are still to come.
	want := []seen{
		{1, "input0", nil},
		{1, "input0", nil},
		{1, "", linuxerr.ENOENT},
		{1, "", linuxerr.ENOENT},
		{1, "input1", nil},
		{1, "input1", nil},
		{1, "", nil},
		{1, "", nil},
	}
	if len(seenBy) != len(want) {
		t.Fatalf("the sender ran %d times, want %d", len(seenBy), len(want))
	}
	for i := range want {
		if seenBy[i] != want[i] {
			t.Errorf("event %d: the sender saw %+v, want %+v", i, seenBy[i], want[i])
		}
	}
	// The number is free after the events left.
	if n := len(f.reg.Devices()); n != 0 {
		t.Errorf("the table holds %d devices after the release, want 0", n)
	}
}

// heldLocks returns the names of the locks that the caller finds held. It tests
// four locks:
//   - the lock of the file ufd
//   - the turn of its last call
//   - the send lock of its device
//   - the lock of the table reg
//
// It takes each free lock and releases it at once.
//
// +checklocksignore: TryLock holds the lock when it reports true.
func heldLocks(ufd *uinputFD, reg *Registry) []string {
	var held []string
	if !ufd.mu.TryLock() {
		held = append(held, "file")
	} else {
		select {
		case <-ufd.turn:
		default:
			held = append(held, "turn")
		}
		if h := ufd.device; h != nil {
			if !h.sendMu.TryLock() {
				held = append(held, "send lock of the device")
			} else {
				h.sendMu.Unlock()
			}
		}
		ufd.mu.Unlock()
	}
	if !reg.mu.TryLock() {
		held = append(held, "table")
	} else {
		reg.mu.Unlock()
	}
	return held
}

// TestUinputCreateWaitsAfterBothAddEvents verifies the wait of the create call.
// The sender gives a wait function for each event. The create call runs the wait
// function of the second add event once, after both add events left. The wait
// function then finds no held lock. It tests the lock of the file, the lock of
// the table, and the send lock of the device. The turn of the call has also
// ended. The destroy call and a Resend run no wait function.
func TestUinputCreateWaitsAfterBothAddEvents(t *testing.T) {
	f := newUinputFixture(t)
	r := f.newRig(t)
	r.setUpSmall()
	ufd := r.fd.Impl().(*uinputFD)

	var mu sync.Mutex
	var log []string
	add := func(s string) {
		mu.Lock()
		defer mu.Unlock()
		log = append(log, s)
	}
	// free reports each lock that the wait function finds held.
	free := func() string {
		if held := heldLocks(ufd, f.reg); len(held) > 0 {
			return "held " + strings.Join(held, ", ")
		}
		return "no lock"
	}
	f.reg.SetEventSender(func(_ context.Context, fields []string) func(context.Context) {
		head := fields[0]
		add(head)
		return func(context.Context) { add("wait " + head + " " + free()) }
	})

	r.must(uicDevCreate, nil)
	if err := f.reg.Resend(context.Background(), "input0", "change"); err != nil {
		t.Fatalf("Resend: %v", err)
	}
	r.must(uicDevDestroy, nil)

	mu.Lock()
	defer mu.Unlock()
	want := []string{
		"add@/devices/virtual/input/input0",
		"add@/devices/virtual/input/input0/event0",
		"wait add@/devices/virtual/input/input0/event0 no lock",
		"change@/devices/virtual/input/input0",
		"change@/devices/virtual/input/input0/event0",
		"remove@/devices/virtual/input/input0/event0",
		"remove@/devices/virtual/input/input0",
	}
	if !slices.Equal(log, want) {
		t.Errorf("the sender log is\n%s\nwant\n%s", strings.Join(log, "\n"), strings.Join(want, "\n"))
	}
}

func TestUinputEventsKeepTheirOrderAcrossCalls(t *testing.T) {
	f := newUinputFixture(t)
	r := f.newRig(t)
	rb := r.onWorker(f.b)
	r.setUpSmall()

	// The sender holds the first event of the create call until the test lets it go.
	var log ueventLog
	entered := make(chan struct{})
	release := make(chan struct{})
	var releaseOnce sync.Once
	unblock := func() { releaseOnce.Do(func() { close(release) }) }
	// A failed test must not leave the create call blocked, because the cleanup of
	// the kernel waits for it.
	t.Cleanup(unblock)
	// Only the first call of the sender waits. A later call passes at once, so the
	// events of the destroy call can overtake the events of the create call when
	// the destroy call does not wait for its turn.
	var first atomic.Bool
	f.reg.SetEventSender(func(ctx context.Context, fields []string) func(context.Context) {
		if first.CompareAndSwap(false, true) {
			close(entered)
			<-release
		}
		return log.send(ctx, fields)
	})
	createDone := make(chan error, 1)
	go func() {
		_, _, err := r.call(uicDevCreate, nil)
		createDone <- err
	}()
	waitFor(t, entered, "the first event of the create call")

	// The destroy call must wait: its events must not pass the events of the create call.
	destroyDone := make(chan error, 1)
	go func() {
		_, _, err := rb.call(uicDevDestroy, nil)
		destroyDone <- err
	}()
	select {
	case err := <-destroyDone:
		t.Fatalf("the destroy call returned (%v) while the create call still sent its events", err)
	case <-time.After(200 * time.Millisecond):
	}
	if got := len(log.all()); got != 0 {
		t.Fatalf("%d events passed while the first event was held, want 0", got)
	}
	unblock()
	const callTime = 10 * time.Second
	callLimit := time.NewTimer(callTime)
	defer callLimit.Stop()
	for name, ch := range map[string]chan error{"create": createDone, "destroy": destroyDone} {
		callLimit.Reset(callTime)
		select {
		case err := <-ch:
			if err != nil {
				t.Errorf("%s: %v", name, err)
			}
		case <-callLimit.C:
			t.Fatalf("the %s call did not return", name)
		}
	}
	// The kernel serializes the two calls, so each device event stays between its add and remove.
	got := log.all()
	var actions []string
	for _, fields := range got {
		actions = append(actions, strings.SplitN(fields[0], "@", 2)[0]+" "+fields[3])
	}
	want := []string{"add SUBSYSTEM=input", "add SUBSYSTEM=input", "remove SUBSYSTEM=input", "remove SUBSYSTEM=input"}
	if !equalFields(actions, want) {
		t.Fatalf("the events were %q, want %q", actions, want)
	}
	wantPaths := []string{
		"add@/devices/virtual/input/input0",
		"add@/devices/virtual/input/input0/event0",
		"remove@/devices/virtual/input/input0/event0",
		"remove@/devices/virtual/input/input0",
	}
	for i, fields := range got {
		if fields[0] != wantPaths[i] {
			t.Errorf("event %d is %q, want %q", i, fields[0], wantPaths[i])
		}
	}
}

func TestUinputRacingCallsKeepTheTable(t *testing.T) {
	f := newUinputFixture(t)
	ra := f.newRig(t)
	rb := ra.onWorker(f.b)
	var log ueventLog
	f.reg.SetEventSender(log.send)

	const rounds = 100
	var wg sync.WaitGroup
	bad := make(chan string, 4)
	report := func(format string, args ...any) {
		select {
		case bad <- fmt.Sprintf(format, args...):
		default:
		}
	}
	// Worker a writes while worker b creates and destroys the device of the same file.
	wg.Add(2)
	go func() {
		defer wg.Done()
		one := recordBytes(ev(typKEY, 0x1e, 1), ev(typKEY, 0x1e, 0))
		for range 3 * rounds {
			ra.w.put(t, ra.w.scratch, one)
			n, err := ra.w.write(ra.fd, ra.w.scratch, len(one))
			if err != nil && err != linuxerr.EINVAL {
				report("write: %v", err)
			}
			if err == nil && n != 48 {
				report("write gave %d bytes, want 48", n)
			}
		}
	}()
	go func() {
		defer wg.Done()
		for i := range rounds {
			steps := []func() error{
				func() error { _, err := rb.val(uicSetEvbit, 1); return err },
				func() error { _, err := rb.val(uicSetKeybit, 0x1e); return err },
				func() error { _, _, err := rb.call(uicDevSetup, devSetupBytes(evdev.ID{}, []byte("race"))); return err },
				func() error { _, _, err := rb.call(uicDevCreate, nil); return err },
				func() error { _, _, err := rb.call(uicDevDestroy, nil); return err },
			}
			for n, step := range steps {
				if err := step(); err != nil {
					report("round %d, step %d: %v", i, n, err)
					return
				}
			}
		}
	}()
	within(t, "the racing calls", wg.Wait)
	close(bad)
	for msg := range bad {
		t.Error(msg)
	}
	if n := len(f.reg.Devices()); n != 0 {
		t.Errorf("the table holds %d devices after the last destroy call, want 0", n)
	}
	if got := len(log.all()); got != 4*rounds {
		t.Errorf("the calls sent %d events, want %d", got, 4*rounds)
	}
}
