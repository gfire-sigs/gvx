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
	"encoding/hex"
	"fmt"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/sentry/arch"
	"z.gfire.dev/gvx/pkg/sentry/devices/input/evdev"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
	"z.gfire.dev/gvx/pkg/usermem"
	"z.gfire.dev/gvx/pkg/waiter"
)

// The ioctl numbers of a Linux kernel.
const (
	cmdGetVersion  uint32 = 0x80044501
	cmdGetIDs      uint32 = 0x80084502
	cmdSetRepeat   uint32 = 0x40084503
	cmdGetName79   uint32 = 0x804f4506
	cmdGetName5    uint32 = 0x80054506
	cmdGetPhys     uint32 = 0x804f4507
	cmdGetKeyBits  uint32 = 0x80604521
	cmdGetKeyBits2 uint32 = 0x80c84521
	cmdGetKeyBits3 uint32 = 0x812c4521
	cmdGetRelBits  uint32 = 0x80024522
	cmdGetAbsBits  uint32 = 0x80084523
	cmdGetKeyState uint32 = 0x80604518
	cmdGetAbs0     uint32 = 0x80184540
	cmdGetAbs2     uint32 = 0x80184542
	cmdSetClock    uint32 = 0x400445a0
	cmdGrab        uint32 = 0x40044590
	cmdUnknown     uint32 = 0x4004ff00
)

const (
	// flagsNonblock opens a file for reading and writing without blocking, as the input reader does.
	flagsNonblock = linux.O_RDWR | linux.O_NONBLOCK
	// unmapped is an address that no test maps.
	unmapped = hostarch.Addr(0x10000)
)

// mustHex decodes a hexadecimal text.
func mustHex(t testing.TB, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(strings.ReplaceAll(s, " ", ""))
	if err != nil {
		t.Fatalf("bad hexadecimal text: %v", err)
	}
	return b
}

// wouldBlock reports whether err is the error that makes the read system call wait.
func wouldBlock(err error) bool { return linuxerr.Equals(linuxerr.ErrWouldBlock, err) }

// The four events of a Linux probe:
// the key 0x14a with value 1, the axis 0 with 100, the axis 53 with 100, and SYN_REPORT.
func touchDown() []evdev.Event {
	return []evdev.Event{ev(typKEY, 0x14a, 1), ev(typABS, 0, 100), ev(typABS, 53, 100), ev(typSYN, 0, 0)}
}

// touchDownWire is the wire form of touchDown with the time 1234 s and 567 us. It is
// written as bytes of the layout of a Linux kernel. Each record has 8 bytes of seconds,
// 8 bytes of microseconds, 2 bytes of type, 2 bytes of code, and 4 bytes of value.
const touchDownWire = "d204000000000000 3702000000000000 0100 4a01 01000000" +
	"d204000000000000 3702000000000000 0300 0000 64000000" +
	"d204000000000000 3702000000000000 0300 3500 64000000" +
	"d204000000000000 3702000000000000 0000 0000 00000000"

// newEventFile adds a device of uinputd and opens its event file on the task of
// worker a. The device goes at the end of the test, so that the next test starts
// with the event number 0 and with the state of a new device.
func (f *ipFixture) newEventFile(t *testing.T, reg *Registry, flags uint32) (*Handle, *vfs.FileDescription) {
	t.Helper()
	h := mustAdd(t, reg, uinputdCaps())
	t.Cleanup(h.Remove)
	return h, f.mustOpen(t, f.a, h.Minor(), flags)
}

// absBytes encodes the 24 bytes of one axis info, as a Linux kernel lists them.
func absBytes(value, minimum, maximum, fuzz, flat, resolution int32) []byte {
	b := make([]byte, 24)
	for i, v := range []int32{value, minimum, maximum, fuzz, flat, resolution} {
		binary.LittleEndian.PutUint32(b[4*i:], uint32(v))
	}
	return b
}

// epollOf returns the epoll instance of an epoll file description.
func epollOf(ep *vfs.FileDescription) *vfs.EpollInstance {
	return ep.Impl().(*vfs.EpollInstance)
}

// ready returns the events that the epoll instance reports now.
func ready(ep *vfs.FileDescription) []linux.EpollEvent {
	return epollOf(ep).ReadEvents(nil, 16)
}

// wantReady verifies the events that the epoll instance reports now. A want of 0
// means that it reports nothing.
func wantReady(t *testing.T, ep *vfs.FileDescription, when string, want uint32) {
	t.Helper()
	got := ready(ep)
	if want == 0 {
		if len(got) != 0 {
			t.Errorf("epoll %s = %v, want nothing", when, got)
		}
		return
	}
	if len(got) != 1 || got[0].Events != want {
		t.Errorf("epoll %s = %v, want one file with the events %#x", when, got, want)
	}
}

// flush drops a wake-up that the channel holds.
func flush(ch chan struct{}) {
	select {
	case <-ch:
	default:
	}
}

// waitFor fails the test when the channel gets no wake-up in time.
func waitFor(t *testing.T, ch chan struct{}, what string) {
	t.Helper()
	select {
	case <-ch:
	case <-time.After(10 * time.Second):
		t.Fatalf("no wake-up for %s", what)
	}
}

func TestEventFileReadsRecords(t *testing.T) {
	f, reg := newInputFixture(t)
	buf := f.a.scratch
	want := mustHex(t, touchDownWire)

	t.Run("an empty queue and a short buffer", func(t *testing.T) {
		_, fd := f.newEventFile(t, reg, flagsNonblock)
		// An empty queue gives the error that becomes EAGAIN for a nonblocking file.
		if n, err := f.a.read(fd, buf, 96); n != 0 || !wouldBlock(err) {
			t.Errorf("read of an empty queue = %d, %v, want 0 and ErrWouldBlock", n, err)
		}
		// A read of 10 bytes gives EINVAL on a Linux kernel.
		if n, err := f.a.read(fd, buf, 10); n != 0 || err != linuxerr.EINVAL {
			t.Errorf("read of 10 bytes = %d, %v, want 0 and EINVAL", n, err)
		}
	})

	t.Run("one read gives 4 records of 24 bytes with the same time", func(t *testing.T) {
		h, fd := f.newEventFile(t, reg, flagsNonblock)
		h.Device().Inject(touchDown(), fixedClock(1234, 567))
		n, err := f.a.read(fd, buf, 4096)
		if n != 96 || err != nil {
			t.Fatalf("read = %d, %v, want 96 bytes", n, err)
		}
		if got := f.a.get(t, buf, 96); !bytes.Equal(got, want) {
			t.Errorf("bytes in guest memory:\n got % x\nwant % x", got, want)
		}
		if n, err := f.a.read(fd, buf, 4096); n != 0 || !wouldBlock(err) {
			t.Errorf("second read = %d, %v, want 0 and ErrWouldBlock", n, err)
		}
	})

	t.Run("a read takes whole records of the size of the buffer", func(t *testing.T) {
		h, fd := f.newEventFile(t, reg, flagsNonblock)
		h.Device().Inject(touchDown(), fixedClock(1234, 567))
		var got []byte
		// 30 bytes hold 1 record. 48 bytes hold 2. 4000 bytes hold the last record.
		for _, size := range []int{30, 48, 4000} {
			n, err := f.a.read(fd, buf, size)
			if err != nil {
				t.Fatalf("read of %d bytes: %v", size, err)
			}
			wantN := map[int]int64{30: 24, 48: 48, 4000: 24}[size]
			if n != wantN {
				t.Fatalf("read of %d bytes = %d, want %d", size, n, wantN)
			}
			got = append(got, f.a.get(t, buf, int(n))...)
		}
		if !bytes.Equal(got, want) {
			t.Errorf("records in several reads:\n got % x\nwant % x", got, want)
		}
	})

	t.Run("the time comes from the clock of the kernel", func(t *testing.T) {
		h, fd := f.newEventFile(t, reg, flagsNonblock)
		before := f.k.RealtimeClock().Now().Nanoseconds()
		h.Device().Inject(frame(1, 5), KernelClock(f.k))
		after := f.k.RealtimeClock().Now().Nanoseconds()
		if n, err := f.a.read(fd, buf, 4096); n != 48 || err != nil {
			t.Fatalf("read = %d, %v, want 48 bytes", n, err)
		}
		rec := f.a.get(t, buf, 24)
		sec := int64(le64(rec[0:8]))
		usec := int64(le64(rec[8:16]))
		micros := sec*1_000_000 + usec
		if micros < before/1000 || micros > after/1000 {
			t.Errorf("time of the record = %d us, want between %d and %d (CLOCK_REALTIME)", micros, before/1000, after/1000)
		}
	})
}

// le64 decodes 8 bytes as a little-endian number.
func le64(b []byte) uint64 {
	var v uint64
	for i := 7; i >= 0; i-- {
		v = v<<8 | uint64(b[i])
	}
	return v
}

func TestEventFileReadFaultGivesEFAULT(t *testing.T) {
	f, reg := newInputFixture(t)
	h := mustAdd(t, reg, uinputdCaps())
	fd := f.mustOpen(t, f.a, minorEvent0, flagsNonblock)
	h.Device().Inject(frame(0, 100), fixedClock(1, 1))
	n, err := f.a.read(fd, unmapped, 96)
	if n != 0 || err != linuxerr.EFAULT {
		t.Errorf("read into unmapped memory = %d, %v, want 0 and EFAULT", n, err)
	}
}

// ioctlRow is one call of TestEventFileIoctlCopies. The call runs on a buffer of
// 512 bytes that holds 0xee, and the buffer starts with in. The call must leave
// mem at the start of the buffer and 0xee in the rest, so a copy of the wrong size
// fails. A row with null has the argument 0 and no buffer.
type ioctlRow struct {
	name    string
	cmd     uint32
	in      []byte
	wantRet uintptr
	wantErr error
	mem     []byte
	null    bool
}

func TestEventFileIoctlCopies(t *testing.T) {
	f, reg := newInputFixture(t)
	h := mustAdd(t, reg, uinputdCaps())
	fd := f.mustOpen(t, f.a, minorEvent0, flagsNonblock)
	zero := func(n int) []byte { return make([]byte, n) }
	keyBits := linuxKeyBits(t)
	const bufSize = 512
	buf := f.a.scratch + 0x200

	call := func(t *testing.T, tc ioctlRow) {
		t.Helper()
		start := bytes.Repeat([]byte{0xee}, bufSize)
		copy(start, tc.in)
		f.a.put(t, buf, start)
		arg := buf
		if tc.null {
			arg = 0
		}
		ret, err := f.a.ioctl(fd, tc.cmd, arg)
		if err != tc.wantErr {
			t.Errorf("error = %v, want %v", err, tc.wantErr)
		}
		if ret != tc.wantRet {
			t.Errorf("ret = %d, want %d", ret, tc.wantRet)
		}
		want := bytes.Repeat([]byte{0xee}, bufSize)
		copy(want, tc.mem)
		if got := f.a.get(t, buf, bufSize); !bytes.Equal(got, want) {
			t.Errorf("guest memory after the call:\n got % x\nwant % x", got[:64], want[:64])
		}
	}

	rows := []ioctlRow{
		// The calls of the input reader. A read call copies out ret bytes,
		// and a failing call copies nothing.
		{name: "get name with 79 bytes", cmd: cmdGetName79, wantRet: 15, mem: append([]byte("redroid vinput"), 0)},
		{name: "get name with 5 bytes", cmd: cmdGetName5, wantRet: 5, mem: []byte("redro")},
		{name: "get version", cmd: cmdGetVersion, mem: []byte{0x01, 0x00, 0x01, 0x00}},
		{name: "get IDs", cmd: cmdGetIDs, mem: zero(8)},
		{name: "get physical path", cmd: cmdGetPhys, wantErr: linuxerr.ENOENT},
		{name: "get key bits", cmd: cmdGetKeyBits, wantRet: 96, mem: keyBits},
		{name: "get key bits with 200 bytes", cmd: cmdGetKeyBits2, wantRet: 96, mem: keyBits},
		// A size above 255 is a size of 14 bits. The size is the size of the bit map again.
		{name: "get key bits with 300 bytes", cmd: cmdGetKeyBits3, wantRet: 96, mem: keyBits},
		{name: "get absolute axis bits", cmd: cmdGetAbsBits, wantRet: 8, mem: []byte{0x03, 0, 0, 0, 0, 0, 0x60, 0}},
		{name: "get relative axis bits", cmd: cmdGetRelBits, wantRet: 2, mem: []byte{0x03, 0x01}},
		{name: "get key state", cmd: cmdGetKeyState, wantRet: 96, mem: zero(96)},
		// A call that gives the 24 bytes of the axis info returns 0, and the axis info is
		// all zero for an axis without its bit.
		{name: "get axis 0 info", cmd: cmdGetAbs0, mem: absBytes(0, 0, 720, 0, 0, 0)},
		{name: "get axis 2 info without its bit", cmd: cmdGetAbs2, mem: zero(24)},
		// A write call leaves its argument as it was.
		{name: "set key repeat", cmd: cmdSetRepeat, in: zero(8), wantErr: linuxerr.ENOSYS, mem: zero(8)},
		{name: "unknown call", cmd: cmdUnknown, in: []byte{1, 2, 3, 4}, wantErr: linuxerr.EINVAL, mem: []byte{1, 2, 3, 4}},
		{name: "set clock 99", cmd: cmdSetClock, in: []byte{99, 0, 0, 0}, wantErr: linuxerr.EINVAL, mem: []byte{99, 0, 0, 0}},
		// A write call other than set clock copies nothing from guest memory. The core gives
		// its own result, also for the argument 0.
		{name: "set key repeat with a null argument", cmd: cmdSetRepeat, null: true, wantErr: linuxerr.ENOSYS},
		{name: "unknown call with a null argument", cmd: cmdUnknown, null: true, wantErr: linuxerr.EINVAL},
	}
	for _, tc := range rows {
		t.Run(tc.name, func(t *testing.T) { call(t, tc) })
	}

	t.Run("axis info and key state follow the injected events", func(t *testing.T) {
		h.Device().Inject([]evdev.Event{ev(typABS, 0, 100), ev(typKEY, 0x14a, 1), ev(typSYN, 0, 0)}, fixedClock(1, 1))
		call(t, ioctlRow{cmd: cmdGetAbs0, mem: absBytes(100, 0, 720, 0, 0, 0)})
		state := zero(96)
		state[0x14a/8] = 1 << (0x14a % 8)
		call(t, ioctlRow{cmd: cmdGetKeyState, wantRet: 96, mem: state})
	})

	t.Run("set clock reads the clock from guest memory", func(t *testing.T) {
		// The call gets the address of 4 bytes that hold 1 (CLOCK_MONOTONIC). The
		// number 1 is not a valid address, so a copy of the argument as a value fails.
		call(t, ioctlRow{cmd: cmdSetClock, in: []byte{1, 0, 0, 0}, mem: []byte{1, 0, 0, 0}})
		for {
			if _, err := f.a.read(fd, f.a.scratch, 4096); err != nil {
				break
			}
		}
		h.Device().Inject(frame(1, 7), func(id int32) (int64, int64) { return int64(id) + 100, 5 })
		if n, err := f.a.read(fd, f.a.scratch, 4096); n != 48 || err != nil {
			t.Fatalf("read = %d, %v, want 48 bytes", n, err)
		}
		if sec := le64(f.a.get(t, f.a.scratch, 8)); sec != 101 {
			t.Errorf("time of the record = %d s, want 101 (the clock id 1 plus 100)", sec)
		}

		// The same clock gives the CLOCK_MONOTONIC time of the kernel.
		before := f.k.MonotonicClock().Now().Nanoseconds()
		h.Device().Inject(frame(1, 8), KernelClock(f.k))
		after := f.k.MonotonicClock().Now().Nanoseconds()
		if n, err := f.a.read(fd, f.a.scratch, 4096); n != 48 || err != nil {
			t.Fatalf("read = %d, %v, want 48 bytes", n, err)
		}
		rec := f.a.get(t, f.a.scratch, 16)
		micros := int64(le64(rec[0:8]))*1_000_000 + int64(le64(rec[8:16]))
		if micros < before/1000 || micros > after/1000 {
			t.Errorf("time of the record = %d us, want between %d and %d (CLOCK_MONOTONIC)", micros, before/1000, after/1000)
		}
	})

	t.Run("a call after Remove gives ENODEV", func(t *testing.T) {
		h.Remove()
		call(t, ioctlRow{cmd: cmdGetName79, wantErr: linuxerr.ENODEV})
		call(t, ioctlRow{cmd: cmdSetRepeat, null: true, wantErr: linuxerr.ENODEV})
		call(t, ioctlRow{cmd: cmdUnknown, null: true, wantErr: linuxerr.ENODEV})
	})
}

func TestEventFileIoctlFaults(t *testing.T) {
	f, reg := newInputFixture(t)
	mustAdd(t, reg, uinputdCaps())
	fd := f.mustOpen(t, f.a, minorEvent0, flagsNonblock)
	tests := []struct {
		name string
		cmd  uint32
	}{
		{"a read call copies out to an unmapped address", cmdGetName79},
		{"the axis info is copied out to an unmapped address", cmdGetAbs0},
		{"a write call copies in from an unmapped address", cmdSetClock},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if ret, err := f.a.ioctl(fd, tc.cmd, unmapped); err != linuxerr.EFAULT || ret != 0 {
				t.Errorf("ioctl = %d, %v, want 0 and EFAULT", ret, err)
			}
		})
	}
}

func TestEventFileGrabTakesTheArgumentAsValue(t *testing.T) {
	f, reg := newInputFixture(t)
	h := mustAdd(t, reg, uinputdCaps())
	fd1 := f.mustOpen(t, f.a, minorEvent0, flagsNonblock)
	fd2 := f.mustOpen(t, f.b, minorEvent0, flagsNonblock)
	buf := f.a.scratch

	grab := func(w *ipWorker, fd *vfs.FileDescription, arg hostarch.Addr) error {
		_, err := w.ioctl(fd, cmdGrab, arg)
		return err
	}
	// The argument is a value. The numbers 1 and 1<<32 are not valid addresses.
	if err := grab(f.a, fd1, 1); err != nil {
		t.Fatalf("grab by client 1 = %v, want nil", err)
	}
	if err := grab(f.b, fd2, 1); err != linuxerr.EBUSY {
		t.Errorf("grab by client 2 = %v, want EBUSY", err)
	}
	if err := grab(f.b, fd2, 0); err != linuxerr.EINVAL {
		t.Errorf("ungrab by client 2 = %v, want EINVAL", err)
	}
	// Client 1 gets the events, and client 2 gets none, as on a Linux kernel.
	h.Device().Inject(frame(0, 200), fixedClock(1, 1))
	if n, err := f.a.read(fd1, buf, 4096); n != 48 || err != nil {
		t.Errorf("client 1 read = %d, %v, want 48 bytes", n, err)
	}
	if n, err := f.b.read(fd2, f.b.scratch, 4096); n != 0 || !wouldBlock(err) {
		t.Errorf("client 2 read = %d, %v, want ErrWouldBlock", n, err)
	}
	// Ungrab by client 1, then ungrab again: 0, then EINVAL.
	if err := grab(f.a, fd1, 0); err != nil {
		t.Errorf("ungrab by client 1 = %v, want nil", err)
	}
	if err := grab(f.a, fd1, 0); err != linuxerr.EINVAL {
		t.Errorf("second ungrab = %v, want EINVAL", err)
	}
	h.Device().Inject(frame(0, 300), fixedClock(1, 1))
	for i, c := range []struct {
		w  *ipWorker
		fd *vfs.FileDescription
	}{{f.a, fd1}, {f.b, fd2}} {
		if n, err := c.w.read(c.fd, c.w.scratch, 4096); n != 48 || err != nil {
			t.Errorf("client %d read after the ungrab = %d, %v, want 48 bytes", i+1, n, err)
		}
	}
	// A value with 0 in its low 32 bits is not 0, so it grabs.
	if err := grab(f.b, fd2, 1<<32); err != nil {
		t.Errorf("grab with the value 1<<32 = %v, want nil", err)
	}
	if err := grab(f.b, fd2, 0); err != nil {
		t.Errorf("ungrab = %v, want nil", err)
	}
}

func TestEventFileBlocksAndWakes(t *testing.T) {
	f, reg := newInputFixture(t)

	t.Run("a blocking read waits until an inject", func(t *testing.T) {
		h, fd := f.newEventFile(t, reg, linux.O_RDWR)
		type result struct {
			n   int64
			err error
		}
		done := make(chan result, 1)
		go func() {
			n, err := f.a.readBlocking(fd, f.a.scratch, 4096)
			done <- result{n, err}
		}()
		select {
		case r := <-done:
			t.Fatalf("the read returned before an inject: %d, %v", r.n, r.err)
		case <-time.After(100 * time.Millisecond):
		}
		h.Device().Inject(frame(0, 100), fixedClock(1, 1))
		select {
		case r := <-done:
			if r.n != 48 || r.err != nil {
				t.Errorf("read = %d, %v, want 48 bytes", r.n, r.err)
			}
		case <-time.After(10 * time.Second):
			t.Fatal("the read did not wake after an inject")
		}
	})

	t.Run("epoll and Remove", func(t *testing.T) {
		h, fd := f.newEventFile(t, reg, flagsNonblock)
		ep, err := f.vfsObj.NewEpollInstanceFD(f.sctx)
		if err != nil {
			t.Fatalf("NewEpollInstanceFD: %v", err)
		}
		f.track(ep)
		if !fd.Epollable() {
			t.Fatal("Epollable() = false, want true")
		}
		if err := epollOf(ep).AddInterest(fd, 0, linux.EpollEvent{Events: linux.EPOLLIN}); err != nil {
			t.Fatalf("epoll add: %v", err)
		}
		entry, ch := waiter.NewChannelEntry(waiter.ReadableEvents)
		if err := ep.EventRegister(&entry); err != nil {
			t.Fatalf("EventRegister: %v", err)
		}
		defer ep.EventUnregister(&entry)

		wantReady(t, ep, "for an empty queue", 0)
		flush(ch)
		h.Device().Inject(frame(0, 100), fixedClock(1, 1))
		waitFor(t, ch, "epoll after an inject")
		wantReady(t, ep, "after an inject", linux.EPOLLIN)
		// The level stays while records are queued, and it ends after a read.
		wantReady(t, ep, "again for a queue with records", linux.EPOLLIN)
		if n, err := f.a.read(fd, f.a.scratch, 4096); n != 48 || err != nil {
			t.Fatalf("read = %d, %v, want 48 bytes", n, err)
		}
		wantReady(t, ep, "after the read", 0)

		// After Remove, epoll reports EPOLLIN, EPOLLERR, and EPOLLHUP, and a read gives ENODEV.
		flush(ch)
		h.Remove()
		waitFor(t, ch, "epoll after Remove")
		wantReady(t, ep, "after Remove", linux.EPOLLIN|linux.EPOLLERR|linux.EPOLLHUP)
		if n, err := f.a.read(fd, f.a.scratch, 4096); n != 0 || err != linuxerr.ENODEV {
			t.Errorf("read after Remove = %d, %v, want 0 and ENODEV", n, err)
		}
		// The readiness of the file is the same for a poll with one mask.
		all := waiter.EventIn | waiter.EventErr | waiter.EventHUp
		if got := fd.Readiness(all); got != all {
			t.Errorf("Readiness after Remove = %#x, want EventIn|EventErr|EventHUp (%#x)", got, all)
		}
	})
}

// TestEventFileRemoveWakesEveryKindOfWaiter registers a blocked reader and two
// waiters, one for EventHUp and one for EventErr. Remove changes the readiness of
// the file for each of them, so it must wake each of them, and the reader must get ENODEV.
func TestEventFileRemoveWakesEveryKindOfWaiter(t *testing.T) {
	f, reg := newInputFixture(t)
	h, fd := f.newEventFile(t, reg, linux.O_RDWR)
	hup, hupCh := waiter.NewChannelEntry(waiter.EventHUp)
	errEntry, errCh := waiter.NewChannelEntry(waiter.EventErr)
	for _, e := range []*waiter.Entry{&hup, &errEntry} {
		if err := fd.EventRegister(e); err != nil {
			t.Fatalf("EventRegister: %v", err)
		}
		t.Cleanup(func() { fd.EventUnregister(e) })
	}

	type result struct {
		n   int64
		err error
	}
	done := make(chan result, 1)
	go func() {
		n, err := f.a.readBlocking(fd, f.a.scratch, 4096)
		done <- result{n, err}
	}()
	// Nothing has happened yet. The reader sees no record, so it still waits, and
	// the two waiters have no wake-up.
	select {
	case r := <-done:
		t.Fatalf("the read returned before Remove: %d, %v", r.n, r.err)
	case <-hupCh:
		t.Fatal("the EventHUp waiter woke before Remove")
	case <-errCh:
		t.Fatal("the EventErr waiter woke before Remove")
	case <-time.After(100 * time.Millisecond):
	}

	h.Remove()
	waitFor(t, hupCh, "the EventHUp waiter after Remove")
	waitFor(t, errCh, "the EventErr waiter after Remove")
	select {
	case r := <-done:
		if r.n != 0 || r.err != linuxerr.ENODEV {
			t.Errorf("blocked read after Remove = %d, %v, want 0 and ENODEV", r.n, r.err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the blocked read did not wake after Remove")
	}
}

// TestRemoveWakesWaitersOutsideTheTableLock repeats the table-lock test of
// the registry through a file: a waiter that reads the table runs when Remove wakes it.
//
// The test removes the device itself and registers no cleanup for it. A device
// that Remove left locked would block a cleanup that takes the table lock again,
// and the test would hang. For the same reason the test unregisters the waiter
// only after it passed: a stuck waiter holds the lock of the queue of the file,
// and an unregister would wait for it.
func TestRemoveWakesWaitersOutsideTheTableLock(t *testing.T) {
	f, reg := newInputFixture(t)
	h := mustAdd(t, reg, uinputdCaps())
	fd := f.mustOpen(t, f.a, h.Minor(), flagsNonblock)
	woke := make(chan struct{}, 1)
	entry := waiter.NewFunctionEntry(waiter.EventHUp, func(waiter.EventMask) {
		reg.Devices()
		if h2, err := reg.Add(oneKeyCaps()); err == nil {
			h2.Remove()
		}
		woke <- struct{}{}
	})
	if err := fd.EventRegister(&entry); err != nil {
		t.Fatalf("EventRegister: %v", err)
	}
	within(t, "Remove", h.Remove)
	waitFor(t, woke, "the waiter that reads the table")
	fd.EventUnregister(&entry)
}

func TestOpenOfMissingMinorGivesENODEV(t *testing.T) {
	f, reg := newInputFixture(t)
	// The 32 minors are registered, and no device is in the table.
	if _, err := f.openEvent(f.a, minorEvent0, flagsNonblock); err != linuxerr.ENODEV {
		t.Errorf("open of event0 without a device = %v, want ENODEV", err)
	}
	h := mustAdd(t, reg, uinputdCaps())
	if _, err := f.openEvent(f.a, minorEvent0+1, flagsNonblock); err != linuxerr.ENODEV {
		t.Errorf("open of event1 with only event0 = %v, want ENODEV", err)
	}
	fd := f.mustOpen(t, f.a, minorEvent0, flagsNonblock)
	f.release(fd)
	h.Remove()
	if _, err := f.openEvent(f.a, minorEvent0, flagsNonblock); err != linuxerr.ENODEV {
		t.Errorf("open of event0 after Remove = %v, want ENODEV", err)
	}
}

func TestEventFileOpenLimit(t *testing.T) {
	f, reg := newInputFixture(t)
	mustAdd(t, reg, uinputdCaps())
	var fds []*vfs.FileDescription
	for range 32 {
		fds = append(fds, f.mustOpen(t, f.a, minorEvent0, flagsNonblock))
	}
	if _, err := f.openEvent(f.a, minorEvent0, flagsNonblock); err != linuxerr.ENOSPC {
		t.Fatalf("33rd open = %v, want ENOSPC", err)
	}
	// The release of a file description closes its client.
	f.release(fds[0])
	if _, err := f.openEvent(f.a, minorEvent0, flagsNonblock); err != nil {
		t.Errorf("open after a release = %v, want nil", err)
	}
}

func TestRegisterAddsThirtyTwoEventMinors(t *testing.T) {
	f := newIpFixture(t)
	if err := Register(f.vfsObj); err != nil {
		t.Fatalf("Register: %v", err)
	}
	for m := range uint32(256) {
		got := f.vfsObj.IsDeviceRegistered(vfs.CharDevice, majorInput, m)
		if want := m >= 64 && m < 96; got != want {
			t.Errorf("character device 13:%d registered = %v, want %v", m, got, want)
		}
	}
	// The event minors have no path name, so the VFS makes no node for them.
	err := f.vfsObj.ForEachDevice(func(path string, _ vfs.DeviceKind, major, minor uint32, _ uint16) error {
		if major == majorInput {
			t.Errorf("ForEachDevice lists the device 13:%d with the path %q, want no node", minor, path)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("ForEachDevice: %v", err)
	}
	var procDevices bytes.Buffer
	if err := f.vfsObj.GenerateProcDevices(&procDevices); err != nil {
		t.Fatalf("GenerateProcDevices: %v", err)
	}
	if !strings.Contains(procDevices.String(), " 13 input\n") {
		t.Errorf("/proc/devices has no group input for major 13:\n%s", procDevices.String())
	}
	// A second Register fails, because the minors exist.
	if err := Register(f.vfsObj); err == nil {
		t.Error("a second Register gave no error")
	}
}

// TestKernelClock maps each clock id to its clock of the kernel. The fixture kernel
// has a boot time offset of 0, so the fixture cannot tell CLOCK_BOOTTIME from
// CLOCK_MONOTONIC: a swap of the ids 1 and 7 passes this test. The test separates
// CLOCK_REALTIME from the other two.
func TestKernelClock(t *testing.T) {
	f := newIpFixture(t)
	clock := KernelClock(f.k)
	tests := []struct {
		name string
		id   int32
		now  func() int64
	}{
		{"CLOCK_REALTIME", 0, func() int64 { return f.k.RealtimeClock().Now().Nanoseconds() }},
		{"CLOCK_MONOTONIC", 1, func() int64 { return f.k.MonotonicClock().Now().Nanoseconds() }},
		{"CLOCK_BOOTTIME", 7, func() int64 { return f.k.BoottimeClock().Now().Nanoseconds() }},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			before := tc.now()
			sec, usec := clock(tc.id)
			after := tc.now()
			if usec < 0 || usec >= 1_000_000 {
				t.Fatalf("usec = %d, want a value below one million", usec)
			}
			micros := sec*1_000_000 + usec
			if micros < before/1000 || micros > after/1000 {
				t.Errorf("clock(%d) = %d us, want between %d and %d", tc.id, micros, before/1000, after/1000)
			}
		})
	}
	// The clocks differ: the real time is a time since 1970, the other two are
	// not. A swap of ids 0 and 1 fails the brackets above and this comparison.
	realSec, _ := clock(0)
	monoSec, _ := clock(1)
	if realSec < 1_600_000_000 {
		t.Errorf("CLOCK_REALTIME = %d s, want a time after the year 2020", realSec)
	}
	if monoSec >= realSec {
		t.Errorf("CLOCK_MONOTONIC = %d s is not below CLOCK_REALTIME = %d s", monoSec, realSec)
	}
}

// linuxKeyBits returns the key bit map that the Linux kernel gave for the device
// of uinputd, with its 96 bytes.
func linuxKeyBits(t testing.TB) []byte {
	t.Helper()
	return append(mustHex(t, "feffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff00000000000000000004"), make([]byte, 96-42)...)
}

// The four events of a Linux probe run: key down, SYN_REPORT, key
// up, and SYN_REPORT of the key 0x1e. The device of that run has one key.
func keyPressAndRelease() []evdev.Event {
	return []evdev.Event{ev(typKEY, 0x1e, 1), ev(typSYN, 0, 0), ev(typKEY, 0x1e, 0), ev(typSYN, 0, 0)}
}

// pressReleaseWire is the wire form of keyPressAndRelease with the time 1234 s and 567 us.
const pressReleaseWire = "d204000000000000 3702000000000000 0100 1e00 01000000" +
	"d204000000000000 3702000000000000 0000 0000 00000000" +
	"d204000000000000 3702000000000000 0100 1e00 00000000" +
	"d204000000000000 3702000000000000 0000 0000 00000000"

// TestEventFileReadStopsAtTheFirstFault uses a Linux probe run: a
// read of 96 bytes into a buffer with only 30 bytes mapped, while 4 records are
// queued. The read gives EFAULT. The first record and the faulting second record
// are gone, and the records 3 and 4 stay in the queue.
func TestEventFileReadStopsAtTheFirstFault(t *testing.T) {
	f, reg := newInputFixture(t)
	h := mustAdd(t, reg, oneKeyCaps())
	fd := f.mustOpen(t, f.a, minorEvent0, flagsNonblock)
	end := f.a.guardedEnd(t)
	h.Device().Inject(keyPressAndRelease(), fixedClock(1234, 567))

	if n, err := f.a.read(fd, end-30, 96); n != 0 || err != linuxerr.EFAULT {
		t.Fatalf("read into 30 mapped bytes = %d, %v, want 0 and EFAULT", n, err)
	}
	want := mustHex(t, pressReleaseWire)[48:]
	n, err := f.a.read(fd, f.a.scratch, 4096)
	if n != 48 || err != nil {
		t.Fatalf("read after the fault = %d, %v, want the records 3 and 4 (48 bytes)", n, err)
	}
	if got := f.a.get(t, f.a.scratch, 48); !bytes.Equal(got, want) {
		t.Errorf("records after the fault:\n got % x\nwant % x", got, want)
	}
	if n, err := f.a.read(fd, f.a.scratch, 4096); n != 0 || !wouldBlock(err) {
		t.Errorf("third read = %d, %v, want 0 and ErrWouldBlock", n, err)
	}
}

// TestEventFileReadOfZeroBytes uses a Linux probe run: a read of 0
// bytes gives ErrWouldBlock (EAGAIN) on an empty queue, and 0 with queued records.
// The records stay in the queue.
func TestEventFileReadOfZeroBytes(t *testing.T) {
	f, reg := newInputFixture(t)
	h, fd := f.newEventFile(t, reg, flagsNonblock)
	buf := f.a.scratch
	if n, err := f.a.read(fd, buf, 0); n != 0 || !wouldBlock(err) {
		t.Errorf("read of 0 bytes on an empty queue = %d, %v, want 0 and ErrWouldBlock", n, err)
	}
	h.Device().Inject(frame(0, 100), fixedClock(1, 1))
	if n, err := f.a.read(fd, buf, 0); n != 0 || err != nil {
		t.Errorf("read of 0 bytes with records = %d, %v, want 0 and no error", n, err)
	}
	if n, err := f.a.read(fd, buf, 4096); n != 48 || err != nil {
		t.Errorf("read after the read of 0 bytes = %d, %v, want the 2 records (48 bytes)", n, err)
	}
	h.Remove()
	if n, err := f.a.read(fd, buf, 0); n != 0 || err != linuxerr.ENODEV {
		t.Errorf("read of 0 bytes after Remove = %d, %v, want 0 and ENODEV", n, err)
	}
}

// TestEventFileBlockingReadOfZeroBytes uses a Linux probe run: a
// read of 0 bytes on a blocking file with an empty queue gives 0 at once.
func TestEventFileBlockingReadOfZeroBytes(t *testing.T) {
	f, reg := newInputFixture(t)
	_, fd := f.newEventFile(t, reg, linux.O_RDWR)
	if n, err := f.a.read(fd, f.a.scratch, 0); n != 0 || err != nil {
		t.Errorf("blocking read of 0 bytes on an empty queue = %d, %v, want 0 and no error", n, err)
	}
}

// TestEventFileSetClockAfterRemoveGivesENODEV calls set clock with an argument of
// 0 after Remove. The call gives ENODEV and copies no bytes, as the other calls.
func TestEventFileSetClockAfterRemoveGivesENODEV(t *testing.T) {
	f, reg := newInputFixture(t)
	h, fd := f.newEventFile(t, reg, flagsNonblock)
	h.Remove()
	if ret, err := f.a.ioctl(fd, 0x400445a0, 0); ret != 0 || err != linuxerr.ENODEV {
		t.Errorf("set clock with argument 0 after Remove = %d, %v, want 0 and ENODEV", ret, err)
	}
}

// TestEventFileReadinessBits uses a Linux probe run. A live file
// always has POLLOUT and POLLWRNORM, and it has POLLIN and POLLRDNORM when records
// are queued. After Remove the file has POLLIN, POLLERR, and POLLHUP.
// The result is the requested mask and the readiness.
func TestEventFileReadinessBits(t *testing.T) {
	f, reg := newInputFixture(t)
	h, fd := f.newEventFile(t, reg, flagsNonblock)
	// The poll(2) bits as the report writes them.
	const (
		pollIn     waiter.EventMask = 0x001
		pollOut    waiter.EventMask = 0x004
		pollErr    waiter.EventMask = 0x008
		pollHup    waiter.EventMask = 0x010
		pollRdNorm waiter.EventMask = 0x040
		pollWrNorm waiter.EventMask = 0x100
		four                        = pollIn | pollOut | pollRdNorm | pollWrNorm
	)
	type row struct {
		mask, want waiter.EventMask
		name       string
	}
	verify := func(t *testing.T, rows []row) {
		t.Helper()
		for _, r := range rows {
			if got := fd.Readiness(r.mask); got != r.want {
				t.Errorf("Readiness(%s = %#x) = %#x, want %#x", r.name, r.mask, got, r.want)
			}
		}
	}

	t.Run("empty queue", func(t *testing.T) {
		verify(t, []row{
			{four, 0x104, "POLLIN|POLLOUT|POLLRDNORM|POLLWRNORM"},
			{pollIn, 0, "POLLIN"},
			{pollRdNorm, 0, "POLLRDNORM"},
			{pollOut, pollOut, "POLLOUT"},
			{pollWrNorm, pollWrNorm, "POLLWRNORM"},
			{pollErr | pollHup, 0, "POLLERR|POLLHUP"},
		})
	})
	h.Device().Inject(frame(0, 100), fixedClock(1, 1))
	t.Run("queued records", func(t *testing.T) {
		verify(t, []row{
			{four, 0x145, "POLLIN|POLLOUT|POLLRDNORM|POLLWRNORM"},
			{pollIn, pollIn, "POLLIN"},
			{pollRdNorm, 0x40, "POLLRDNORM"},
			{pollOut, pollOut, "POLLOUT"},
			{pollWrNorm, pollWrNorm, "POLLWRNORM"},
			{pollErr | pollHup, 0, "POLLERR|POLLHUP"},
		})
	})
	h.Remove()
	t.Run("after Remove", func(t *testing.T) {
		verify(t, []row{
			{four | pollErr | pollHup, pollIn | pollErr | pollHup, "all six"},
			{pollIn, pollIn, "POLLIN"},
			{pollErr, pollErr, "POLLERR"},
			{pollHup, pollHup, "POLLHUP"},
		})
	})
}

// TestEventFileWakesPollWaiters registers a waiter for exactly the bit that
// poll(POLLIN) or poll(POLLRDNORM) registers. An inject must wake it, and nothing
// else wakes it before.
func TestEventFileWakesPollWaiters(t *testing.T) {
	f, reg := newInputFixture(t)
	const quietTime = 20 * time.Millisecond
	quiet := time.NewTimer(quietTime)
	defer quiet.Stop()
	for _, tc := range []struct {
		name string
		mask waiter.EventMask
	}{
		{"POLLIN", waiter.EventIn},
		{"POLLRDNORM", waiter.EventRdNorm},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h, fd := f.newEventFile(t, reg, flagsNonblock)
			entry, ch := waiter.NewChannelEntry(tc.mask)
			if err := fd.EventRegister(&entry); err != nil {
				t.Fatalf("EventRegister: %v", err)
			}
			defer fd.EventUnregister(&entry)
			quiet.Reset(quietTime)
			select {
			case <-ch:
				t.Fatal("the waiter woke before an inject")
			case <-quiet.C:
			}
			h.Device().Inject(frame(0, 100), fixedClock(1, 1))
			waitFor(t, ch, "the waiter for "+tc.name+" after an inject")
		})
	}
}

// TestEventFileIoctlCopyBounds puts the argument of a call at the last bytes
// before an unmapped page. A call that copies one byte more than its size, or
// more than its result, faults.
func TestEventFileIoctlCopyBounds(t *testing.T) {
	f, reg := newInputFixture(t)
	mustAdd(t, reg, uinputdCaps())
	fd := f.mustOpen(t, f.a, minorEvent0, flagsNonblock)
	end := f.a.guardedEnd(t)
	tests := []struct {
		name    string
		cmd     uint32
		in      []byte // The bytes that the argument holds before a write call.
		n       int    // The bytes that the call may touch.
		wantRet uintptr
		want    []byte
	}{
		// A write call has the size of its argument. Set clock has 4 bytes.
		{name: "set clock", cmd: cmdSetClock, in: []byte{1, 0, 0, 0}, n: 4, want: []byte{1, 0, 0, 0}},
		// A read call copies ret bytes, and not size bytes.
		{name: "get version", cmd: cmdGetVersion, n: 4, want: []byte{0x01, 0x00, 0x01, 0x00}},
		{name: "get name with 79 bytes", cmd: cmdGetName79, n: 15, wantRet: 15, want: append([]byte("redroid vinput"), 0)},
		{name: "get name with 5 bytes", cmd: cmdGetName5, n: 5, wantRet: 5, want: []byte("redro")},
		{name: "get key bits with 200 bytes", cmd: cmdGetKeyBits2, n: 96, wantRet: 96, want: linuxKeyBits(t)},
		{name: "get key bits with 300 bytes", cmd: cmdGetKeyBits3, n: 96, wantRet: 96, want: linuxKeyBits(t)},
		{name: "get axis 0 info", cmd: cmdGetAbs0, n: 24, want: absBytes(0, 0, 720, 0, 0, 0)},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			arg := end - hostarch.Addr(tc.n)
			start := bytes.Repeat([]byte{0xee}, tc.n)
			copy(start, tc.in)
			f.a.put(t, arg, start)
			ret, err := f.a.ioctl(fd, tc.cmd, arg)
			if err != nil || ret != tc.wantRet {
				t.Fatalf("ioctl = %d, %v, want %d and no error", ret, err, tc.wantRet)
			}
			if got := f.a.get(t, arg, tc.n); !bytes.Equal(got, tc.want) {
				t.Errorf("guest memory after the call:\n got % x\nwant % x", got, tc.want)
			}
		})
	}
}

// TestTwoKernelsHaveTwoTables runs two sandboxes in one process. Each kernel has
// its own VFS, so it has its own table. The minor of a device of one table must
// not open in the other kernel, and an open in each kernel must reach its own device.
func TestTwoKernelsHaveTwoTables(t *testing.T) {
	fa, regA := newInputFixture(t)
	fb, regB := newInputFixture(t)
	if regA == regB {
		t.Fatal("two kernels share one table")
	}

	// A device in the table of kernel A only. Kernel B has no device for that minor.
	hA := mustAdd(t, regA, uinputdCaps())
	if _, err := fb.openEvent(fb.a, hA.Minor(), flagsNonblock); err != linuxerr.ENODEV {
		t.Fatalf("open in kernel B of the minor of a device of kernel A = %v, want ENODEV", err)
	}

	// Both kernels have a device for the minor 64 now. The devices differ in their names.
	hB := mustAdd(t, regB, oneKeyCaps())
	if hA.Minor() != hB.Minor() {
		t.Fatalf("minors %d and %d differ, but each table starts at event0", hA.Minor(), hB.Minor())
	}
	fdA := fa.mustOpen(t, fa.a, hA.Minor(), flagsNonblock)
	fdB := fb.mustOpen(t, fb.a, hB.Minor(), flagsNonblock)
	nameOf := func(f *ipFixture, fd *vfs.FileDescription) string {
		buf := f.a.scratch
		ret, err := f.a.ioctl(fd, cmdGetName79, buf)
		if err != nil {
			t.Fatalf("get name: %v", err)
		}
		return string(f.a.get(t, buf, int(ret)-1))
	}
	if got := nameOf(fa, fdA); got != "redroid vinput" {
		t.Errorf("the open in kernel A reached the device %q, want its own device %q", got, "redroid vinput")
	}
	if got := nameOf(fb, fdB); got != "one key" {
		t.Errorf("the open in kernel B reached the device %q, want its own device %q", got, "one key")
	}

	// An inject in one table reaches the clients of that table only.
	hA.Device().Inject(frame(0, 100), fixedClock(1, 1))
	if n, err := fb.a.read(fdB, fb.a.scratch, 4096); n != 0 || !wouldBlock(err) {
		t.Errorf("read in kernel B after an inject in kernel A = %d, %v, want ErrWouldBlock", n, err)
	}
	if n, err := fa.a.read(fdA, fa.a.scratch, 4096); n != 48 || err != nil {
		t.Errorf("read in kernel A = %d, %v, want 48 bytes", n, err)
	}
	// A removal in one table leaves the other kernel as it was.
	hA.Remove()
	if _, err := fa.openEvent(fa.a, hA.Minor(), flagsNonblock); err != linuxerr.ENODEV {
		t.Errorf("open in kernel A after Remove = %v, want ENODEV", err)
	}
	if _, err := fb.openEvent(fb.a, hB.Minor(), flagsNonblock); err != nil {
		t.Errorf("open in kernel B after a Remove in kernel A = %v, want nil", err)
	}
}

// TestRemoveRacingFileOperations removes a device while other goroutines open its
// event file, read it, call ioctl on it, and release it. The goroutines copy
// through byte slices and not through tasks, so nothing orders them. Each result
// is one of the documented results of a live device or of a removed device. After
// Remove returns, every operation gives its result for a removed device.
func TestRemoveRacingFileOperations(t *testing.T) {
	// The faults that this test finds need goroutines that run at once.
	defer runtime.GOMAXPROCS(runtime.GOMAXPROCS(max(4, runtime.GOMAXPROCS(0))))
	f, reg := newInputFixture(t)
	const rounds, workers = 200, 4
	const getName = 0x804f4506
	allEvents := waiter.EventIn | waiter.EventOut | waiter.EventRdNorm | waiter.EventWrNorm | waiter.EventErr | waiter.EventHUp
	open := func(minor uint32) (*vfs.FileDescription, error) {
		return f.vfsObj.OpenDeviceSpecialFile(f.sctx, f.root.Mount(), f.root.Dentry(), vfs.CharDevice, majorInput, minor, &vfs.OpenOptions{Flags: flagsNonblock})
	}

	for round := range rounds {
		h := mustAdd(t, reg, uinputdCaps())
		minor := h.Minor()
		var (
			removed   = make(chan struct{})
			opened    sync.WaitGroup
			done      sync.WaitGroup
			ops       atomic.Int64
			problemMu sync.Mutex
			failed    atomic.Bool
			problems  []string
		)
		problem := func(format string, args ...any) {
			problemMu.Lock()
			defer problemMu.Unlock()
			failed.Store(true)
			if len(problems) < 8 {
				problems = append(problems, fmt.Sprintf(format, args...))
			}
		}
		isRemoved := func() bool {
			select {
			case <-removed:
				return true
			default:
				return false
			}
		}
		// One operation of a worker on a file description. The result is valid for a
		// live device, and for a removed device. A removed device gives ENODEV.
		operate := func(fd *vfs.FileDescription, readBuf []byte, mem *usermem.BytesIO) {
			n, err := fd.Read(f.sctx, usermem.BytesIOSequence(readBuf), vfs.ReadOptions{})
			switch {
			case err == nil && n > 0 && n%24 == 0:
			case wouldBlock(err), err == linuxerr.ENODEV:
			default:
				problem("read = %d, %v", n, err)
			}
			ret, err := fd.Ioctl(f.sctx, mem, 0, arch.SyscallArguments{{}, {Value: getName}, {Value: 0}})
			switch {
			case err == nil && ret == 15 && string(mem.Bytes[:14]) == "redroid vinput" && mem.Bytes[14] == 0:
			case err == linuxerr.ENODEV && ret == 0:
			default:
				problem("get name = %d, %v, %q", ret, err, mem.Bytes[:15])
			}
			fd.Readiness(allEvents)
		}

		for range workers {
			opened.Add(1)
			done.Go(func() {
				readBuf := make([]byte, 480)
				mem := &usermem.BytesIO{Bytes: make([]byte, 128)}
				// The file that stays open until after Remove. The device is live, because
				// Remove starts after every worker has opened this file.
				kept, err := open(minor)
				if err != nil {
					problem("open before Remove = %v", err)
					opened.Done()
					return
				}
				opened.Done()
				for !isRemoved() {
					ops.Add(1)
					fd, err := open(minor)
					switch {
					case err == nil:
						operate(fd, readBuf, mem)
						fd.DecRef(f.sctx)
					case err == linuxerr.ENODEV:
					default:
						problem("open during Remove = %v", err)
					}
					operate(kept, readBuf, mem)
				}
				// After Remove returned, every operation gives the result of a removed device.
				if fd, err := open(minor); err != linuxerr.ENODEV {
					problem("open after Remove = %v, want ENODEV", err)
					if err == nil {
						fd.DecRef(f.sctx)
					}
				}
				if n, err := kept.Read(f.sctx, usermem.BytesIOSequence(readBuf), vfs.ReadOptions{}); n != 0 || err != linuxerr.ENODEV {
					problem("read after Remove = %d, %v, want 0 and ENODEV", n, err)
				}
				if ret, err := kept.Ioctl(f.sctx, mem, 0, arch.SyscallArguments{{}, {Value: getName}, {Value: 0}}); ret != 0 || err != linuxerr.ENODEV {
					problem("ioctl after Remove = %d, %v, want 0 and ENODEV", ret, err)
				}
				if got, want := kept.Readiness(allEvents), waiter.EventIn|waiter.EventErr|waiter.EventHUp; got != want {
					problem("Readiness after Remove = %#x, want %#x", got, want)
				}
				kept.DecRef(f.sctx)
			})
		}
		// The injector gives the readers records until Remove returns.
		done.Go(func() {
			for i := int32(1); !isRemoved(); i++ {
				h.Device().Inject(frame(0, i), fixedClock(1, 1))
			}
		})
		// Remove starts after every worker has its file and after some operations.
		opened.Wait()
		for threshold := int64(20 + round%100); ops.Load() < threshold && !failed.Load(); {
			runtime.Gosched()
		}
		within(t, "Remove", h.Remove)
		close(removed)
		within(t, "the workers", done.Wait)
		for _, p := range problems {
			t.Error(p)
		}
		if t.Failed() {
			return
		}
	}
}

// TestRegisterUndoesItsMinorsOnFailure makes the registration of one minor fail
// with a minor that is already registered. The minors that Register registered
// before it stay registered no more, and the minor of the other owner stays.
func TestRegisterUndoesItsMinorsOnFailure(t *testing.T) {
	f := newIpFixture(t)
	const blocked = 80
	other := eventDevice{minor: blocked}
	if err := f.vfsObj.RegisterDevice(vfs.CharDevice, majorInput, blocked, other, &vfs.RegisterDeviceOptions{}); err != nil {
		t.Fatalf("RegisterDevice: %v", err)
	}
	if err := Register(f.vfsObj); err == nil {
		t.Fatal("Register gave no error for a minor that is already registered")
	}
	for minor := uint32(64); minor < 96; minor++ {
		got := f.vfsObj.IsDeviceRegistered(vfs.CharDevice, majorInput, minor)
		if want := minor == blocked; got != want {
			t.Errorf("minor %d registered = %v after the failed Register, want %v", minor, got, want)
		}
	}
	// Register works again when the other owner is gone.
	f.vfsObj.UnregisterDevice(vfs.CharDevice, majorInput, blocked, other)
	if err := Register(f.vfsObj); err != nil {
		t.Fatalf("Register after the other owner left: %v", err)
	}
	for minor := uint32(64); minor < 96; minor++ {
		if !f.vfsObj.IsDeviceRegistered(vfs.CharDevice, majorInput, minor) {
			t.Errorf("minor %d is not registered after the second Register", minor)
		}
	}
}

// TestEventFDIoctlSetClockTypeAndSizeCheckedBeforeCopyIn verifies that a write
// ioctl sharing EVIOCSCLOCKID's nr (0xa0) with a non-'E' type or non-4-byte
// size returns EINVAL before touching guest memory (even on an unmapped arg).
func TestEventFDIoctlSetClockTypeAndSizeCheckedBeforeCopyIn(t *testing.T) {
	f := newIpFixture(t)
	if err := Register(f.vfsObj); err != nil {
		t.Fatalf("Register: %v", err)
	}
	_, fd := f.newEventFile(t, Of(f.vfsObj), flagsNonblock)

	wrongType := uint32(ioctlDirWrite<<ioctlDirShift) | uint32(4<<ioctlSizeShift) | uint32('X'<<ioctlTypeShift) | ioctlNrSetClock
	wrongSize := uint32(ioctlDirWrite<<ioctlDirShift) | uint32(8<<ioctlSizeShift) | uint32('E'<<ioctlTypeShift) | ioctlNrSetClock
	for _, tc := range []struct {
		name string
		cmd  uint32
	}{
		{"wrong ioctl type", wrongType},
		{"wrong ioctl size", wrongSize},
	} {
		if _, err := f.a.ioctl(fd, tc.cmd, unmapped); !linuxerr.Equals(linuxerr.EINVAL, err) {
			t.Errorf("%s: ioctl(%#x, unmapped) = %v, want EINVAL", tc.name, tc.cmd, err)
		}
	}
}
