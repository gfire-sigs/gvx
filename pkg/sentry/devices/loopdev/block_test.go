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

package loopdev

import (
	"bytes"
	"fmt"
	"testing"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
	"z.gfire.dev/gvx/pkg/usermem"
)

// lpSetStatus runs LOOP_SET_STATUS64 on blk with info. It returns the error of the call.
func lpSetStatus(t *testing.T, w *lpWorker, blk *vfs.FileDescription, info Info) error {
	t.Helper()
	b := info.Bytes()
	w.put(t, w.scratch+1024, b[:])
	_, err := w.ioctl(blk, LOOP_SET_STATUS64, w.scratch+1024)
	return err
}

// TestLoopConfigureRead reads a window of a backing file through a loop device.
func TestLoopConfigureRead(t *testing.T) {
	f := newLpFixture(t)
	lpRegister(t, f)
	w := f.a
	data := lpPattern()
	bfd := lpInstall(t, w, lpFile(t, f, "/window", data))
	blk := lpBlock(t, f, w, 0)
	lpWant(t, "CONFIGURE", lpConfigure(t, w, blk, bfd, 0, Info{Offset: 512, SizeLimit: 1024}), nil)

	got, err := lpPRead(w, blk, 0, 4096)
	lpWant(t, "read at 0", err, nil)
	if !bytes.Equal(got, data[512:1536]) {
		t.Fatalf("read %d bytes that differ from the window", len(got))
	}
	// A read at or past the end gives zero bytes and no error.
	for _, off := range []int64{1024, 3000} {
		got, err := lpPRead(w, blk, off, 64)
		lpWant(t, fmt.Sprintf("read at %d", off), err, nil)
		if len(got) != 0 {
			t.Fatalf("read at %d returned %d bytes", off, len(got))
		}
	}
}

// TestLoopBlockFileOffset verifies the seek, the read, the sync, and the mapping of a loop device file.
func TestLoopBlockFileOffset(t *testing.T) {
	f := newLpFixture(t)
	lpRegister(t, f)
	w := f.a
	data := lpPattern()
	bfd := lpInstall(t, w, lpFile(t, f, "/offset", data))
	blk := lpBlock(t, f, w, 0)
	lpWant(t, "CONFIGURE", lpConfigure(t, w, blk, bfd, 0, Info{}), nil)

	pos, err := lpSeek(w, blk, 0, linux.SEEK_END)
	lpWant(t, "SEEK_END 0", err, nil)
	if pos != 4096 {
		t.Fatalf("SEEK_END 0 = %d, want 4096", pos)
	}
	pos, err = lpSeek(w, blk, -10, linux.SEEK_END)
	lpWant(t, "SEEK_END -10", err, nil)
	if pos != 4086 {
		t.Fatalf("SEEK_END -10 = %d, want 4086", pos)
	}
	_, err = lpSeek(w, blk, -1, linux.SEEK_SET)
	lpWant(t, "SEEK_SET -1", err, linuxerr.EINVAL)
	pos, err = lpSeek(w, blk, 100, linux.SEEK_SET)
	lpWant(t, "SEEK_SET 100", err, nil)
	if pos != 100 {
		t.Fatalf("SEEK_SET 100 = %d", pos)
	}
	got, err := lpRead(w, blk, 8)
	lpWant(t, "Read after seek", err, nil)
	if !bytes.Equal(got, data[100:108]) {
		t.Fatalf("Read after SEEK_SET 100 returned the wrong bytes")
	}
	pos, err = lpSeek(w, blk, 0, linux.SEEK_CUR)
	lpWant(t, "SEEK_CUR 0", err, nil)
	if pos != 108 {
		t.Fatalf("SEEK_CUR 0 = %d, want 108", pos)
	}

	w.run(func(task *kernel.Task) {
		err = blk.Sync(task)
	})
	lpWant(t, "Sync", err, nil)

	_, err = w.mmap(blk, 4096, hostarch.ReadWrite, true)
	lpWant(t, "mmap of a loop device", err, linuxerr.ENODEV)
}

// TestLoopWriteThrough writes through a loop device into its backing file.
func TestLoopWriteThrough(t *testing.T) {
	f := newLpFixture(t)
	lpRegister(t, f)
	w := f.a
	back := lpFile(t, f, "/write", make([]byte, 4096))
	bfd := lpInstall(t, w, back)
	blk := lpBlock(t, f, w, 0)
	lpWant(t, "CONFIGURE", lpConfigure(t, w, blk, bfd, 0, Info{}), nil)

	n, err := lpPWrite(w, blk, 16, []byte("hello"))
	lpWant(t, "write at 16", err, nil)
	if n != 5 {
		t.Fatalf("wrote %d bytes, want 5", n)
	}
	buf := make([]byte, 5)
	if _, err := back.PRead(f.sctx, usermem.BytesIOSequence(buf), 16, vfs.ReadOptions{}); err != nil {
		t.Fatalf("PRead of the backing: %v", err)
	}
	if string(buf) != "hello" {
		t.Fatalf("backing holds %q, want hello", buf)
	}

	// A write across the end is cut at the capacity.
	n, err = lpPWrite(w, blk, 4090, []byte("0123456789"))
	lpWant(t, "write across the end", err, nil)
	if n != 6 {
		t.Fatalf("write across the end wrote %d bytes, want 6", n)
	}
	// A write at the end gives ENOSPC.
	_, err = lpPWrite(w, blk, 4096, []byte("x"))
	lpWant(t, "write at the end", err, linuxerr.ENOSPC)
}

// TestLoopReadOnlyBacking verifies a backing file that is open for reading only.
func TestLoopReadOnlyBacking(t *testing.T) {
	f := newLpFixture(t)
	lpRegister(t, f)
	w := f.a
	data := lpPattern()
	lpFile(t, f, "/ro", data)
	bfd := lpInstall(t, w, lpOpenPath(t, f, "/ro", linux.O_RDONLY))
	blk := lpBlock(t, f, w, 0)
	lpWant(t, "CONFIGURE", lpConfigure(t, w, blk, bfd, 0, Info{}), nil)

	_, err := lpPWrite(w, blk, 0, []byte("x"))
	lpWant(t, "write to a read-only backing", err, linuxerr.EPERM)
	got, err := lpPRead(w, blk, 0, 4096)
	lpWant(t, "read of a read-only backing", err, nil)
	if !bytes.Equal(got, data) {
		t.Fatalf("read of a read-only backing returned the wrong bytes")
	}
	ro, err := lpGetU(t, w, blk, BLKROGET)
	lpWant(t, "BLKROGET", err, nil)
	if ro != 1 {
		t.Fatalf("BLKROGET = %d, want 1", ro)
	}
	lpWant(t, "BLKROSET 0 on a read-only backing", lpSetReadOnly(t, w, blk, 0), linuxerr.EACCES)
}

// TestLoopBindingRows verifies the binding ioctls in the order of the table.
func TestLoopBindingRows(t *testing.T) {
	f := newLpFixture(t)
	lpRegister(t, f)
	w := f.a
	blk := lpBlock(t, f, w, 0)
	bfd := lpInstall(t, w, lpFile(t, f, "/rows", lpPattern()))
	dfd := lpInstall(t, w, lpOpenPath(t, f, "/", linux.O_RDONLY|linux.O_DIRECTORY))

	// An unbound device gives ENXIO for each call that needs a backing.
	for _, c := range []struct {
		name string
		cmd  uint32
		arg  hostarch.Addr
	}{
		{"CLR_FD", LOOP_CLR_FD, 0},
		{"GET_STATUS64", LOOP_GET_STATUS64, w.scratch},
		{"SET_STATUS64", LOOP_SET_STATUS64, w.scratch},
		{"SET_CAPACITY", LOOP_SET_CAPACITY, 0},
		{"SET_DIRECT_IO", LOOP_SET_DIRECT_IO, 0},
		{"SET_BLOCK_SIZE", LOOP_SET_BLOCK_SIZE, 1024},
	} {
		_, err := w.ioctl(blk, c.cmd, c.arg)
		lpWant(t, "unbound "+c.name, err, linuxerr.ENXIO)
	}

	lpWant(t, "SET_FD -1", lpSetFD(w, blk, -1), linuxerr.EBADF)
	lpWant(t, "CONFIGURE -1", lpConfigure(t, w, blk, -1, 0, Info{}), linuxerr.EBADF)
	lpWant(t, "SET_FD directory", lpSetFD(w, blk, dfd), linuxerr.EINVAL)
	lpWant(t, "CONFIGURE directory", lpConfigure(t, w, blk, dfd, 0, Info{}), linuxerr.EINVAL)
	lpWant(t, "CONFIGURE block size 300", lpConfigure(t, w, blk, bfd, 300, Info{}), linuxerr.EINVAL)
	lpWant(t, "CONFIGURE unknown flag", lpConfigure(t, w, blk, bfd, 0, Info{Flags: 0x100}), linuxerr.EINVAL)

	lpWant(t, "SET_FD", lpSetFD(w, blk, bfd), nil)
	lpWant(t, "SET_FD on a bound device", lpSetFD(w, blk, bfd), linuxerr.EBUSY)
	lpWant(t, "CONFIGURE on a bound device", lpConfigure(t, w, blk, bfd, 0, Info{}), linuxerr.EBUSY)

	for _, c := range []struct {
		name string
		cmd  uint32
		arg  hostarch.Addr
	}{
		{"SET_DIRECT_IO 1", LOOP_SET_DIRECT_IO, 1},
		{"SET_DIRECT_IO 0", LOOP_SET_DIRECT_IO, 0},
		{"SET_CAPACITY", LOOP_SET_CAPACITY, 0},
		{"SET_BLOCK_SIZE 1024", LOOP_SET_BLOCK_SIZE, 1024},
		{"SET_BLOCK_SIZE 4096", LOOP_SET_BLOCK_SIZE, 4096},
	} {
		_, err := w.ioctl(blk, c.cmd, c.arg)
		lpWant(t, "bound "+c.name, err, nil)
	}
	_, err := w.ioctl(blk, LOOP_SET_BLOCK_SIZE, 0)
	lpWant(t, "SET_BLOCK_SIZE 0", err, linuxerr.EINVAL)
	_, err = w.ioctl(blk, LOOP_SET_BLOCK_SIZE, 300)
	lpWant(t, "SET_BLOCK_SIZE 300", err, linuxerr.EINVAL)
	_, err = w.ioctl(blk, LOOP_SET_BLOCK_SIZE, lpVal(1<<32|512))
	lpWant(t, "SET_BLOCK_SIZE above 32 bits", err, linuxerr.EINVAL)
	bs, err := lpGetU(t, w, blk, BLKSSZGET)
	lpWant(t, "BLKSSZGET", err, nil)
	if bs != 4096 {
		t.Fatalf("BLKSSZGET = %d, want 4096", bs)
	}

	_, err = w.ioctl(blk, LOOP_CLR_FD, 0)
	lpWant(t, "CLR_FD", err, nil)
	_, err = w.ioctl(blk, LOOP_CLR_FD, 0)
	lpWant(t, "CLR_FD unbound", err, linuxerr.ENXIO)

	_, err = w.ioctl(blk, 0x1234, 0)
	lpWant(t, "unknown block ioctl", err, linuxerr.ENOTTY)
}

// TestLoopStatusRows verifies LOOP_GET_STATUS64 and LOOP_SET_STATUS64.
func TestLoopStatusRows(t *testing.T) {
	f := newLpFixture(t)
	lpRegister(t, f)
	w := f.a
	data := lpPattern()
	back := lpFile(t, f, "/status", data)
	bfd := lpInstall(t, w, back)
	blk := lpBlock(t, f, w, 0)
	info := Info{Offset: 512, SizeLimit: 1024}
	copy(info.FileName[:], "status")
	lpWant(t, "CONFIGURE", lpConfigure(t, w, blk, bfd, 0, info), nil)

	out := w.scratch + 1024
	_, err := w.ioctl(blk, LOOP_GET_STATUS64, out)
	lpWant(t, "GET_STATUS64", err, nil)
	got, err := ParseInfo(w.get(t, out, InfoSize))
	lpWant(t, "ParseInfo of GET_STATUS64", err, nil)
	stat, err := back.Stat(f.sctx, vfs.StatOptions{Mask: linux.STATX_BASIC_STATS})
	lpWant(t, "Stat of the backing", err, nil)
	if got.Offset != 512 || got.SizeLimit != 1024 || got.Number != 0 || got.Inode != stat.Ino {
		t.Fatalf("GET_STATUS64 = %+v, backing inode %d", got, stat.Ino)
	}
	if string(got.FileName[:6]) != "status" || got.FileName[6] != 0 {
		t.Fatalf("GET_STATUS64 file name = %q", got.FileName[:])
	}

	lpWant(t, "SET_STATUS64", lpSetStatus(t, w, blk, Info{Flags: LO_FLAGS_AUTOCLEAR}), nil)
	_, err = w.ioctl(blk, LOOP_GET_STATUS64, out)
	lpWant(t, "GET_STATUS64 after SET_STATUS64", err, nil)
	got, err = ParseInfo(w.get(t, out, InfoSize))
	lpWant(t, "ParseInfo after SET_STATUS64", err, nil)
	if got.Offset != 0 || got.SizeLimit != 0 || got.Flags&LO_FLAGS_AUTOCLEAR == 0 {
		t.Fatalf("GET_STATUS64 after SET_STATUS64 = %+v", got)
	}
	whole, err := lpPRead(w, blk, 0, 8192)
	lpWant(t, "read of the whole file", err, nil)
	if !bytes.Equal(whole, data) {
		t.Fatalf("read after SET_STATUS64 returned %d bytes that differ", len(whole))
	}

	bad := Info{}.Bytes()
	bad[44] = 1
	w.put(t, w.scratch+1024, bad[:])
	_, err = w.ioctl(blk, LOOP_SET_STATUS64, w.scratch+1024)
	lpWant(t, "SET_STATUS64 with an encryption type", err, linuxerr.EINVAL)
}

// TestLoopGeometryRows verifies the block ioctls that report or set the geometry.
func TestLoopGeometryRows(t *testing.T) {
	f := newLpFixture(t)
	lpRegister(t, f)
	w := f.a
	bfd := lpInstall(t, w, lpFile(t, f, "/geo", lpPattern()))
	blk := lpBlock(t, f, w, 0)
	lpWant(t, "CONFIGURE", lpConfigure(t, w, blk, bfd, 0, Info{}), nil)

	for _, c := range []struct {
		name string
		cmd  uint32
		want uint64
	}{
		{"BLKGETSIZE", BLKGETSIZE, 8},
		{"BLKGETSIZE64", BLKGETSIZE64, 4096},
		{"BLKSSZGET", BLKSSZGET, 512},
		{"BLKPBSZGET", BLKPBSZGET, 512},
		{"BLKROGET", BLKROGET, 0},
	} {
		v, err := lpGetU(t, w, blk, c.cmd)
		lpWant(t, c.name, err, nil)
		if v != c.want {
			t.Fatalf("%s = %d, want %d", c.name, v, c.want)
		}
	}

	lpWant(t, "BLKROSET 1", lpSetReadOnly(t, w, blk, 1), nil)
	if v, err := lpGetU(t, w, blk, BLKROGET); err != nil || v != 1 {
		t.Fatalf("BLKROGET after BLKROSET 1 = %d, %v", v, err)
	}
	lpWant(t, "BLKROSET 0", lpSetReadOnly(t, w, blk, 0), nil)
	if v, err := lpGetU(t, w, blk, BLKROGET); err != nil || v != 0 {
		t.Fatalf("BLKROGET after BLKROSET 0 = %d, %v", v, err)
	}

	_, err := w.ioctl(blk, LOOP_SET_BLOCK_SIZE, lpVal(4096))
	lpWant(t, "LOOP_SET_BLOCK_SIZE 4096", err, nil)
	for _, cmd := range []uint32{BLKSSZGET, BLKPBSZGET} {
		if v, err := lpGetU(t, w, blk, cmd); err != nil || v != 4096 {
			t.Fatalf("ioctl %#x after a 4096 block size = %d, %v", cmd, v, err)
		}
	}

	_, err = w.ioctl(blk, BLKRASET, lpVal(256))
	lpWant(t, "BLKRASET", err, nil)
	ra, err := lpGetU(t, w, blk, BLKRAGET)
	lpWant(t, "BLKRAGET", err, nil)
	if ra != 256 {
		t.Fatalf("BLKRAGET = %d, want 256", ra)
	}
	_, err = w.ioctl(blk, BLKFLSBUF, 0)
	lpWant(t, "BLKFLSBUF", err, nil)

	lpWant(t, "SET_STATUS64 with a 1024 byte limit", lpSetStatus(t, w, blk, Info{SizeLimit: 1024}), nil)
	if v, err := lpGetU(t, w, blk, BLKGETSIZE); err != nil || v != 2 {
		t.Fatalf("BLKGETSIZE of a 1024 byte limit = %d, %v, want 2 sectors", v, err)
	}

	_, err = w.ioctl(blk, 0x1234, 0)
	lpWant(t, "unknown block ioctl", err, linuxerr.ENOTTY)
}

// TestLoopUserNeedsCapability verifies the capability of the ioctls that change the read-ahead,
// the read-only state, and the buffer.
func TestLoopUserNeedsCapability(t *testing.T) {
	f := newLpFixture(t)
	reg := lpRegister(t, f)
	w := f.a
	bfd := lpInstall(t, w, lpFile(t, f, "/cap", lpPattern()))
	blk := lpBlock(t, f, w, 0)
	lpWant(t, "CONFIGURE", lpConfigure(t, w, blk, bfd, 0, Info{}), nil)
	u := f.newUserWorker(t, 1000)

	_, err := u.ioctl(blk, BLKRASET, lpVal(256))
	lpWant(t, "BLKRASET without CAP_SYS_ADMIN", err, linuxerr.EACCES)
	_, err = u.ioctl(blk, BLKFLSBUF, 0)
	lpWant(t, "BLKFLSBUF without CAP_SYS_ADMIN", err, linuxerr.EACCES)
	lpWant(t, "BLKROSET without CAP_SYS_ADMIN", lpSetReadOnly(t, u, blk, 1), linuxerr.EACCES)
	if reg.Device(0).ReadOnly() {
		t.Fatalf("a BLKROSET without CAP_SYS_ADMIN set the read-only state")
	}
	size, err := lpGetU(t, u, blk, BLKGETSIZE64)
	lpWant(t, "BLKGETSIZE64 without CAP_SYS_ADMIN", err, nil)
	if size != 4096 {
		t.Fatalf("BLKGETSIZE64 = %d, want 4096", size)
	}
}

// TestLoopLoopOnLoop reads and writes a loop device whose backing is another loop device.
func TestLoopLoopOnLoop(t *testing.T) {
	f := newLpFixture(t)
	lpRegister(t, f)
	w := f.a
	data := lpPattern()
	back := lpFile(t, f, "/lol", data)
	bfd := lpInstall(t, w, back)
	blk0 := lpBlock(t, f, w, 0)
	blk1 := lpBlock(t, f, w, 1)
	lpWant(t, "CONFIGURE 0", lpConfigure(t, w, blk0, bfd, 0, Info{}), nil)
	blk0fd := lpInstall(t, w, blk0)
	lpWant(t, "CONFIGURE 1 on 0", lpConfigure(t, w, blk1, blk0fd, 0, Info{Offset: 512}), nil)

	if v, err := lpGetU(t, w, blk1, BLKGETSIZE64); err != nil || v != 3584 {
		t.Fatalf("BLKGETSIZE64 of loop1 = %d, %v, want 3584", v, err)
	}
	got, err := lpPRead(w, blk1, 0, 4096)
	lpWant(t, "read of loop1", err, nil)
	if !bytes.Equal(got, data[512:]) {
		t.Fatalf("loop1 read %d bytes that differ from loop0", len(got))
	}

	n, err := lpPWrite(w, blk1, 0, []byte("Z"))
	lpWant(t, "write to loop1", err, nil)
	if n != 1 {
		t.Fatalf("write to loop1 wrote %d bytes", n)
	}
	buf := make([]byte, 1)
	if _, err := back.PRead(f.sctx, usermem.BytesIOSequence(buf), 512, vfs.ReadOptions{}); err != nil {
		t.Fatalf("PRead of the backing: %v", err)
	}
	if buf[0] != 'Z' {
		t.Fatalf("backing byte at 512 = %q, want Z", buf[0])
	}
}

// TestLoopCycle verifies that a chain of loop devices never leads back to its first device.
func TestLoopCycle(t *testing.T) {
	f := newLpFixture(t)
	reg := lpRegister(t, f)
	w := f.a
	bfd := lpInstall(t, w, lpFile(t, f, "/cycle", lpPattern()))
	blk0 := lpBlock(t, f, w, 0)
	blk1 := lpBlock(t, f, w, 1)
	blk2 := lpBlock(t, f, w, 2)
	lpWant(t, "CONFIGURE 0", lpConfigure(t, w, blk0, bfd, 0, Info{}), nil)
	blk0fd := lpInstall(t, w, blk0)
	blk1fd := lpInstall(t, w, blk1)
	lpWant(t, "CONFIGURE 1 on 0", lpConfigure(t, w, blk1, blk0fd, 0, Info{}), nil)

	// Loop 0 holds the file. Binding it to loop 1 would close a cycle, so unbind loop 0 first.
	_, err := w.ioctl(blk0, LOOP_CLR_FD, 0)
	lpWant(t, "CLR_FD 0", err, nil)
	lpWant(t, "CONFIGURE 0 on 1", lpConfigure(t, w, blk0, blk1fd, 0, Info{}), linuxerr.EINVAL)
	lpWant(t, "SET_FD 0 on itself", lpSetFD(w, blk0, blk0fd), linuxerr.EINVAL)
	if reg.Device(0).Bound() {
		t.Fatalf("device 0 is bound after a rejected bind")
	}
	if !reg.Device(1).Bound() {
		t.Fatalf("device 1 is unbound after a rejected bind of device 0")
	}

	// Loop 2 on loop 1 on loop 0 is a chain. Binding loop 0 to loop 2 closes a longer cycle.
	lpWant(t, "CONFIGURE 2 on 1", lpConfigure(t, w, blk2, blk1fd, 0, Info{}), nil)
	blk2fd := lpInstall(t, w, blk2)
	lpWant(t, "CONFIGURE 0 on 2", lpConfigure(t, w, blk0, blk2fd, 0, Info{}), linuxerr.EINVAL)
	if reg.Device(0).Bound() {
		t.Fatalf("device 0 is bound after a rejected three device cycle")
	}
}

// TestLoopClrFdAutoclear verifies that the last close unbinds a device that has autoclear.
func TestLoopClrFdAutoclear(t *testing.T) {
	f := newLpFixture(t)
	reg := lpRegister(t, f)
	w := f.a
	bfd := lpInstall(t, w, lpFile(t, f, "/auto", lpPattern()))
	first := lpBlock(t, f, w, 0)
	second := lpBlock(t, f, w, 0)
	lpWant(t, "CONFIGURE", lpConfigure(t, w, first, bfd, 0, Info{}), nil)

	// Clearing with another opener only sets autoclear.
	_, err := w.ioctl(first, LOOP_CLR_FD, 0)
	lpWant(t, "CLR_FD with two openers", err, nil)
	st, err := reg.Device(0).Status(f.sctx)
	lpWant(t, "Status", err, nil)
	if st.Flags&LO_FLAGS_AUTOCLEAR == 0 {
		t.Fatalf("CLR_FD with two openers did not set autoclear")
	}
	f.release(first)
	if !reg.Device(0).Bound() {
		t.Fatalf("device 0 is unbound while the second opener is open")
	}
	// The last close unbinds the device.
	f.release(second)
	if reg.Device(0).Bound() {
		t.Fatalf("device 0 is bound after the last close")
	}

	// With one opener, LOOP_CLR_FD unbinds the device at once.
	third := lpBlock(t, f, w, 0)
	lpWant(t, "CONFIGURE again", lpConfigure(t, w, third, bfd, 0, Info{}), nil)
	_, err = w.ioctl(third, LOOP_CLR_FD, 0)
	lpWant(t, "CLR_FD with one opener", err, nil)
	if reg.Device(0).Bound() {
		t.Fatalf("device 0 is bound after CLR_FD with one opener")
	}
}

// TestLoopBackingReference verifies that each bind keeps one reference of its file, and that a failed bind drops it.
func TestLoopBackingReference(t *testing.T) {
	f := newLpFixture(t)
	lpRegister(t, f)
	w := f.a
	a := lpFile(t, f, "/refa", lpPattern())
	b := lpFile(t, f, "/refb", lpPattern())
	aFD := lpInstall(t, w, a)
	bFD := lpInstall(t, w, b)
	blk := lpBlock(t, f, w, 0)
	baseA := a.ReadRefs()
	baseB := b.ReadRefs()

	lpWant(t, "SET_FD a", lpSetFD(w, blk, aFD), nil)
	if got := a.ReadRefs(); got != baseA+1 {
		t.Fatalf("references of a after a bind = %d, want %d", got, baseA+1)
	}
	lpWant(t, "SET_FD b on a bound device", lpSetFD(w, blk, bFD), linuxerr.EBUSY)
	if got := b.ReadRefs(); got != baseB {
		t.Fatalf("references of b after a failed SET_FD = %d, want %d", got, baseB)
	}
	lpWant(t, "CONFIGURE b on a bound device", lpConfigure(t, w, blk, bFD, 0, Info{}), linuxerr.EBUSY)
	if got := b.ReadRefs(); got != baseB {
		t.Fatalf("references of b after a failed CONFIGURE = %d, want %d", got, baseB)
	}

	_, err := w.ioctl(blk, LOOP_CLR_FD, 0)
	lpWant(t, "CLR_FD", err, nil)
	if got := a.ReadRefs(); got != baseA {
		t.Fatalf("references of a after CLR_FD = %d, want %d", got, baseA)
	}
}
