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

//go:build darwin

package host

import (
	"bytes"
	"io"
	"testing"
	"time"

	"github.com/creack/pty"
	"z.gfire.dev/gvx/internal/xsys/unix"
	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/fdnotifier"
	"z.gfire.dev/gvx/pkg/sentry/checkpoint"
	"z.gfire.dev/gvx/pkg/sentry/kernel/auth"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
	"z.gfire.dev/gvx/pkg/state"
	"z.gfire.dev/gvx/pkg/usermem"
	"z.gfire.dev/gvx/pkg/waiter"
)

func hostMountForImport(t *testing.T) (context.Context, *vfs.Mount) {
	t.Helper()
	ctx := auth.ContextWithCredentials(context.Background(), auth.NewRootCredentials(auth.NewRootUserNamespace()))
	var vfsObj vfs.VirtualFilesystem
	if err := vfsObj.Init(ctx); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { vfsObj.Release(ctx) })
	fs, err := NewFilesystem(&vfsObj)
	if err != nil {
		t.Fatal(err)
	}
	mnt := vfsObj.NewDisconnectedMount(fs, nil, &vfs.MountOptions{Internal: true})
	fs.DecRef(ctx)
	t.Cleanup(func() { mnt.DecRef(ctx) })
	return ctx, mnt
}

func importNotifiableFD(t *testing.T, ctx context.Context, mnt *vfs.Mount, fd *int, opts NewFDOptions) (*vfs.FileDescription, func()) {
	t.Helper()
	nativeFD := *fd
	file, err := NewFD(ctx, mnt, nativeFD, &opts)
	if err != nil {
		t.Fatal(err)
	}
	*fd = -1 // file now owns the native descriptor.
	closeFile := func() {
		if file != nil {
			file.DecRef(ctx)
			file = nil
			if fdnotifier.HasFD(int32(nativeFD)) {
				t.Errorf("fd %d remains registered after closing the import", nativeFD)
			}
		}
	}
	t.Cleanup(closeFile)
	flags, err := unix.FcntlInt(uintptr(nativeFD), unix.F_GETFL, 0)
	if err != nil || flags&unix.O_NONBLOCK == 0 || !file.Epollable() {
		t.Fatalf("imported fd %d: native flags %#x (%v), epollable %t, want nonblocking and epollable", nativeFD, flags, err, file.Epollable())
	}
	return file, closeFile
}

func newImportPipe(t *testing.T) *[2]int {
	t.Helper()
	var fds [2]int
	if err := unix.Pipe(fds[:]); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		for _, fd := range fds {
			if fd >= 0 {
				unix.Close(fd)
			}
		}
	})
	return &fds
}

func waitForImportEvent(t *testing.T, ch <-chan struct{}) {
	t.Helper()
	select {
	case <-ch:
	case <-time.After(3 * time.Second):
		t.Fatal("no event from imported descriptor")
	}
}

func TestDarwinImportedPipeReadWakeAndEOF(t *testing.T) {
	ctx, mnt := hostMountForImport(t)
	fds := newImportPipe(t)
	reader, _ := importNotifiableFD(t, ctx, mnt, &fds[0], NewFDOptions{})
	writer, closeWriter := importNotifiableFD(t, ctx, mnt, &fds[1], NewFDOptions{})
	if got := reader.StatusFlags(); got != linux.O_RDONLY {
		t.Fatalf("guest reader flags = %#x, want blocking O_RDONLY", got)
	}
	var b [1]byte
	if n, err := reader.Read(ctx, usermem.BytesIOSequence(b[:]), vfs.ReadOptions{}); n != 0 || err != linuxerr.ErrWouldBlock {
		t.Fatalf("read on empty pipe = %d, %v, want ErrWouldBlock for the blocking syscall to retry", n, err)
	}
	e, ch := waiter.NewChannelEntry(waiter.ReadableEvents | waiter.EventHUp)
	if err := reader.EventRegister(&e); err != nil {
		t.Fatal(err)
	}
	defer reader.EventUnregister(&e)
	if n, err := writer.Write(ctx, usermem.BytesIOSequence([]byte("x")), vfs.WriteOptions{}); n != 1 || err != nil {
		t.Fatalf("write = %d, %v", n, err)
	}
	waitForImportEvent(t, ch)
	if n, err := reader.Read(ctx, usermem.BytesIOSequence(b[:]), vfs.ReadOptions{}); n != 1 || err != nil || b[0] != 'x' {
		t.Fatalf("read after wake = %d, %v, %q", n, err, b)
	}
	closeWriter()
	waitForImportEvent(t, ch)
	if got := reader.Readiness(waiter.EventHUp); got&waiter.EventHUp == 0 {
		t.Fatalf("readiness after close = %#x, want HUP", got)
	}
	if n, err := reader.Read(ctx, usermem.BytesIOSequence(b[:]), vfs.ReadOptions{}); n != 0 || err != io.EOF {
		t.Fatalf("read after close = %d, %v, want EOF", n, err)
	}
}

func TestDarwinImportedPipeBufferedEpollAfterRestore(t *testing.T) {
	ctx, mnt := hostMountForImport(t)
	fds := newImportPipe(t)
	nativeReader := fds[0]
	key := MakeResourceID("test", 3)
	reader, _ := importNotifiableFD(t, ctx, mnt, &fds[0], NewFDOptions{
		Savable:    true,
		Restorable: true,
		RestoreKey: key,
	})
	epoll, err := mnt.Filesystem().VirtualFilesystem().NewEpollInstanceFD(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer epoll.DecRef(ctx)
	if err := epoll.Impl().(*vfs.EpollInstance).AddInterest(reader, 3, linux.EpollEvent{Events: linux.EPOLLIN | linux.EPOLLET}); err != nil {
		t.Fatal(err)
	}

	restoreFD, err := unix.Dup(nativeReader)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if restoreFD >= 0 {
			unix.Close(restoreFD)
		}
	}()
	loadCtx := context.WithValue(ctx, vfs.CtxRestoreFilesystemFDMap, map[checkpoint.ResourceID]int{key: restoreFD})
	var restored [2]*vfs.FileDescription
	func() {
		fdnotifier.Pause()
		defer fdnotifier.Resume()
		if n, err := unix.Write(fds[1], []byte("x")); n != 1 || err != nil {
			t.Fatalf("write before save = %d, %v", n, err)
		}
		original := [2]*vfs.FileDescription{reader, epoll}
		var checkpointBytes bytes.Buffer
		if _, err := state.Save(ctx, &checkpointBytes, &original); err != nil {
			t.Fatalf("save imported reader and epoll: %v", err)
		}
		if got := fdnotifier.NonBlockingPoll(int32(restoreFD), waiter.EventIn); got != 0 {
			t.Fatalf("native pipe must be empty before restore, got readiness %#x", got)
		}
		if _, err := state.Load(loadCtx, &checkpointBytes, &restored); err != nil {
			t.Fatalf("restore imported reader and epoll: %v", err)
		}
		restoreFD = -1
	}()

	restoredReader, restoredEpoll := restored[0], restored[1]
	restoredMount := restoredReader.Mount()
	defer restoredMount.Filesystem().VirtualFilesystem().Release(loadCtx)
	defer restoredMount.DecRef(loadCtx)
	defer restoredReader.DecRef(loadCtx)
	defer restoredEpoll.DecRef(loadCtx)

	if got := restoredEpoll.Readiness(waiter.EventIn); got&waiter.EventIn == 0 {
		t.Fatalf("restored epoll is not readable with buffered pipe data: %#x", got)
	}
	events := restoredEpoll.Impl().(*vfs.EpollInstance).ReadEvents(nil, 1)
	if len(events) != 1 || events[0].Events != linux.EPOLLIN {
		t.Fatalf("restored epoll reported %v, want EPOLLIN", events)
	}
	var b [1]byte
	if n, err := restoredReader.Read(loadCtx, usermem.BytesIOSequence(b[:]), vfs.ReadOptions{}); n != 1 || err != nil || b[0] != 'x' {
		t.Fatalf("restored pipe read = %d, %v, %q", n, err, b)
	}
	if got := restoredReader.Readiness(waiter.EventIn); got != 0 {
		t.Fatalf("drained restored pipe reports readiness %#x", got)
	}
}

func TestDarwinImportedPipeWriteWakeAfterDrain(t *testing.T) {
	ctx, mnt := hostMountForImport(t)
	fds := newImportPipe(t)
	reader, _ := importNotifiableFD(t, ctx, mnt, &fds[0], NewFDOptions{})
	writer, _ := importNotifiableFD(t, ctx, mnt, &fds[1], NewFDOptions{})
	if got := writer.StatusFlags(); got != linux.O_WRONLY {
		t.Fatalf("guest writer flags = %#x, want blocking O_WRONLY", got)
	}
	var b [4096]byte
	var filled int64
	for {
		n, err := writer.Write(ctx, usermem.BytesIOSequence(b[:]), vfs.WriteOptions{})
		filled += n
		if err == linuxerr.ErrWouldBlock {
			break
		}
		if err != nil || n == 0 || filled > 2<<20 {
			t.Fatalf("filling pipe: wrote %d, %v, total %d", n, err, filled)
		}
	}
	if got := writer.Readiness(waiter.EventOut); got&waiter.EventOut != 0 {
		t.Fatalf("full pipe reports writable: %#x", got)
	}
	e, ch := waiter.NewChannelEntry(waiter.WritableEvents)
	if err := writer.EventRegister(&e); err != nil {
		t.Fatal(err)
	}
	defer writer.EventUnregister(&e)
	for filled > 0 {
		n, err := reader.Read(ctx, usermem.BytesIOSequence(b[:]), vfs.ReadOptions{})
		if err != nil || n == 0 {
			t.Fatalf("draining pipe: read %d, %v, remaining %d", n, err, filled)
		}
		filled -= n
	}
	waitForImportEvent(t, ch)
	if n, err := writer.Write(ctx, usermem.BytesIOSequence(b[:1]), vfs.WriteOptions{}); n != 1 || err != nil {
		t.Fatalf("write after wake = %d, %v", n, err)
	}
}

func TestDarwinImportedPipePartialWrite(t *testing.T) {
	ctx, mnt := hostMountForImport(t)
	for _, tc := range []struct {
		name  string
		flags uint32
	}{
		{"blocking", linux.O_WRONLY},
		{"nonblocking", linux.O_WRONLY | linux.O_NONBLOCK},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fds := newImportPipe(t)
			reader, _ := importNotifiableFD(t, ctx, mnt, &fds[0], NewFDOptions{})
			writer, _ := importNotifiableFD(t, ctx, mnt, &fds[1], NewFDOptions{HaveFlags: true, Flags: tc.flags})
			data := make([]byte, 256<<10)
			for i := range data {
				data[i] = byte(i ^ (i >> 8) ^ (i >> 16))
			}
			src := usermem.BytesIOSequence(data)
			var total int64
			var registered bool
			entry, ch := waiter.NewChannelEntry(waiter.WritableEvents | waiter.EventHUp | waiter.EventErr)
			defer func() {
				if registered {
					writer.EventUnregister(&entry)
				}
			}()
			var buf [4096]byte
			for total < src.NumBytes() {
				left := src.DropFirst64(total)
				n, err := writer.Write(ctx, left, vfs.WriteOptions{})
				if n <= 0 || n > left.NumBytes() || (total == 0 && n == left.NumBytes()) {
					t.Fatalf("write at %d = %d, %v; initial write must be partial and retries must make progress", total, n, err)
				}
				block := tc.flags&linux.O_NONBLOCK == 0 && n < left.NumBytes()
				if block {
					if err != linuxerr.ErrWouldBlock {
						t.Fatalf("blocking short write returned %d, %v, want ErrWouldBlock to retry the suffix", n, err)
					}
					if !registered {
						if err := writer.EventRegister(&entry); err != nil {
							t.Fatal(err)
						}
						registered = true
						// The blocking syscall retries once after registering
						// to close the race with the first readiness change.
						if retry, err := writer.Write(ctx, left.DropFirst64(n), vfs.WriteOptions{}); retry != 0 || err != linuxerr.ErrWouldBlock {
							t.Fatalf("immediate retry on the full pipe = %d, %v, want ErrWouldBlock", retry, err)
						}
					}
				} else if err != nil {
					t.Fatalf("write returned %d, %v, want successful write", n, err)
				}

				// Consume exactly the bytes from this attempt and verify that
				// retries pass the unwritten suffix, as the syscall does.
				end := total + n
				for total < end {
					chunk := buf[:min(int64(len(buf)), end-total)]
					read, err := reader.Read(ctx, usermem.BytesIOSequence(chunk), vfs.ReadOptions{})
					if err != nil || read <= 0 || !bytes.Equal(chunk[:read], data[total:total+read]) {
						t.Fatalf("read at %d returned %d, %v or incorrect data", total, read, err)
					}
					total += read
				}
				if tc.flags&linux.O_NONBLOCK != 0 {
					return
				}
				if block {
					waitForImportEvent(t, ch)
				}
			}
		})
	}
}

func TestDarwinImportedPipeGuestNonblockingFlags(t *testing.T) {
	ctx, mnt := hostMountForImport(t)
	for _, tc := range []struct {
		name      string
		native    bool
		opts      NewFDOptions
		wantFlags uint32
	}{
		{name: "inherit native nonblock", native: true, wantFlags: linux.O_NONBLOCK},
		{name: "override native nonblock", native: true, opts: NewFDOptions{HaveFlags: true, Flags: linux.O_RDONLY}},
		{name: "explicit guest nonblock", opts: NewFDOptions{HaveFlags: true, Flags: linux.O_NONBLOCK}, wantFlags: linux.O_NONBLOCK},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fds := newImportPipe(t)
			if tc.native {
				if err := unix.SetNonblock(fds[0], true); err != nil {
					t.Fatal(err)
				}
			}
			reader, _ := importNotifiableFD(t, ctx, mnt, &fds[0], tc.opts)
			if got := reader.StatusFlags(); got != tc.wantFlags {
				t.Fatalf("guest flags = %#x, want %#x", got, tc.wantFlags)
			}
			var b [1]byte
			if n, err := reader.Read(ctx, usermem.BytesIOSequence(b[:]), vfs.ReadOptions{}); n != 0 || err != linuxerr.ErrWouldBlock {
				t.Fatalf("read on empty pipe = %d, %v, want ErrWouldBlock", n, err)
			}
		})
	}
}

func TestDarwinImportedNonpollableFDsStayBlocking(t *testing.T) {
	ctx, mnt := hostMountForImport(t)
	for _, tc := range []struct {
		name  string
		path  string
		flags int
		want  uint32
	}{
		{"regular file", t.TempDir() + "/file", unix.O_CREAT | unix.O_WRONLY | unix.O_APPEND | unix.O_SYNC, linux.O_WRONLY | linux.O_APPEND | linux.O_SYNC | linux.O_DSYNC},
		{"nonterminal device", "/dev/null", unix.O_RDONLY, linux.O_RDONLY},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fd, err := unix.Open(tc.path, tc.flags, 0600)
			if err != nil {
				t.Fatal(err)
			}
			file, err := NewFD(ctx, mnt, fd, &NewFDOptions{})
			if err != nil {
				unix.Close(fd)
				t.Fatal(err)
			}
			defer file.DecRef(ctx)
			flags, err := unix.FcntlInt(uintptr(fd), unix.F_GETFL, 0)
			if err != nil || flags&unix.O_NONBLOCK != 0 || fdnotifier.HasFD(int32(fd)) || file.Epollable() {
				t.Fatalf("unexpected notification support: flags %#x (%v), epollable %t", flags, err, file.Epollable())
			}
			if got := file.StatusFlags(); got != tc.want {
				t.Fatalf("guest flags = %#x, want %#x", got, tc.want)
			}
		})
	}
}

func TestDarwinImportedWriteOnlyPTYHangup(t *testing.T) {
	ctx, mnt := hostMountForImport(t)
	primary, replica, err := pty.Open()
	if err != nil {
		t.Fatal(err)
	}
	defer primary.Close()
	defer replica.Close()
	fd, err := unix.Open(replica.Name(), unix.O_WRONLY|unix.O_NOCTTY, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if fd >= 0 {
			unix.Close(fd)
		}
	}()
	if !IsTTY(fd) {
		t.Fatal("write-only PTY not recognized as a terminal")
	}
	terminal, _ := importNotifiableFD(t, ctx, mnt, &fd, NewFDOptions{IsTTY: true})
	const status = waiter.EventHUp | waiter.EventErr
	ch := make(chan waiter.EventMask, 1)
	entry := waiter.NewFunctionEntry(status, func(mask waiter.EventMask) {
		select {
		case ch <- mask:
		default:
		}
	})
	if err := terminal.EventRegister(&entry); err != nil {
		t.Fatal(err)
	}
	defer terminal.EventUnregister(&entry)
	if err := primary.Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case got := <-ch:
		if got != waiter.EventHUp {
			t.Fatalf("PTY close notified %#x, want only HUP", got)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("no hangup event on write-only PTY")
	}
	if got := terminal.Readiness(status); got != waiter.EventHUp {
		t.Fatalf("closed PTY readiness = %#x, want only HUP", got)
	}
}

func TestDarwinImportedPTYReadWake(t *testing.T) {
	ctx, mnt := hostMountForImport(t)
	primary, replica, err := pty.Open()
	if err != nil {
		t.Fatal(err)
	}
	defer primary.Close()
	defer replica.Close()
	fd, err := unix.Dup(int(replica.Fd()))
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if fd >= 0 {
			unix.Close(fd)
		}
	}()
	termios, err := unix.IoctlGetTermios(fd, unix.TIOCGETA)
	if err != nil {
		t.Fatal(err)
	}
	termios.Lflag &^= unix.ICANON | unix.ECHO
	termios.Cc[unix.VMIN] = 1
	termios.Cc[unix.VTIME] = 0
	if err := unix.IoctlSetTermios(fd, unix.TIOCSETA, termios); err != nil {
		t.Fatal(err)
	}
	terminal, _ := importNotifiableFD(t, ctx, mnt, &fd, NewFDOptions{IsTTY: true})
	var b [1]byte
	if n, err := terminal.Read(ctx, usermem.BytesIOSequence(b[:]), vfs.ReadOptions{}); n != 0 || err != linuxerr.ErrWouldBlock {
		t.Fatalf("read on idle PTY = %d, %v, want ErrWouldBlock", n, err)
	}
	e, ch := waiter.NewChannelEntry(waiter.EventIn)
	if err := terminal.EventRegister(&e); err != nil {
		t.Fatal(err)
	}
	defer terminal.EventUnregister(&e)
	if _, err := primary.Write([]byte("x")); err != nil {
		t.Fatal(err)
	}
	waitForImportEvent(t, ch)
	if n, err := terminal.Read(ctx, usermem.BytesIOSequence(b[:]), vfs.ReadOptions{}); n != 1 || err != nil || b[0] != 'x' {
		t.Fatalf("terminal read after wake = %d, %v, %q", n, err, b)
	}
}
