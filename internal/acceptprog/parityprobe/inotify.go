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

//go:build linux

package main

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"
)

// inotifyRawRead invokes SYS_READ directly so a nil slice passes a NULL user
// buffer address rather than syscall.Read's non-nil zero-byte placeholder.
func inotifyRawRead(fd int, buf []byte, onEnter *atomic.Bool) (int, error) {
	var ptr unsafe.Pointer
	if len(buf) > 0 {
		ptr = unsafe.Pointer(&buf[0])
	}
	for {
		if onEnter != nil {
			onEnter.Store(true)
		}
		n, _, errno := syscall.Syscall(syscall.SYS_READ, uintptr(fd), uintptr(ptr), uintptr(len(buf)))
		runtime.KeepAlive(buf)
		if errno == syscall.EINTR {
			continue
		}
		if errno != 0 {
			return -1, errno
		}
		return int(n), nil
	}
}

func assertInotifyEvent(raw []byte, wantWD int, wantMask uint32, wantName string) error {
	if len(raw) < 16 {
		return fmt.Errorf("short inotify event: %d bytes", len(raw))
	}
	gotWD := int(int32(binary.LittleEndian.Uint32(raw[0:4])))
	gotMask := binary.LittleEndian.Uint32(raw[4:8])
	gotCookie := binary.LittleEndian.Uint32(raw[8:12])
	nameLen := int(binary.LittleEndian.Uint32(raw[12:16]))
	if 16+nameLen != len(raw) {
		return fmt.Errorf("inotify event length %d != 16 + nameLen %d", len(raw), nameLen)
	}
	gotName := string(bytes.TrimRight(raw[16:16+nameLen], "\x00"))
	if gotWD != wantWD || gotMask != wantMask || gotCookie != 0 || gotName != wantName {
		return fmt.Errorf("event = (wd=%d, mask=%#x, cookie=%d, name=%q), want (wd=%d, mask=%#x, cookie=0, name=%q)",
			gotWD, gotMask, gotCookie, gotName, wantWD, wantMask, wantName)
	}
	return nil
}

// waitInotifyReaderSleeping waits until reader TID stays in interruptible sleep
// across a scheduler yield without returning on done.
func waitInotifyReaderSleeping(tid int, entered *atomic.Bool, done <-chan error, deadline time.Time) error {
	statusFD, err := syscall.Open(fmt.Sprintf("/proc/self/task/%d/status", tid), syscall.O_RDONLY|syscall.O_CLOEXEC, 0)
	if err != nil {
		return fmt.Errorf("open task %d status: %w", tid, err)
	}
	defer syscall.Close(statusFD)

	var buf [4096]byte
	sleepingReads := 0
	for time.Now().Before(deadline) {
		select {
		case err := <-done:
			return fmt.Errorf("blocking read returned before event: %w", err)
		default:
		}
		if entered.Load() {
			n, pErr := syscall.Pread(statusFD, buf[:], 0)
			if pErr == nil && bytes.Contains(buf[:n], []byte("State:\tS")) {
				sleepingReads++
				if sleepingReads >= 2 {
					select {
					case err := <-done:
						return fmt.Errorf("blocking read returned before event: %w", err)
					default:
					}
					return nil
				}
				time.Sleep(10 * time.Millisecond)
				continue
			}
			sleepingReads = 0
		}
		time.Sleep(2 * time.Millisecond)
	}
	return fmt.Errorf("reader thread %d did not enter interruptible sleep", tid)
}

func checkInotifyBlockingSmallRead(dir, triggerName string, bufLen int) error {
	blkFD, err := syscall.InotifyInit1(syscall.IN_CLOEXEC)
	if err != nil {
		return fmt.Errorf("inotify_init1(blocking): %w", err)
	}

	wd, err := syscall.InotifyAddWatch(blkFD, dir, syscall.IN_CREATE)
	if err != nil {
		syscall.Close(blkFD)
		return fmt.Errorf("inotify_add_watch(%s): %w", dir, err)
	}

	var (
		entered       atomic.Bool
		created       atomic.Bool
		releaseOnce   sync.Once
		tidCh         = make(chan int, 1)
		done          = make(chan error, 1)
		releaseThread = make(chan struct{})
		readerExited  = make(chan struct{})
	)
	stopThread := func() {
		releaseOnce.Do(func() { close(releaseThread) })
	}
	defer func() {
		stopThread()
		select {
		case <-readerExited:
			syscall.Close(blkFD)
			return
		default:
		}
		// Queue a 16-byte IN_IGNORED event to wake a stuck short reader before
		// closing blkFD; skip Close if the reader still fails to exit so the
		// raw FD number is never reused while a leaked goroutine holds it.
		_, _ = syscall.InotifyRmWatch(blkFD, uint32(wd))
		select {
		case <-readerExited:
			syscall.Close(blkFD)
		case <-time.After(2 * time.Second):
		}
	}()

	go func() {
		defer close(readerExited)
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()
		tidCh <- syscall.Gettid()
		var buf []byte
		if bufLen > 0 {
			buf = make([]byte, bufLen)
		}
		n, rErr := inotifyRawRead(blkFD, buf, &entered)
		switch {
		case !created.Load():
			done <- fmt.Errorf("blocking read(len=%d) returned (%d, %v) before file creation", bufLen, n, rErr)
		case !errors.Is(rErr, syscall.EINVAL):
			done <- fmt.Errorf("blocking read(len=%d) after event = (%d, %v), want EINVAL", bufLen, n, rErr)
		default:
			done <- nil
		}
		<-releaseThread
	}()

	tid := <-tidCh
	if err := waitInotifyReaderSleeping(tid, &entered, done, time.Now().Add(15*time.Second)); err != nil {
		return err
	}

	created.Store(true)
	if err := os.WriteFile(filepath.Join(dir, triggerName), []byte("y"), 0o644); err != nil {
		return fmt.Errorf("write %s: %w", triggerName, err)
	}

	select {
	case err := <-done:
		if err != nil {
			return err
		}
	case <-time.After(15 * time.Second):
		return fmt.Errorf("blocking read(len=%d) timed out after event", bufLen)
	}
	stopThread()
	<-readerExited

	// Switch to non-blocking so an event-loss regression fails fast with EAGAIN
	// instead of blocking the follow-up read until the suite timeout.
	if err := syscall.SetNonblock(blkFD, true); err != nil {
		return fmt.Errorf("set nonblock on blkFD: %w", err)
	}
	var evBuf [128]byte
	n, err := inotifyRawRead(blkFD, evBuf[:], nil)
	if err != nil {
		return fmt.Errorf("follow-up read after blocking EINVAL(len=%d): %w", bufLen, err)
	}
	return assertInotifyEvent(evBuf[:n], wd, syscall.IN_CREATE, triggerName)
}

// checkInotifySmallRead verifies small inotify reads (0 and 4 bytes).
// An empty queue must return EAGAIN or block; a queued event returns EINVAL
// without consuming the event.
func checkInotifySmallRead() error {
	base, err := os.MkdirTemp("", "parityprobe-ino-*")
	if err != nil {
		return fmt.Errorf("mkdirtemp: %w", err)
	}
	defer os.RemoveAll(base)

	nbDir := filepath.Join(base, "nb")
	if err := os.Mkdir(nbDir, 0o755); err != nil {
		return fmt.Errorf("mkdir %s: %w", nbDir, err)
	}
	nbFD, err := syscall.InotifyInit1(syscall.IN_NONBLOCK | syscall.IN_CLOEXEC)
	if err != nil {
		return fmt.Errorf("inotify_init1(IN_NONBLOCK): %w", err)
	}
	defer syscall.Close(nbFD)

	wd, err := syscall.InotifyAddWatch(nbFD, nbDir, syscall.IN_CREATE)
	if err != nil {
		return fmt.Errorf("inotify_add_watch(%s): %w", nbDir, err)
	}

	var tiny [4]byte
	for _, buf := range [][]byte{nil, tiny[:]} {
		if _, err := inotifyRawRead(nbFD, buf, nil); !errors.Is(err, syscall.EAGAIN) {
			return fmt.Errorf("empty nonblock read(len=%d) = %v, want EAGAIN", len(buf), err)
		}
	}
	if err := os.WriteFile(filepath.Join(nbDir, "probe"), []byte("x"), 0o644); err != nil {
		return fmt.Errorf("write probe: %w", err)
	}
	for _, buf := range [][]byte{nil, tiny[:]} {
		if _, err := inotifyRawRead(nbFD, buf, nil); !errors.Is(err, syscall.EINVAL) {
			return fmt.Errorf("queued nonblock read(len=%d) = %v, want EINVAL", len(buf), err)
		}
	}
	var evBuf [128]byte
	n, err := inotifyRawRead(nbFD, evBuf[:], nil)
	if err != nil {
		return fmt.Errorf("full nonblock read: %w", err)
	}
	if err := assertInotifyEvent(evBuf[:n], wd, syscall.IN_CREATE, "probe"); err != nil {
		return err
	}

	for _, tc := range []struct {
		subdir string
		file   string
		bufLen int
	}{
		{"blk-0", "trig0", 0},
		{"blk-4", "trig4", 4},
	} {
		dir := filepath.Join(base, tc.subdir)
		if err := os.Mkdir(dir, 0o755); err != nil {
			return fmt.Errorf("mkdir %s: %w", dir, err)
		}
		if err := checkInotifyBlockingSmallRead(dir, tc.file, tc.bufLen); err != nil {
			return err
		}
	}
	return nil
}
