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

// Command uinputnodeprobe makes the device node of a new uinput device from its
// uevent, as the ueventd of Android does. Another thread uses the node at the
// same time. The probe needs the Android devices.
//
// The listener thread binds a uevent socket to group 1. It reads until EAGAIN,
// and then it waits with ppoll. For the add event of an event file, it sleeps
// 20 ms and makes the node /dev/eventN with mknod. Then it reads again.
//
// The main thread creates a uinput device. At once after the create call, it
// finds the name of the event file in sysfs. Then it changes the group of the
// node with chown, as the uinputd of Android does. The chown succeeds only when
// the node exists, so the create call must return after the listener made the
// node.
//
// The probe prints four lines: "<step> ok", or "<step> FAILED: <error>". It
// prints the times of the create call and of the node on standard error. It
// exits with 0 only when every step passes.
package main

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"runtime"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"

	"z.gfire.dev/gvx/internal/acceptprog/guestcpu"
)

// The ioctl numbers of /dev/uinput.
const (
	uiSetEvBit   = 0x40045564
	uiSetKeyBit  = 0x40045565
	uiDevSetup   = 0x405c5503
	uiDevCreate  = 0x5501
	uiDevDestroy = 0x5502
	// uiGetSysname64 is the get name call with a buffer of 64 bytes.
	uiGetSysname64 = 0x8040552c
)

const (
	// netlinkKobjectUevent is the netlink protocol of the kernel events.
	netlinkKobjectUevent = 15
	// evKey and keyA are the event type and the key of the probe device.
	evKey = 1
	keyA  = 30
	// inputMajor and firstEventMinor give the device number of /dev/eventN:
	// the major 13 and the minor 64+N.
	inputMajor      = 13
	firstEventMinor = 64
	// inputGroup is the group "input" of Android.
	inputGroup = 1004
	// mknodDelay is the time between the read of the event and the mknod.
	mknodDelay = 20 * time.Millisecond
	// listenLimit is the longest time that the listener waits for the event.
	listenLimit = 10 * time.Second
	// sysfsInput is the folder of the input devices in sysfs.
	sysfsInput = "/sys/devices/virtual/input/"
	// deviceName is the name of the probe device.
	deviceName = "gvx uinput node probe"
)

// listener is the thread that makes the node of each new event file.
type listener struct {
	fd int
	// stop ends the loop of the listener.
	stop atomic.Bool
	// made receives the result of the mknod of the first event file.
	made chan error
	// madeAt is the time of that mknod.
	madeAt time.Time
}

func main() {
	start := time.Now()
	var failed bool
	report := func(step string, err error) {
		if err != nil {
			failed = true
			fmt.Printf("%s FAILED: %v\n", step, err)
			return
		}
		fmt.Printf("%s ok\n", step)
	}

	l, err := listen()
	report("listen", err)
	if err != nil {
		os.Exit(1)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		l.run()
	}()

	// The main goroutine stays on one thread, so the create call and the chown
	// run on the same thread, as in uinputd.
	runtime.LockOSThread()
	uinput, created, err := createDevice()
	report("create", err)
	if err != nil {
		os.Exit(1)
	}
	node, err := eventNode(uinput)
	if err == nil {
		err = syscall.Chown(node, 0, inputGroup)
	}
	report("chown", err)

	select {
	case err = <-l.made:
	case <-time.After(listenLimit):
		err = errors.New("no add event of an event file")
	}
	report("mknod", err)
	l.stop.Store(true)
	<-done
	fmt.Fprintf(os.Stderr, "create returned after %v; mknod ran after %v\n", created.Sub(start), l.madeAt.Sub(start))

	ioctl(uinput, uiDevDestroy, 0)
	syscall.Close(uinput)
	if node != "" {
		syscall.Unlink(node)
	}
	if failed {
		os.Exit(1)
	}
}

// listen opens the uevent socket without blocking, and binds it to group 1.
func listen() (*listener, error) {
	fd, err := syscall.Socket(syscall.AF_NETLINK, syscall.SOCK_RAW|syscall.SOCK_CLOEXEC|syscall.SOCK_NONBLOCK, netlinkKobjectUevent)
	if err != nil {
		return nil, err
	}
	if err := syscall.Bind(fd, &syscall.SockaddrNetlink{Family: syscall.AF_NETLINK, Groups: 1}); err != nil {
		syscall.Close(fd)
		return nil, err
	}
	return &listener{fd: fd, made: make(chan error, 1)}, nil
}

// run reads the socket until stop is set. It reads until EAGAIN, then it waits
// with ppoll for at most 100 ms.
func (l *listener) run() {
	runtime.LockOSThread()
	defer syscall.Close(l.fd)
	buf := make([]byte, 8192)
	sent := false
	for !l.stop.Load() {
		n, _, err := syscall.Recvfrom(l.fd, buf, syscall.MSG_DONTWAIT)
		if err == syscall.EAGAIN {
			ppoll(l.fd, 100*time.Millisecond)
			continue
		}
		if err != nil {
			if !sent {
				l.made <- fmt.Errorf("recvfrom: %w", err)
			}
			return
		}
		minor, ok := eventMinor(buf[:n])
		if !ok || sent {
			continue
		}
		time.Sleep(mknodDelay)
		path := "/dev/event" + strconv.Itoa(minor-firstEventMinor)
		err = syscall.Mknod(path, syscall.S_IFCHR|0o600, inputMajor<<8|minor)
		l.madeAt = time.Now()
		l.made <- err
		sent = true
	}
}

// eventMinor returns the minor number of the event file of an add event. It
// reports false for every other event.
func eventMinor(payload []byte) (int, bool) {
	fields := bytes.Split(payload, []byte{0})
	if len(fields) == 0 || !bytes.HasPrefix(fields[0], []byte("add@")) {
		return 0, false
	}
	minor := -1
	isEvent := false
	for _, f := range fields[1:] {
		if v, ok := bytes.CutPrefix(f, []byte("MINOR=")); ok {
			if m, err := strconv.Atoi(string(v)); err == nil {
				minor = m
			}
		}
		if v, ok := bytes.CutPrefix(f, []byte("DEVNAME=")); ok && bytes.HasPrefix(v, []byte("input/event")) {
			isEvent = true
		}
	}
	return minor, isEvent && minor >= firstEventMinor
}

// ppoll waits until fd is readable or timeout passes.
func ppoll(fd int, timeout time.Duration) {
	pfd := struct {
		fd      int32
		events  int16
		revents int16
	}{fd: int32(fd), events: 0x1 /* POLLIN */}
	ts := syscall.NsecToTimespec(int64(timeout))
	syscall.Syscall6(syscall.SYS_PPOLL, uintptr(unsafe.Pointer(&pfd)), 1, uintptr(unsafe.Pointer(&ts)), 0, 0, 0)
}

// createDevice creates a uinput device with the key A. It returns the file and
// the time at which the create call returned.
func createDevice() (int, time.Time, error) {
	// The ioctl may return early on an interrupt. Keep Go's asynchronous
	// preemption signal out of the listener synchronization being tested.
	unblock, err := guestcpu.BlockSignals(syscall.SIGURG)
	if err != nil {
		return -1, time.Time{}, err
	}
	defer unblock()
	fd, err := syscall.Open("/dev/uinput", syscall.O_RDWR|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if err != nil {
		return -1, time.Time{}, err
	}
	setup := make([]byte, 92)
	copy(setup[8:], deviceName)
	steps := []struct {
		req, arg uintptr
	}{
		{uiSetEvBit, evKey},
		{uiSetKeyBit, keyA},
		{uiDevSetup, uintptr(unsafe.Pointer(&setup[0]))},
		{uiDevCreate, 0},
	}
	for _, s := range steps {
		if err := ioctl(fd, s.req, s.arg); err != nil {
			syscall.Close(fd)
			return -1, time.Time{}, fmt.Errorf("ioctl %#x: %w", s.req, err)
		}
	}
	created := time.Now()
	runtime.KeepAlive(setup)
	return fd, created, nil
}

// eventNode returns the path /dev/eventN of the event file of the device of the
// uinput file fd. It reads the name of the input device with the get name call
// and the name of its event file from sysfs.
func eventNode(fd int) (string, error) {
	name := make([]byte, 64)
	if err := ioctl(fd, uiGetSysname64, uintptr(unsafe.Pointer(&name[0]))); err != nil {
		return "", fmt.Errorf("get name: %w", err)
	}
	before, _, ok := bytes.Cut(name, []byte{0})
	if !ok {
		return "", errors.New("get name: the name has no zero byte")
	}
	input := string(before)
	entries, err := os.ReadDir(sysfsInput + input)
	if err != nil {
		return "", err
	}
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), "event") {
			return "/dev/" + e.Name(), nil
		}
	}
	return "", fmt.Errorf("%s%s has no event file", sysfsInput, input)
}

// ioctl runs the request req on fd with the argument arg.
func ioctl(fd int, req, arg uintptr) error {
	if _, _, errno := syscall.Syscall(syscall.SYS_IOCTL, uintptr(fd), req, arg); errno != 0 {
		return errno
	}
	return nil
}
