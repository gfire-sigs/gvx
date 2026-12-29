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
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"strconv"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
)

// ptyRingModes are the ways to run a request without the calling thread.
var ptyRingModes = []struct {
	name   string
	params ioUringParams
	flags  uint8
}{
	{name: "plain"},
	{name: "async", flags: ioSQEAsync},
	{name: "sqpoll", params: sqPollParams(1000)},
}

// replicaPath returns the path of the replica of terminal index.
func replicaPath(index int) string { return fmt.Sprintf("/dev/pts/%d", index) }

// openPTY returns an unlocked terminal master and the index of the terminal.
func openPTY() (master, index int, err error) {
	master, err = unix.Open("/dev/ptmx", unix.O_RDWR|unix.O_NOCTTY|unix.O_CLOEXEC, 0)
	if err != nil {
		return -1, -1, fmt.Errorf("open ptmx: %w", err)
	}
	if err := unix.IoctlSetPointerInt(master, unix.TIOCSPTLCK, 0); err != nil {
		return -1, -1, errors.Join(fmt.Errorf("unlock pty: %w", err), unix.Close(master))
	}
	index, err = unix.IoctlGetInt(master, unix.TIOCGPTN)
	if err != nil {
		return -1, -1, errors.Join(fmt.Errorf("TIOCGPTN: %w", err), unix.Close(master))
	}
	return master, index, nil
}

// result submits sqe and returns the result of its CQE.
func (g *opRig) result(step string, sqe ioUringSQE) (int32, error) {
	if err := g.submit(sqe); err != nil {
		return 0, fmt.Errorf("%s: %w", step, err)
	}
	cqes, err := probeWaitCQE(g.probeRing, 1)
	if err != nil {
		return 0, fmt.Errorf("%s: %w", step, err)
	}
	return cqes[0].Res, nil
}

// openTTY opens path through the ring until close.
func (g *opRig) openTTY(path string, sqeFlags uint8) (int32, error) {
	fd, err := g.result("OPENAT", ioUringSQE{
		Opcode: ioRingOpOpenat, Flags: sqeFlags, FD: unix.AT_FDCWD,
		Addr: g.text(path + "\x00"), OpFlags: unix.O_RDWR | unix.O_NOCTTY | unix.O_CLOEXEC,
	})
	if err != nil {
		return -1, err
	}
	if fd < 0 {
		return -1, fmt.Errorf("OPENAT %s: %w", path, unix.Errno(-fd))
	}
	g.fds = append(g.fds, int(fd))
	return fd, nil
}

// ptyExchange opens a replica through the ring and moves data in both
// directions.
func ptyExchange(g *opRig, sqeFlags uint8) error {
	master, index, err := openPTY()
	if err != nil {
		return err
	}
	g.fds = append(g.fds, master)
	fd, err := g.openTTY(replicaPath(index), sqeFlags)
	if err != nil {
		return err
	}
	if err := g.step("WRITE", ioUringSQE{Opcode: ioRingOpWrite, Flags: sqeFlags, FD: fd, Addr: g.text("ping"), Len: 4}, 4); err != nil {
		return err
	}
	if err := expectRead("master", master, "ping"); err != nil {
		return err
	}
	if _, err := unix.Write(master, []byte("pong\n")); err != nil {
		return fmt.Errorf("master write: %w", err)
	}
	buf, addr := g.alloc(16)
	if err := g.step("READ", ioUringSQE{Opcode: ioRingOpRead, Flags: sqeFlags, FD: fd, Addr: addr, Len: 16}, 5); err != nil {
		return err
	}
	return expectMem("READ", buf, "pong\n")
}

func testPathOpenatPTY() error {
	for _, m := range ptyRingModes {
		if err := withOpRig(m.params, func(g *opRig) error { return ptyExchange(g, m.flags) })(); err != nil {
			return fmt.Errorf("%s: %w", m.name, err)
		}
	}
	return nil
}

// testPathPTYBackgroundRead compares read(2) and READ in a background process
// group of the session that owns the terminal.
func testPathPTYBackgroundRead() error {
	master, index, err := openPTY()
	if err != nil {
		return err
	}
	defer unix.Close(master)
	// Each read of a canonical terminal takes one line.
	if _, err := unix.Write(master, []byte(strings.Repeat("x\n", 2*len(ptyRingModes)))); err != nil {
		return fmt.Errorf("master write: %w", err)
	}
	leader := exec.Command("/proc/self/exe", "path-pty-leader", strconv.Itoa(index))
	leader.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if out, err := leader.CombinedOutput(); err != nil {
		return fmt.Errorf("path-pty-leader: %w\n%s", err, out)
	}
	return nil
}

// runPathPTYLeader makes the terminal the controlling terminal of its new session and
// starts a background process group.
func runPathPTYLeader(arg string) error {
	index, err := strconv.Atoi(arg)
	if err != nil {
		return err
	}
	fd, err := unix.Open(replicaPath(index), unix.O_RDWR|unix.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	foreground, err := unix.IoctlGetInt(fd, unix.TIOCGPGRP)
	if err != nil {
		return fmt.Errorf("TIOCGPGRP: %w", err)
	}
	if foreground != unix.Getpgrp() {
		return fmt.Errorf("foreground process group = %d, want %d", foreground, unix.Getpgrp())
	}
	// An ignored SIGTTIN turns a refused read into EIO instead of a stop.
	signal.Ignore(unix.SIGTTIN)
	background := exec.Command("/proc/self/exe", "path-pty-background", strconv.Itoa(index)) //nolint:gosec // The probe runs its own program, and index is an integer.
	background.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	background.Stdout, background.Stderr = os.Stdout, os.Stderr
	return background.Run()
}

func runPathPTYBackground(arg string) error {
	index, err := strconv.Atoi(arg)
	if err != nil {
		return err
	}
	signal.Ignore(unix.SIGTTIN)
	for _, m := range ptyRingModes {
		if err := withOpRig(m.params, func(g *opRig) error { return comparePTYReads(g, index, m.flags) })(); err != nil {
			return fmt.Errorf("%s: %w", m.name, err)
		}
	}
	return nil
}

func comparePTYReads(g *opRig, index int, sqeFlags uint8) error {
	fd, err := g.openTTY(replicaPath(index), sqeFlags)
	if err != nil {
		return err
	}
	const want = "x\n"
	if err := expectRead("background read", int(fd), want); err != nil {
		return err
	}
	buf, addr := g.alloc(16)
	if err := g.step("READ in the background", ioUringSQE{Opcode: ioRingOpRead, Flags: sqeFlags, FD: fd, Addr: addr, Len: 16}, int32(len(want))); err != nil {
		return err
	}
	return expectMem("READ in the background", buf, want)
}
