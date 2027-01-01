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
	"bufio"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"unsafe"

	"golang.org/x/sys/unix"
)

// testPathProcSelf opens files below /proc/self, /proc/thread-self, and /dev/fd
// with OPENAT, which runs on a worker, and compares them with the values that
// the submitting thread sees.
func testPathProcSelf() error {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	r, err := openRing(8, ioRingSetupNoSQArray, 0)
	if err != nil {
		return err
	}
	defer r.Close()

	pid, tid := unix.Getpid(), unix.Gettid()
	for _, f := range []struct {
		path string
		want int
	}{
		{"/proc/self/status", pid},
		{"/proc/thread-self/status", tid},
	} {
		if err := expectStatusPID(r, f.path, f.want); err != nil {
			return err
		}
	}

	dir, err := os.MkdirTemp("", "iouring-dev-fd-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	path := filepath.Join(dir, "data")
	if err := os.WriteFile(path, []byte("payload"), 0o600); err != nil {
		return err
	}
	file, err := os.Open(path)
	if err != nil {
		return err
	}
	defer file.Close()
	for _, fdDir := range []string{"/proc/self/fd", "/dev/fd"} {
		link := fdDir + "/" + strconv.Itoa(int(file.Fd()))
		opened, err := openWithRing(r, link)
		if err != nil {
			return err
		}
		got, err := io.ReadAll(opened)
		opened.Close()
		if err != nil {
			return fmt.Errorf("read %s: %w", link, err)
		}
		if string(got) != "payload" {
			return fmt.Errorf("OPENAT %s: data = %q, want %q", link, got, "payload")
		}
	}
	return nil
}

// openWithRing opens path read-only with OPENAT.
func openWithRing(r *probeRing, path string) (*os.File, error) {
	name := cstrBytes(path)
	fd, err := expectFD(r, "OPENAT "+path, ioUringSQE{
		Opcode:   ioRingOpOpenat,
		FD:       unix.AT_FDCWD,
		Addr:     uint64(uintptr(unsafe.Pointer(&name[0]))),
		OpFlags:  unix.O_RDONLY,
		UserData: 1,
	})
	runtime.KeepAlive(name)
	if err != nil {
		return nil, err
	}
	return os.NewFile(uintptr(fd), path), nil
}

// expectStatusPID opens a status file with OPENAT and compares its Pid field.
func expectStatusPID(r *probeRing, path string, want int) error {
	f, err := openWithRing(r, path)
	if err != nil {
		return err
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		if v, ok := strings.CutPrefix(sc.Text(), "Pid:"); ok {
			if got := strings.TrimSpace(v); got != strconv.Itoa(want) {
				return fmt.Errorf("OPENAT %s: Pid = %s, want %d", path, got, want)
			}
			return nil
		}
	}
	return fmt.Errorf("OPENAT %s: no Pid field: %w", path, sc.Err())
}
