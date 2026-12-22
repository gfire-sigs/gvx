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
	"strconv"
	"strings"
	"syscall"
	"time"
	"unsafe"
)

const forkShareLen = 64 << 20

// probeForkShare forks a process that shares forkShareLen bytes of written
// memory. The child writes one byte in each 2 MiB. The result is the growth of
// the used memory of the guest in bytes.
func probeForkShare() (int64, error) {
	mem, err := syscall.Mmap(-1, 0, forkShareLen, syscall.PROT_READ|syscall.PROT_WRITE, syscall.MAP_PRIVATE|syscall.MAP_ANON)
	if err != nil {
		return 0, fmt.Errorf("map the shared memory: %w", err)
	}
	defer syscall.Munmap(mem)
	for i := range mem {
		mem[i] = byte(i>>12) | 1
	}
	var ready, done [2]int
	if err := syscall.Pipe(ready[:]); err != nil {
		return 0, err
	}
	if err := syscall.Pipe(done[:]); err != nil {
		return 0, err
	}
	buf := make([]byte, 1)
	time.Sleep(100 * time.Millisecond)
	before, err := usedMemory()
	if err != nil {
		return 0, err
	}
	pid, _, errno := syscall.RawSyscall6(syscall.SYS_CLONE, uintptr(syscall.SIGCHLD), 0, 0, 0, 0, 0)
	if errno != 0 {
		return 0, fmt.Errorf("fork: %w", errno)
	}
	if pid == 0 {
		// The child has one thread of the Go runtime, so it makes raw system
		// calls only.
		for i := pageSize; i < len(mem); i += hugeSize {
			mem[i]++
		}
		syscall.RawSyscall(syscall.SYS_WRITE, uintptr(ready[1]), uintptr(unsafe.Pointer(&buf[0])), 1)
		syscall.RawSyscall(syscall.SYS_CLOSE, uintptr(done[1]), 0, 0)
		syscall.RawSyscall(syscall.SYS_READ, uintptr(done[0]), uintptr(unsafe.Pointer(&buf[0])), 1)
		syscall.RawSyscall(syscall.SYS_EXIT_GROUP, 0, 0, 0)
	}
	// The read ends when the child ends without a write.
	syscall.Close(ready[1])
	_, readErr := syscall.Read(ready[0], buf)
	// The kernel counts new pages at most once in each clock tick.
	time.Sleep(100 * time.Millisecond)
	after, err := usedMemory()
	syscall.Close(done[1])
	var status syscall.WaitStatus
	_, waitErr := syscall.Wait4(int(pid), &status, 0, nil)
	if err := errors.Join(waitErr, readErr, err); err != nil {
		return 0, fmt.Errorf("measure the child: %w", err)
	}
	if !status.Exited() || status.ExitStatus() != 0 {
		return 0, fmt.Errorf("the child ended with status %#x", uint32(status))
	}
	if err := parentUnchanged(mem); err != nil {
		return 0, err
	}
	return after - before, nil
}

// parentUnchanged reports a byte of the parent that the writes of the child
// changed.
func parentUnchanged(mem []byte) error {
	for i := pageSize; i < len(mem); i += hugeSize {
		if want := byte(i>>12) | 1; mem[i] != want {
			return fmt.Errorf("byte %#x of the parent is %#x, want %#x", i, mem[i], want)
		}
	}
	return nil
}

// usedMemory returns MemTotal minus MemFree of /proc/meminfo in bytes.
func usedMemory() (int64, error) {
	text, err := os.ReadFile("/proc/meminfo")
	if err != nil {
		return 0, err
	}
	field := func(name string) (int64, error) {
		for line := range strings.Lines(string(text)) {
			if rest, ok := strings.CutPrefix(line, name+":"); ok {
				return strconv.ParseInt(strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(rest), "kB")), 10, 64)
			}
		}
		return 0, fmt.Errorf("/proc/meminfo has no %s line", name)
	}
	total, err := field("MemTotal")
	if err != nil {
		return 0, err
	}
	free, err := field("MemFree")
	if err != nil {
		return 0, err
	}
	return (total - free) << 10, nil
}
