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

// Command devlistprobe prints the Android device paths of a guest. The
// arguments name the paths in order:
//
//   - A path prints its directory entries. Each device node shows its major and
//     minor numbers, and each symbolic link shows its target.
//   - A path with the prefix "F:" prints the contents of a file.
//   - A path with the prefix "S:" prints the sorted lines of a file.
//   - A path with the prefix "E:" prints whether the path exists. Use it for a
//     file whose contents change between boots.
//   - The word "attach" binds /dev/loop0 to a backing file in /tmp.
//
// A path that cannot be read prints its error. The probe exits with 0 in every
// case, so the caller compares the text of the output.
package main

import (
	"fmt"
	"os"
	"sort"
	"strings"
	"syscall"
)

// loopSetFD is the request of ioctl(2) that binds a backing file to a loop device.
const loopSetFD = 0x4C00

// backingPath is the file that the attach step binds to /dev/loop0.
const backingPath = "/tmp/devlistprobe-backing.img"

func major(dev uint64) uint64 {
	return ((dev >> 8) & 0xfff) | ((dev >> 32) &^ 0xfff)
}

func minor(dev uint64) uint64 {
	return (dev & 0xff) | ((dev >> 12) &^ 0xff)
}

// attach binds /dev/loop0 to a backing file of 1 MiB. It prints the result of
// each step.
func attach() {
	bf, err := os.OpenFile(backingPath, os.O_CREATE|os.O_RDWR, 0o644)
	if err != nil {
		fmt.Printf("ATTACH backing create: %v\n", err)
		return
	}
	if err := bf.Truncate(1 << 20); err != nil {
		fmt.Printf("ATTACH backing truncate: %v\n", err)
	}
	lf, err := os.OpenFile("/dev/loop0", os.O_RDWR, 0)
	if err != nil {
		fmt.Printf("ATTACH open /dev/loop0: %v\n", err)
		return
	}
	if _, _, errno := syscall.Syscall(syscall.SYS_IOCTL, lf.Fd(), loopSetFD, bf.Fd()); errno != 0 {
		fmt.Printf("ATTACH LOOP_SET_FD: %v\n", errno)
		return
	}
	fmt.Printf("ATTACH loop0 bound: ok\n")
}

// listDir prints the sorted entries of the directory p.
func listDir(p string) {
	fmt.Printf("== DIR %s\n", p)
	ents, err := os.ReadDir(p)
	if err != nil {
		fmt.Printf("  error: %v\n", err)
		return
	}
	var names []string
	for _, e := range ents {
		line := e.Name()
		if st, err := os.Lstat(p + "/" + e.Name()); err == nil { //nolint:gosec // The arguments of the probe name the paths to print.
			if st.Mode()&os.ModeDevice != 0 {
				if s, ok := st.Sys().(*syscall.Stat_t); ok {
					line += fmt.Sprintf(" dev=%d:%d", major(uint64(s.Rdev)), minor(uint64(s.Rdev)))
				}
			}
			if st.Mode()&os.ModeSymlink != 0 {
				if t, err := os.Readlink(p + "/" + e.Name()); err == nil {
					line += " -> " + t
				}
			}
		}
		names = append(names, line)
	}
	sort.Strings(names)
	for _, n := range names {
		fmt.Printf("  %s\n", n)
	}
}

// showFile prints the contents of the file p. When sorted is true, it prints
// the lines in sorted order.
func showFile(p string, sorted bool) {
	fmt.Printf("== FILE %s\n", p)
	data, err := os.ReadFile(p) //nolint:gosec // The arguments of the probe name the paths to print.
	if err != nil {
		fmt.Printf("  error: %v\n", err)
		return
	}
	text := strings.TrimRight(string(data), "\n")
	if sorted {
		lines := strings.Split(text, "\n")
		sort.Strings(lines)
		text = strings.Join(lines, "\n")
	}
	fmt.Printf("%s\n", text)
}

// checkPresence prints whether the path p exists.
func checkPresence(p string) {
	fmt.Printf("== PRESENCE %s\n", p)
	if _, err := os.Stat(p); err != nil { //nolint:gosec // The arguments of the probe name the paths to print.
		fmt.Printf("  absent\n")
		return
	}
	fmt.Printf("  present\n")
}

func main() {
	for _, a := range os.Args[1:] {
		switch {
		case a == "attach":
			attach()
		case strings.HasPrefix(a, "F:"):
			showFile(strings.TrimPrefix(a, "F:"), false)
		case strings.HasPrefix(a, "S:"):
			showFile(strings.TrimPrefix(a, "S:"), true)
		case strings.HasPrefix(a, "E:"):
			checkPresence(strings.TrimPrefix(a, "E:"))
		default:
			listDir(a)
		}
	}
}
