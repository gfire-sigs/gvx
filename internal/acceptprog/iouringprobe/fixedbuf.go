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
	"fmt"
	"os"
	"unsafe"

	"golang.org/x/sys/unix"
)

// Independent Linux uapi constants and structs for fixed buffers from
// include/uapi/linux/io_uring.h.
const (
	ioRingRegisterBuffers = 0
)

type probeIovec struct {
	Base uint64
	Len  uint64
}

func mmapAnonBuf(pages int) ([]byte, error) {
	size := pages * os.Getpagesize()
	return unix.Mmap(-1, 0, size, unix.PROT_READ|unix.PROT_WRITE, unix.MAP_PRIVATE|unix.MAP_ANONYMOUS)
}

func runMaxBufBytes(expect string) bool {
	r, err := openRing(4, ioRingSetupNoSQArray, 0)
	if err != nil {
		fmt.Printf("FAIL max-buf-bytes-%s: openRing: %v\n", expect, err)
		return false
	}
	defer r.Close()

	mem, err := mmapAnonBuf(4)
	if err != nil {
		fmt.Printf("FAIL max-buf-bytes-%s: mmap: %v\n", expect, err)
		return false
	}
	defer unix.Munmap(mem)

	iov := [1]probeIovec{{Base: uint64(uintptr(unsafe.Pointer(&mem[0]))), Len: uint64(len(mem))}}
	_, errno := r.register(ioRingRegisterBuffers, unsafe.Pointer(&iov[0]), 1)

	switch expect {
	case "enomem":
		if errno != unix.ENOMEM {
			fmt.Printf("FAIL max-buf-bytes-enomem: REGISTER_BUFFERS errno = %v, want ENOMEM\n", errno)
			return false
		}
		fmt.Println("PASS max-buf-bytes-enomem")
		return true
	case "ok":
		if errno != 0 {
			fmt.Printf("FAIL max-buf-bytes-ok: REGISTER_BUFFERS failed: %v\n", errno)
			return false
		}
		fmt.Println("PASS max-buf-bytes-ok")
		return true
	default:
		fmt.Printf("FAIL max-buf-bytes: unknown mode %q\n", expect)
		return false
	}
}
