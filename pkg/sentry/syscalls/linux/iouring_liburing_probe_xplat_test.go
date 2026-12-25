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

//go:build linux || windows || darwin

package linux

import (
	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/hostarch"
)

// liburingPrepRW mirrors liburing.h:io_uring_prep_rw.
func liburingPrepRW(op uint8, fd int32, addr uint64, length uint32, offset uint64) rawIOUringSQE {
	return rawIOUringSQE{
		opcode: op,
		fd:     fd,
		off:    offset,
		addr:   addr,
		length: length,
	}
}

// liburingPrepRead mirrors liburing.h:io_uring_prep_read.
func liburingPrepRead(fd int32, buf hostarch.Addr, nbytes uint32, offset uint64) rawIOUringSQE {
	return liburingPrepRW(linux.IORING_OP_READ, fd, uint64(buf), nbytes, offset)
}
