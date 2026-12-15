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

package iouring

import (
	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
)

const maxProbeOps = 256

func init() {
	RegisterRegisterOp(linux.IORING_REGISTER_PROBE, registerProbe)
}

func buildProbe(nrArgs uint32) (linux.IOUringProbeHeader, []linux.IOUringProbeOp, error) {
	if nrArgs > maxProbeOps {
		return linux.IOUringProbeHeader{}, nil, linuxerr.EINVAL
	}
	opsLen := min(nrArgs, uint32(linux.IORING_OP_LAST))
	hdr := linux.IOUringProbeHeader{
		LastOp: linux.IORING_OP_LAST - 1,
		OpsLen: uint8(opsLen),
	}
	ops := make([]linux.IOUringProbeOp, opsLen)
	for i := range opsLen {
		op := uint8(i)
		ops[i].Op = op
		if hasOp(op) {
			ops[i].Flags = linux.IO_URING_OP_SUPPORTED
		}
	}
	return hdr, ops, nil
}

func registerProbe(t *kernel.Task, _ *Ring, arg hostarch.Addr, nrArgs uint32) (int, error) {
	// Linux v6.18 io_uring/register.c:__io_uring_register rejects a NULL arg
	// with -EINVAL before io_probe copies anything.
	if t == nil || arg == 0 || nrArgs > maxProbeOps {
		return 0, linuxerr.EINVAL
	}
	hdr, ops, err := buildProbe(nrArgs)
	if err != nil {
		return 0, err
	}
	hdrSize := hdr.SizeBytes()
	opSize := (*linux.IOUringProbeOp)(nil).SizeBytes()
	buf := make([]byte, hdrSize+len(ops)*opSize)
	if _, err := t.CopyInBytes(arg, buf); err != nil {
		return 0, err
	}
	for _, b := range buf {
		if b != 0 {
			return 0, linuxerr.EINVAL
		}
	}

	rem := hdr.MarshalBytes(buf)
	for i := range ops {
		rem = ops[i].MarshalBytes(rem)
	}
	if _, err := t.CopyOutBytes(arg, buf); err != nil {
		return 0, err
	}
	return 0, nil
}
