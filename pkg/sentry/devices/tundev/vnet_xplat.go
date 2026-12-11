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

package tundev

import (
	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/marshal/primitive"
	"z.gfire.dev/gvx/pkg/sentry/arch"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
)

// This file implements TUNGETFEATURES, TUNGETVNETHDRSZ, TUNSETVNETHDRSZ,
// TUNSETOFFLOAD, and TUNSETQUEUE ioctls for /dev/net/tun.

// validateTunOffload validates TUNSETOFFLOAD bits matching Linux
// drivers/net/tun.c:set_offload() for CSUM, TSO4, TSO6, TSO_ECN, and
// compatibility-only UFO (rejecting unimplemented USO4 and USO6).
func validateTunOffload(arg uint64) error {
	rem := arg
	if rem&linux.TUN_F_CSUM != 0 {
		rem &^= linux.TUN_F_CSUM | linux.TUN_F_UFO
		if rem&(linux.TUN_F_TSO4|linux.TUN_F_TSO6) != 0 {
			rem &^= linux.TUN_F_TSO4 | linux.TUN_F_TSO6 | linux.TUN_F_TSO_ECN
		}
	}
	if rem != 0 {
		return linuxerr.EINVAL
	}
	return nil
}

// ioctlVnet services TUNGETFEATURES, TUNGETVNETHDRSZ, TUNSETVNETHDRSZ,
// TUNSETOFFLOAD, and TUNSETQUEUE ioctls for /dev/net/tun.
func (fd *tunFD) ioctlVnet(t *kernel.Task, request uint32, args arch.SyscallArguments) (uintptr, error) {
	data := args[2].Pointer()
	switch request {
	case linux.TUNGETFEATURES:
		features := primitive.Uint32(linux.IFF_TUN | linux.IFF_TAP | linux.IFF_NO_PI | linux.IFF_ONE_QUEUE | linux.IFF_VNET_HDR | linux.IFF_MULTI_QUEUE)
		_, err := features.CopyOut(t, data)
		return 0, err

	case linux.TUNGETVNETHDRSZ:
		sz, err := fd.device.VnetHdrSize()
		if err != nil {
			return 0, err
		}
		v := primitive.Int32(sz)
		_, err = v.CopyOut(t, data)
		return 0, err

	case linux.TUNSETVNETHDRSZ:
		if !fd.device.Attached() {
			return 0, linuxerr.EBADFD
		}
		var v primitive.Int32
		if _, err := v.CopyIn(t, data); err != nil {
			return 0, err
		}
		return 0, fd.device.SetVnetHdrSize(int32(v))

	case linux.TUNSETOFFLOAD:
		if !fd.device.Attached() {
			return 0, linuxerr.EBADFD
		}
		// TUNSETOFFLOAD passes its offload mask by value, not by pointer.
		return 0, validateTunOffload(args[2].Uint64())

	case linux.TUNSETQUEUE:
		var req linux.IFReq
		if _, err := req.CopyIn(t, data); err != nil {
			return 0, err
		}
		op, err := parseTunSetQueueFlag(hostarch.ByteOrder.Uint16(req.Data[:]))
		if err != nil {
			return 0, err
		}
		if op == linux.IFF_ATTACH_QUEUE {
			return 0, fd.device.AttachQueue()
		}
		return 0, fd.device.DetachQueue()

	default:
		return 0, linuxerr.ENOTTY
	}
}

// parseTunSetQueueFlag extracts IFF_ATTACH_QUEUE or IFF_DETACH_QUEUE from
// TUNSETQUEUE ifreq flags, rejecting neither or both with EINVAL.
func parseTunSetQueueFlag(flags uint16) (uint16, error) {
	op := flags & (linux.IFF_ATTACH_QUEUE | linux.IFF_DETACH_QUEUE)
	if op != linux.IFF_ATTACH_QUEUE && op != linux.IFF_DETACH_QUEUE {
		return 0, linuxerr.EINVAL
	}
	return op, nil
}
