//go:build linux

// Copyright 2023 The gVisor Authors.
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

package stack

import (
	"net/netip"
	"syscall"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/abi/linux/errno"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/safemem"
	"z.gfire.dev/gvx/pkg/sentry/socket"
	"z.gfire.dev/gvx/pkg/sentry/socket/plugin/cgo"
	"z.gfire.dev/gvx/pkg/syserr"
)

func int2err(from int64) *syserr.Error {
	if from >= 0 {
		return nil
	}

	if (-from) == errno.EAGAIN {
		return syserr.ErrWouldBlock
	}

	return syserr.FromHost(syscall.Errno(-from))
}

func translateReturn(ret int64) (uint64, error) {
	if ret < 0 {
		return 0, int2err(ret).ToError()
	} else if ret == 0 {
		return 0, nil
	} else {
		return uint64(ret), nil
	}
}

func copyIPv4AddrOut(ifr *linux.IFReq, raw []byte) *syserr.Error {
	addr, ok := netip.AddrFromSlice(raw)
	if !ok {
		return syserr.ErrInvalidArgument
	}
	addr = addr.Unmap()
	if !addr.Is4() {
		return syserr.ErrInvalidArgument
	}
	hostarch.ByteOrder.PutUint16(ifr.Data[0:2], linux.AF_INET)
	hostarch.ByteOrder.PutUint16(ifr.Data[2:4], 0) // port
	ipv4 := addr.As4()
	copy(ifr.Data[4:8], ipv4[:])
	return nil
}

func iovecsFromBlockSeq(bs safemem.BlockSeq, rw *pluginStackRW) []syscall.Iovec {
	var iovs []syscall.Iovec
	if rw != nil {
		// Reuse the old buffer and set length to zero.
		iovs = rw.iovs[:0]
	}
	for ; !bs.IsEmpty(); bs = bs.Tail() {
		b := bs.Head()
		iovs = append(iovs, syscall.Iovec{
			Base: &b.ToSlice()[0],
			Len:  uint64(b.Len()),
		})
	}
	return iovs
}

func buildControlMessage(controlData []byte) *socket.ControlMessages {
	controlMessages := socket.ControlMessages{}
	if len(controlData) >= 28 {
		timebytes := controlData[12:]
		timeval := (*linux.Timeval)(cgo.GetPtr(timebytes))
		m := socket.IPControlMessages{
			HasTimestamp: true,
			Timestamp:    timeval.ToTime(),
		}
		controlMessages.IP = m
	}
	return &controlMessages
}
