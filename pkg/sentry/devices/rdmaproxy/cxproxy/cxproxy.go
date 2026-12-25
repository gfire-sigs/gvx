// Copyright 2024 The gVisor Authors.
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

// Package cxproxy implements the rdmaproxy.Driver plug-in for Mellanox/NVIDIA
// ConnectX adapters (mlx5_core / mlx5_ib). It mirrors the CQ/QP work-queue and
// doorbell DMA buffers referenced by the mlx5 driver-private UHW payload.
//
// To make this driver available, Init() must be called.
package cxproxy

import (
	"encoding/binary"
	"slices"

	"z.gfire.dev/gvx/pkg/abi/ib"
	"z.gfire.dev/gvx/pkg/cleanup"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/log"
	"z.gfire.dev/gvx/pkg/sentry/devices/rdmaproxy"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
)

// driverName matches the DRIVER= field of
// /sys/class/infiniband/<ibdev>/device/uevent for ConnectX adapters bound to
// the upstream mlx5 stack. runsc looks this up via rdmaproxy.LookupDriver and
// attaches the resulting driver to the corresponding uverbs device.
const driverName = "mlx5_core"

// cxDriver is the rdmaproxy.Driver implementation for ConnectX adapters.
type cxDriver struct{}

// Name implements rdmaproxy.Driver.Name.
func (cxDriver) Name() string { return driverName }

// inlineU32 reads a mandatory UVERBS_ATTR_TYPE(u32) from a CREATE command.
func inlineU32(attrs []ib.UverbsAttr, id uint16) (uint32, bool) {
	for _, a := range attrs {
		if a.AttrID == id && a.Len == 4 {
			return uint32(a.Data), true
		}
	}
	return 0, false
}

// queueBufferSize returns the number of bytes mlx5 may pin starting at
// buf_addr. fields is the driver payload following buf_addr and db_addr.
func queueBufferSize(object uint16, attrs []ib.UverbsAttr, fields []byte) (uint64, bool) {
	switch object {
	case ib.UVERBS_OBJECT_CQ:
		var prefix ib.Mlx5CreatePrefix
		entries, ok := inlineU32(attrs, ib.UVERBS_ATTR_CREATE_CQ_CQE)
		if !ok || len(fields) < ib.Mlx5CreateCQMinSize-prefix.SizeBytes() {
			return 0, false
		}
		return cqBufferSize(entries, hostarch.ByteOrder.Uint32(fields))
	case ib.UVERBS_OBJECT_QP:
		var sizes ib.Mlx5CreateQPQueueSizes
		if len(fields) < sizes.SizeBytes() {
			return 0, false
		}
		sizes.UnmarshalBytes(fields)
		return qpBufferSize(sizes.SQWQECount, sizes.RQWQECount, sizes.RQWQEShift)
	case ib.UVERBS_OBJECT_SRQ:
		maxWR, haveWR := inlineU32(attrs, ib.UVERBS_ATTR_CREATE_SRQ_MAX_WR)
		maxSGE, haveSGE := inlineU32(attrs, ib.UVERBS_ATTR_CREATE_SRQ_MAX_SGE)
		// The host requires the u32 flags field after db_addr.
		if !haveWR || !haveSGE || len(fields) < 4 {
			return 0, false
		}
		return srqBufferSize(maxWR, maxSGE)
	default:
		return 0, false
	}
}

// PrepareCreateDMA implements rdmaproxy.Driver.PrepareCreateDMA. It mirrors the
// work-queue buffer (buf_addr) and doorbell page (db_addr) referenced by the
// mlx5 driver-private payload, rewriting both fields to their sentry-side
// mappings before the ioctl is forwarded to the host kernel.
func (cxDriver) PrepareCreateDMA(t *kernel.Task, object uint16, attrs []ib.UverbsAttr, uhwIn []byte) (*rdmaproxy.PinnedDMABufs, error) {
	return prepareCreateDMA(t, object, attrs, uhwIn, rdmaproxy.MirrorAppPages)
}

func prepareCreateDMA(t *kernel.Task, object uint16, attrs []ib.UverbsAttr, uhwIn []byte, mirror func(*kernel.Task, uint64, uint64) (*rdmaproxy.MirroredPages, uintptr, error)) (*rdmaproxy.PinnedDMABufs, error) {
	var prefix ib.Mlx5CreatePrefix
	if len(uhwIn) < prefix.SizeBytes() {
		return nil, linuxerr.EINVAL
	}
	prefix.UnmarshalBytes(uhwIn)

	var bufs rdmaproxy.PinnedDMABufs
	var cu cleanup.Cleanup
	defer cu.Clean()

	length, ok := queueBufferSize(object, attrs, uhwIn[prefix.SizeBytes():])
	if !ok {
		return nil, linuxerr.EINVAL
	}
	if length != 0 {
		if prefix.BufAddr == 0 || prefix.DBAddr == 0 {
			return nil, linuxerr.EINVAL
		}
		mp, sentryVA, err := mirror(t, prefix.BufAddr, length)
		if err != nil {
			return nil, err
		}
		bufs.Buf = mp
		cu.Add(func() { mp.Release(t) })
		prefix.BufAddr = uint64(sentryVA)
	} else {
		// A QP with no queues has no buffer to translate.
		prefix.BufAddr = 0
	}

	if prefix.DBAddr != 0 {
		mp, sentryVA, err := mirror(t, prefix.DBAddr, uint64(hostarch.PageSize))
		if err != nil {
			return nil, err
		}
		bufs.DB = mp
		cu.Add(func() { mp.Release(t) })
		prefix.DBAddr = uint64(sentryVA)
	}

	cu.Release()
	prefix.MarshalBytes(uhwIn)
	return &bufs, nil
}

// MinUHWOutSize implements rdmaproxy.UHWOutSizer.
func (cxDriver) MinUHWOutSize(dma rdmaproxy.DmaKind, writeCmd uint32) int {
	// Some mlx5 drivers write the four-byte CQ or PD number even when
	// the declared output length is shorter.
	if dma == rdmaproxy.DmaCQCreate || (dma == rdmaproxy.DmaInvokeWrite && writeCmd == ib.IB_USER_VERBS_CMD_ALLOC_PD) {
		return 4
	}
	return 0
}

// Schemas implements rdmaproxy.Driver.Schemas. It models the data-direct sysfs
// path query and the mlx5 UAR (User Access Region) object. UAR alloc returns an mmap
// offset that the app maps through the uverbs FD via the generic passthrough,
// so no address translation is needed here. It also models the DEVX general
// command, limited to the device capability query rdma-core issues when it
// opens a device.
func (cxDriver) Schemas() map[uint32]*rdmaproxy.MethodSchema {
	return map[uint32]*rdmaproxy.MethodSchema{
		rdmaproxy.SchemaKey(ib.UVERBS_OBJECT_DEVICE, ib.MLX5_IB_METHOD_GET_DATA_DIRECT_SYSFS_PATH): {
			Attrs: map[uint16]rdmaproxy.AttrType{
				ib.MLX5_IB_ATTR_GET_DATA_DIRECT_SYSFS_PATH: rdmaproxy.AttrPtrOut,
			},
		},
		rdmaproxy.SchemaKey(ib.MLX5_IB_OBJECT_DEVX, ib.MLX5_IB_METHOD_DEVX_OTHER): {
			Attrs: map[uint16]rdmaproxy.AttrType{
				ib.MLX5_IB_ATTR_DEVX_OTHER_CMD_IN:  rdmaproxy.AttrPtrIn,
				ib.MLX5_IB_ATTR_DEVX_OTHER_CMD_OUT: rdmaproxy.AttrPtrOut,
			},
			Validate: validateDevxOther,
		},
		rdmaproxy.SchemaKey(ib.MLX5_IB_OBJECT_UAR, ib.MLX5_IB_METHOD_UAR_OBJ_ALLOC): {
			Attrs: map[uint16]rdmaproxy.AttrType{
				ib.MLX5_IB_ATTR_UAR_OBJ_ALLOC_HANDLE:      rdmaproxy.AttrIdr,
				ib.MLX5_IB_ATTR_UAR_OBJ_ALLOC_TYPE:        rdmaproxy.AttrPtrIn,
				ib.MLX5_IB_ATTR_UAR_OBJ_ALLOC_MMAP_OFFSET: rdmaproxy.AttrPtrOut,
				ib.MLX5_IB_ATTR_UAR_OBJ_ALLOC_MMAP_LENGTH: rdmaproxy.AttrPtrOut,
				ib.MLX5_IB_ATTR_UAR_OBJ_ALLOC_PAGE_ID:     rdmaproxy.AttrPtrOut,
			},
		},
		rdmaproxy.SchemaKey(ib.MLX5_IB_OBJECT_UAR, ib.MLX5_IB_METHOD_UAR_OBJ_DESTROY): {
			Attrs: map[uint16]rdmaproxy.AttrType{
				ib.MLX5_IB_ATTR_UAR_OBJ_DESTROY_HANDLE: rdmaproxy.AttrIdr,
			},
		},
	}
}

// validateDevxOther admits only a QUERY_HCA_CAP of the calling function. The
// command is struct mlx5_ifc_query_hca_cap_in_bits, big-endian: opcode, uid
// (set by the kernel), vhca_tunnel_id, op_mod (the capability page), then the
// fields selecting another function.
func validateDevxOther(staged map[uint16][]byte) error {
	in := staged[ib.MLX5_IB_ATTR_DEVX_OTHER_CMD_IN]
	if len(in) < 16 {
		return linuxerr.EINVAL
	}
	opcode := binary.BigEndian.Uint16(in)
	tunnel := binary.BigEndian.Uint16(in[4:])
	other := slices.ContainsFunc(in[8:], func(b byte) bool { return b != 0 })
	if opcode != ib.MLX5_CMD_OP_QUERY_HCA_CAP || tunnel != 0 || other {
		log.Warningf("rdmaproxy: unsupported DEVX command opcode=%#x", opcode)
		return linuxerr.EINVAL
	}
	return nil
}

// Init registers the ConnectX (mlx5) driver plug-in with the rdmaproxy core.
func Init() { rdmaproxy.RegisterDriver(cxDriver{}) }
