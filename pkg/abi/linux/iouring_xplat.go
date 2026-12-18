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

package linux

import (
	"encoding/binary"
	"structs"
)

// Additional io_uring_setup(2) flags beyond iouring.go.
// See include/uapi/linux/io_uring.h.
const (
	IORING_SETUP_SINGLE_ISSUER      = 1 << 12
	IORING_SETUP_DEFER_TASKRUN      = 1 << 13
	IORING_SETUP_NO_MMAP            = 1 << 14
	IORING_SETUP_REGISTERED_FD_ONLY = 1 << 15
	IORING_SETUP_NO_SQARRAY         = 1 << 16
	IORING_SETUP_HYBRID_IOPOLL      = 1 << 17
)

// Additional IOUringParams.Features flags beyond iouring.go.
// See include/uapi/linux/io_uring.h.
const (
	IORING_FEAT_NODROP          = 1 << 1
	IORING_FEAT_SUBMIT_STABLE   = 1 << 2
	IORING_FEAT_RW_CUR_POS      = 1 << 3
	IORING_FEAT_CUR_PERSONALITY = 1 << 4
	IORING_FEAT_FAST_POLL       = 1 << 5
	IORING_FEAT_POLL_32BITS     = 1 << 6
	IORING_FEAT_SQPOLL_NONFIXED = 1 << 7
	IORING_FEAT_EXT_ARG         = 1 << 8
	IORING_FEAT_NATIVE_WORKERS  = 1 << 9
	IORING_FEAT_RSRC_TAGS       = 1 << 10
	IORING_FEAT_CQE_SKIP        = 1 << 11
	IORING_FEAT_LINKED_FILE     = 1 << 12
	IORING_FEAT_REG_REG_RING    = 1 << 13
	IORING_FEAT_RECVSEND_BUNDLE = 1 << 14
	IORING_FEAT_MIN_TIMEOUT     = 1 << 15
	IORING_FEAT_RW_ATTR         = 1 << 16
	IORING_FEAT_NO_IOWAIT       = 1 << 17
)

// Additional io_uring_enter(2) flags beyond iouring.go.
// See include/uapi/linux/io_uring.h.
const (
	IORING_ENTER_SQ_WAKEUP       = 1 << 1
	IORING_ENTER_SQ_WAIT         = 1 << 2
	IORING_ENTER_EXT_ARG         = 1 << 3
	IORING_ENTER_REGISTERED_RING = 1 << 4
	IORING_ENTER_ABS_TIMER       = 1 << 5
	IORING_ENTER_EXT_ARG_REG     = 1 << 6
	IORING_ENTER_NO_IOWAIT       = 1 << 7
)

// Additional mmap(2) offset constants beyond iouring.go.
// See include/uapi/linux/io_uring.h.
const (
	IORING_OFF_PBUF_RING  = 0x80000000
	IORING_OFF_PBUF_SHIFT = 16
	IORING_OFF_MMAP_MASK  = 0xf8000000
)

// Ring flags for sq_ring.flags and cq_ring.flags.
// See include/uapi/linux/io_uring.h.
const (
	IORING_SQ_NEED_WAKEUP      = 1 << 0
	IORING_SQ_CQ_OVERFLOW      = 1 << 1
	IORING_SQ_TASKRUN          = 1 << 2
	IORING_CQ_EVENTFD_DISABLED = 1 << 0
)

// Bit positions and masks for IOUringSqe.Flags.
// See include/uapi/linux/io_uring.h.
const (
	IOSQE_FIXED_FILE_BIT       = 0
	IOSQE_IO_DRAIN_BIT         = 1
	IOSQE_IO_LINK_BIT          = 2
	IOSQE_IO_HARDLINK_BIT      = 3
	IOSQE_ASYNC_BIT            = 4
	IOSQE_BUFFER_SELECT_BIT    = 5
	IOSQE_CQE_SKIP_SUCCESS_BIT = 6

	IOSQE_FIXED_FILE       = 1 << IOSQE_FIXED_FILE_BIT
	IOSQE_IO_DRAIN         = 1 << IOSQE_IO_DRAIN_BIT
	IOSQE_IO_LINK          = 1 << IOSQE_IO_LINK_BIT
	IOSQE_IO_HARDLINK      = 1 << IOSQE_IO_HARDLINK_BIT
	IOSQE_ASYNC            = 1 << IOSQE_ASYNC_BIT
	IOSQE_BUFFER_SELECT    = 1 << IOSQE_BUFFER_SELECT_BIT
	IOSQE_CQE_SKIP_SUCCESS = 1 << IOSQE_CQE_SKIP_SUCCESS_BIT
)

// IORING_FILE_INDEX_ALLOC requests automatic allocation of a direct file slot.
const IORING_FILE_INDEX_ALLOC = 0xffffffff

// Additional io_uring opcodes beyond IORING_OP_NOP and IORING_OP_READV in
// iouring.go. See enum io_uring_op in include/uapi/linux/io_uring.h.
const (
	IORING_OP_WRITEV           = 2
	IORING_OP_FSYNC            = 3
	IORING_OP_READ_FIXED       = 4
	IORING_OP_WRITE_FIXED      = 5
	IORING_OP_POLL_ADD         = 6
	IORING_OP_POLL_REMOVE      = 7
	IORING_OP_SYNC_FILE_RANGE  = 8
	IORING_OP_SENDMSG          = 9
	IORING_OP_RECVMSG          = 10
	IORING_OP_TIMEOUT          = 11
	IORING_OP_TIMEOUT_REMOVE   = 12
	IORING_OP_ACCEPT           = 13
	IORING_OP_ASYNC_CANCEL     = 14
	IORING_OP_LINK_TIMEOUT     = 15
	IORING_OP_CONNECT          = 16
	IORING_OP_FALLOCATE        = 17
	IORING_OP_OPENAT           = 18
	IORING_OP_CLOSE            = 19
	IORING_OP_FILES_UPDATE     = 20
	IORING_OP_STATX            = 21
	IORING_OP_READ             = 22
	IORING_OP_WRITE            = 23
	IORING_OP_FADVISE          = 24
	IORING_OP_MADVISE          = 25
	IORING_OP_SEND             = 26
	IORING_OP_RECV             = 27
	IORING_OP_OPENAT2          = 28
	IORING_OP_EPOLL_CTL        = 29
	IORING_OP_SPLICE           = 30
	IORING_OP_PROVIDE_BUFFERS  = 31
	IORING_OP_REMOVE_BUFFERS   = 32
	IORING_OP_TEE              = 33
	IORING_OP_SHUTDOWN         = 34
	IORING_OP_RENAMEAT         = 35
	IORING_OP_UNLINKAT         = 36
	IORING_OP_MKDIRAT          = 37
	IORING_OP_SYMLINKAT        = 38
	IORING_OP_LINKAT           = 39
	IORING_OP_MSG_RING         = 40
	IORING_OP_FSETXATTR        = 41
	IORING_OP_SETXATTR         = 42
	IORING_OP_FGETXATTR        = 43
	IORING_OP_GETXATTR         = 44
	IORING_OP_SOCKET           = 45
	IORING_OP_URING_CMD        = 46
	IORING_OP_SEND_ZC          = 47
	IORING_OP_SENDMSG_ZC       = 48
	IORING_OP_READ_MULTISHOT   = 49
	IORING_OP_WAITID           = 50
	IORING_OP_FUTEX_WAIT       = 51
	IORING_OP_FUTEX_WAKE       = 52
	IORING_OP_FUTEX_WAITV      = 53
	IORING_OP_FIXED_FD_INSTALL = 54
	IORING_OP_FTRUNCATE        = 55
	IORING_OP_BIND             = 56
	IORING_OP_LISTEN           = 57
	IORING_OP_RECV_ZC          = 58
	IORING_OP_EPOLL_WAIT       = 59
	IORING_OP_READV_FIXED      = 60
	IORING_OP_WRITEV_FIXED     = 61
	IORING_OP_PIPE             = 62
	IORING_OP_LAST             = 63
)

// Opcode flags for fsync, timeout, splice, poll, cancel, network, msg_ring,
// and direct descriptor install operations.
const (
	IORING_FSYNC_DATASYNC = 1 << 0

	IORING_TIMEOUT_ABS           = 1 << 0
	IORING_TIMEOUT_UPDATE        = 1 << 1
	IORING_TIMEOUT_BOOTTIME      = 1 << 2
	IORING_TIMEOUT_REALTIME      = 1 << 3
	IORING_LINK_TIMEOUT_UPDATE   = 1 << 4
	IORING_TIMEOUT_ETIME_SUCCESS = 1 << 5
	IORING_TIMEOUT_MULTISHOT     = 1 << 6
	IORING_TIMEOUT_CLOCK_MASK    = IORING_TIMEOUT_BOOTTIME | IORING_TIMEOUT_REALTIME
	IORING_TIMEOUT_UPDATE_MASK   = IORING_TIMEOUT_UPDATE | IORING_LINK_TIMEOUT_UPDATE

	SPLICE_F_FD_IN_FIXED = 1 << 31

	IORING_POLL_ADD_MULTI        = 1 << 0
	IORING_POLL_UPDATE_EVENTS    = 1 << 1
	IORING_POLL_UPDATE_USER_DATA = 1 << 2
	IORING_POLL_ADD_LEVEL        = 1 << 3

	IORING_ASYNC_CANCEL_ALL      = 1 << 0
	IORING_ASYNC_CANCEL_FD       = 1 << 1
	IORING_ASYNC_CANCEL_ANY      = 1 << 2
	IORING_ASYNC_CANCEL_FD_FIXED = 1 << 3
	IORING_ASYNC_CANCEL_USERDATA = 1 << 4
	IORING_ASYNC_CANCEL_OP       = 1 << 5

	IORING_RECVSEND_POLL_FIRST   = 1 << 0
	IORING_RECV_MULTISHOT        = 1 << 1
	IORING_RECVSEND_FIXED_BUF    = 1 << 2
	IORING_SEND_ZC_REPORT_USAGE  = 1 << 3
	IORING_RECVSEND_BUNDLE       = 1 << 4
	IORING_NOTIF_USAGE_ZC_COPIED = 1 << 31

	IORING_ACCEPT_MULTISHOT  = 1 << 0
	IORING_ACCEPT_DONTWAIT   = 1 << 1
	IORING_ACCEPT_POLL_FIRST = 1 << 2

	IORING_MSG_DATA            = 0
	IORING_MSG_SEND_FD         = 1
	IORING_MSG_RING_CQE_SKIP   = 1 << 0
	IORING_MSG_RING_FLAGS_PASS = 1 << 1

	IORING_FIXED_FD_NO_CLOEXEC = 1 << 0
)

// Flags and buffer-ID shift for IOUringCqe.Flags.
// See include/uapi/linux/io_uring.h.
const (
	IORING_CQE_F_BUFFER        = 1 << 0
	IORING_CQE_F_MORE          = 1 << 1
	IORING_CQE_F_SOCK_NONEMPTY = 1 << 2
	IORING_CQE_F_NOTIF         = 1 << 3
	IORING_CQE_F_BUF_MORE      = 1 << 4
	IORING_CQE_BUFFER_SHIFT    = 16
)

// Additional io_uring_register(2) opcodes beyond IORING_REGISTER_FILES in
// iouring.go. See enum io_uring_register_op in include/uapi/linux/io_uring.h.
const (
	IORING_REGISTER_BUFFERS             = 0
	IORING_UNREGISTER_BUFFERS           = 1
	IORING_UNREGISTER_FILES             = 3
	IORING_REGISTER_EVENTFD             = 4
	IORING_UNREGISTER_EVENTFD           = 5
	IORING_REGISTER_FILES_UPDATE        = 6
	IORING_REGISTER_EVENTFD_ASYNC       = 7
	IORING_REGISTER_PROBE               = 8
	IORING_REGISTER_PERSONALITY         = 9
	IORING_UNREGISTER_PERSONALITY       = 10
	IORING_REGISTER_RESTRICTIONS        = 11
	IORING_REGISTER_ENABLE_RINGS        = 12
	IORING_REGISTER_FILES2              = 13
	IORING_REGISTER_FILES_UPDATE2       = 14
	IORING_REGISTER_BUFFERS2            = 15
	IORING_REGISTER_BUFFERS_UPDATE      = 16
	IORING_REGISTER_IOWQ_AFF            = 17
	IORING_UNREGISTER_IOWQ_AFF          = 18
	IORING_REGISTER_IOWQ_MAX_WORKERS    = 19
	IORING_REGISTER_RING_FDS            = 20
	IORING_UNREGISTER_RING_FDS          = 21
	IORING_REGISTER_PBUF_RING           = 22
	IORING_UNREGISTER_PBUF_RING         = 23
	IORING_REGISTER_SYNC_CANCEL         = 24
	IORING_REGISTER_FILE_ALLOC_RANGE    = 25
	IORING_REGISTER_PBUF_STATUS         = 26
	IORING_REGISTER_NAPI                = 27
	IORING_UNREGISTER_NAPI              = 28
	IORING_REGISTER_CLOCK               = 29
	IORING_REGISTER_CLONE_BUFFERS       = 30
	IORING_REGISTER_SEND_MSG_RING       = 31
	IORING_REGISTER_ZCRX_IFQ            = 32
	IORING_REGISTER_RESIZE_RINGS        = 33
	IORING_REGISTER_MEM_REGION          = 34
	IORING_REGISTER_QUERY               = 35
	IORING_REGISTER_LAST                = 36
	IORING_REGISTER_USE_REGISTERED_RING = 1 << 31
)

// Constants for io_uring_register(2) payloads, worker categories,
// restrictions, buffer cloning, and provided buffer rings.
const (
	IO_WQ_BOUND   = 0
	IO_WQ_UNBOUND = 1

	IORING_RSRC_REGISTER_SPARSE = 1 << 0
	IORING_REGISTER_FILES_SKIP  = -2

	IO_URING_OP_SUPPORTED = 1 << 0

	IORING_RESTRICTION_REGISTER_OP        = 0
	IORING_RESTRICTION_SQE_OP             = 1
	IORING_RESTRICTION_SQE_FLAGS_ALLOWED  = 2
	IORING_RESTRICTION_SQE_FLAGS_REQUIRED = 3
	IORING_RESTRICTION_LAST               = 4

	IORING_REGISTER_SRC_REGISTERED = 1 << 0
	IORING_REGISTER_DST_REPLACE    = 1 << 1

	IOU_PBUF_RING_MMAP = 1
	IOU_PBUF_RING_INC  = 2
)

// Constants for futex2 and futex_waitv operations.
// See include/uapi/linux/futex.h.
const (
	FUTEX2_SIZE_U8   = 0x00
	FUTEX2_SIZE_U16  = 0x01
	FUTEX2_SIZE_U32  = 0x02
	FUTEX2_SIZE_U64  = 0x03
	FUTEX2_NUMA      = 0x04
	FUTEX2_MPOL      = 0x08
	FUTEX2_PRIVATE   = FUTEX_PRIVATE_FLAG
	FUTEX2_SIZE_MASK = 0x03
	FUTEX_WAITV_MAX  = 128
)

// OpFlags returns the opcode-specific flags word at byte offset 28 of s.
func (s *IOUringSqe) OpFlags() uint32 {
	return s.specialFlags
}

// Personality returns the personality identifier at byte offset 42 of s.
func (s *IOUringSqe) Personality() uint16 {
	return s.personality
}

// SpliceFDOrFileIndex returns the 32-bit descriptor or slot word at byte
// offset 44 of s.
func (s *IOUringSqe) SpliceFDOrFileIndex() int32 {
	return s.spliceFDOrFileIndex
}

// AddrLen returns the 16-bit socket address length at byte offset 44 of s.
// Both supported guest architectures are little-endian, so addr_len occupies
// the low 16 bits of spliceFDOrFileIndex.
func (s *IOUringSqe) AddrLen() uint16 {
	return uint16(s.spliceFDOrFileIndex)
}

// Addr3 returns the auxiliary 64-bit address field at byte offset 48 of s.
func (s *IOUringSqe) Addr3() uint64 {
	return s.addr3
}

// IOUringGeteventsArg represents struct io_uring_getevents_arg.
type IOUringGeteventsArg struct {
	_           structs.HostLayout
	Sigmask     uint64
	SigmaskSz   uint32
	MinWaitUsec uint32
	Ts          uint64
}

// SizeBytes returns the wire size of IOUringGeteventsArg in bytes.
func (*IOUringGeteventsArg) SizeBytes() int { return 24 }

// MarshalBytes serializes a into dst in little-endian order and returns the
// remaining slice.
func (a *IOUringGeteventsArg) MarshalBytes(dst []byte) []byte {
	_ = dst[23]
	binary.LittleEndian.PutUint64(dst[0:8], a.Sigmask)
	binary.LittleEndian.PutUint32(dst[8:12], a.SigmaskSz)
	binary.LittleEndian.PutUint32(dst[12:16], a.MinWaitUsec)
	binary.LittleEndian.PutUint64(dst[16:24], a.Ts)
	return dst[24:]
}

// UnmarshalBytes decodes a from src in little-endian order and returns the
// remaining slice.
func (a *IOUringGeteventsArg) UnmarshalBytes(src []byte) []byte {
	_ = src[23]
	a.Sigmask = binary.LittleEndian.Uint64(src[0:8])
	a.SigmaskSz = binary.LittleEndian.Uint32(src[8:12])
	a.MinWaitUsec = binary.LittleEndian.Uint32(src[12:16])
	a.Ts = binary.LittleEndian.Uint64(src[16:24])
	return src[24:]
}

// IOUringRsrcRegister represents struct io_uring_rsrc_register.
type IOUringRsrcRegister struct {
	_     structs.HostLayout
	Nr    uint32
	Flags uint32
	Resv2 uint64
	Data  uint64
	Tags  uint64
}

// SizeBytes returns the wire size of IOUringRsrcRegister in bytes.
func (*IOUringRsrcRegister) SizeBytes() int { return 32 }

// MarshalBytes serializes r into dst in little-endian order and returns the
// remaining slice.
func (r *IOUringRsrcRegister) MarshalBytes(dst []byte) []byte {
	_ = dst[31]
	binary.LittleEndian.PutUint32(dst[0:4], r.Nr)
	binary.LittleEndian.PutUint32(dst[4:8], r.Flags)
	binary.LittleEndian.PutUint64(dst[8:16], r.Resv2)
	binary.LittleEndian.PutUint64(dst[16:24], r.Data)
	binary.LittleEndian.PutUint64(dst[24:32], r.Tags)
	return dst[32:]
}

// UnmarshalBytes decodes r from src in little-endian order and returns the
// remaining slice.
func (r *IOUringRsrcRegister) UnmarshalBytes(src []byte) []byte {
	_ = src[31]
	r.Nr = binary.LittleEndian.Uint32(src[0:4])
	r.Flags = binary.LittleEndian.Uint32(src[4:8])
	r.Resv2 = binary.LittleEndian.Uint64(src[8:16])
	r.Data = binary.LittleEndian.Uint64(src[16:24])
	r.Tags = binary.LittleEndian.Uint64(src[24:32])
	return src[32:]
}

// IOUringRsrcUpdate2 represents struct io_uring_rsrc_update2.
type IOUringRsrcUpdate2 struct {
	_      structs.HostLayout
	Offset uint32
	Resv   uint32
	Data   uint64
	Tags   uint64
	Nr     uint32
	Resv2  uint32
}

// SizeBytes returns the wire size of IOUringRsrcUpdate2 in bytes.
func (*IOUringRsrcUpdate2) SizeBytes() int { return 32 }

// MarshalBytes serializes u into dst in little-endian order and returns the
// remaining slice.
func (u *IOUringRsrcUpdate2) MarshalBytes(dst []byte) []byte {
	_ = dst[31]
	binary.LittleEndian.PutUint32(dst[0:4], u.Offset)
	binary.LittleEndian.PutUint32(dst[4:8], u.Resv)
	binary.LittleEndian.PutUint64(dst[8:16], u.Data)
	binary.LittleEndian.PutUint64(dst[16:24], u.Tags)
	binary.LittleEndian.PutUint32(dst[24:28], u.Nr)
	binary.LittleEndian.PutUint32(dst[28:32], u.Resv2)
	return dst[32:]
}

// UnmarshalBytes decodes u from src in little-endian order and returns the
// remaining slice.
func (u *IOUringRsrcUpdate2) UnmarshalBytes(src []byte) []byte {
	_ = src[31]
	u.Offset = binary.LittleEndian.Uint32(src[0:4])
	u.Resv = binary.LittleEndian.Uint32(src[4:8])
	u.Data = binary.LittleEndian.Uint64(src[8:16])
	u.Tags = binary.LittleEndian.Uint64(src[16:24])
	u.Nr = binary.LittleEndian.Uint32(src[24:28])
	u.Resv2 = binary.LittleEndian.Uint32(src[28:32])
	return src[32:]
}

// IOUringFilesUpdate represents struct io_uring_files_update.
type IOUringFilesUpdate struct {
	_      structs.HostLayout
	Offset uint32
	Resv   uint32
	Fds    uint64
}

// SizeBytes returns the wire size of IOUringFilesUpdate in bytes.
func (*IOUringFilesUpdate) SizeBytes() int { return 16 }

// MarshalBytes serializes u into dst in little-endian order and returns the
// remaining slice.
func (u *IOUringFilesUpdate) MarshalBytes(dst []byte) []byte {
	_ = dst[15]
	binary.LittleEndian.PutUint32(dst[0:4], u.Offset)
	binary.LittleEndian.PutUint32(dst[4:8], u.Resv)
	binary.LittleEndian.PutUint64(dst[8:16], u.Fds)
	return dst[16:]
}

// UnmarshalBytes decodes u from src in little-endian order and returns the
// remaining slice.
func (u *IOUringFilesUpdate) UnmarshalBytes(src []byte) []byte {
	_ = src[15]
	u.Offset = binary.LittleEndian.Uint32(src[0:4])
	u.Resv = binary.LittleEndian.Uint32(src[4:8])
	u.Fds = binary.LittleEndian.Uint64(src[8:16])
	return src[16:]
}

// IOUringProbeHeader represents the fixed header of struct io_uring_probe
// preceding the flexible ops array.
type IOUringProbeHeader struct {
	_      structs.HostLayout
	LastOp uint8
	OpsLen uint8
	Resv   uint16
	Resv2  [3]uint32
}

// SizeBytes returns the wire size of IOUringProbeHeader in bytes.
func (*IOUringProbeHeader) SizeBytes() int { return 16 }

// MarshalBytes serializes h into dst in little-endian order and returns the
// remaining slice.
func (h *IOUringProbeHeader) MarshalBytes(dst []byte) []byte {
	_ = dst[15]
	dst[0] = h.LastOp
	dst[1] = h.OpsLen
	binary.LittleEndian.PutUint16(dst[2:4], h.Resv)
	binary.LittleEndian.PutUint32(dst[4:8], h.Resv2[0])
	binary.LittleEndian.PutUint32(dst[8:12], h.Resv2[1])
	binary.LittleEndian.PutUint32(dst[12:16], h.Resv2[2])
	return dst[16:]
}

// UnmarshalBytes decodes h from src in little-endian order and returns the
// remaining slice.
func (h *IOUringProbeHeader) UnmarshalBytes(src []byte) []byte {
	_ = src[15]
	h.LastOp = src[0]
	h.OpsLen = src[1]
	h.Resv = binary.LittleEndian.Uint16(src[2:4])
	h.Resv2[0] = binary.LittleEndian.Uint32(src[4:8])
	h.Resv2[1] = binary.LittleEndian.Uint32(src[8:12])
	h.Resv2[2] = binary.LittleEndian.Uint32(src[12:16])
	return src[16:]
}

// IOUringProbeOp represents struct io_uring_probe_op.
type IOUringProbeOp struct {
	_     structs.HostLayout
	Op    uint8
	Resv  uint8
	Flags uint16
	Resv2 uint32
}

// SizeBytes returns the wire size of IOUringProbeOp in bytes.
func (*IOUringProbeOp) SizeBytes() int { return 8 }

// MarshalBytes serializes o into dst in little-endian order and returns the
// remaining slice.
func (o *IOUringProbeOp) MarshalBytes(dst []byte) []byte {
	_ = dst[7]
	dst[0] = o.Op
	dst[1] = o.Resv
	binary.LittleEndian.PutUint16(dst[2:4], o.Flags)
	binary.LittleEndian.PutUint32(dst[4:8], o.Resv2)
	return dst[8:]
}

// UnmarshalBytes decodes o from src in little-endian order and returns the
// remaining slice.
func (o *IOUringProbeOp) UnmarshalBytes(src []byte) []byte {
	_ = src[7]
	o.Op = src[0]
	o.Resv = src[1]
	o.Flags = binary.LittleEndian.Uint16(src[2:4])
	o.Resv2 = binary.LittleEndian.Uint32(src[4:8])
	return src[8:]
}

// IOUringRestriction represents struct io_uring_restriction. OpOrFlags holds
// the union of register_op, sqe_op, and sqe_flags.
type IOUringRestriction struct {
	_         structs.HostLayout
	Opcode    uint16
	OpOrFlags uint8
	Resv      uint8
	Resv2     [3]uint32
}

// SizeBytes returns the wire size of IOUringRestriction in bytes.
func (*IOUringRestriction) SizeBytes() int { return 16 }

// MarshalBytes serializes r into dst in little-endian order and returns the
// remaining slice.
func (r *IOUringRestriction) MarshalBytes(dst []byte) []byte {
	_ = dst[15]
	binary.LittleEndian.PutUint16(dst[0:2], r.Opcode)
	dst[2] = r.OpOrFlags
	dst[3] = r.Resv
	binary.LittleEndian.PutUint32(dst[4:8], r.Resv2[0])
	binary.LittleEndian.PutUint32(dst[8:12], r.Resv2[1])
	binary.LittleEndian.PutUint32(dst[12:16], r.Resv2[2])
	return dst[16:]
}

// UnmarshalBytes decodes r from src in little-endian order and returns the
// remaining slice.
func (r *IOUringRestriction) UnmarshalBytes(src []byte) []byte {
	_ = src[15]
	r.Opcode = binary.LittleEndian.Uint16(src[0:2])
	r.OpOrFlags = src[2]
	r.Resv = src[3]
	r.Resv2[0] = binary.LittleEndian.Uint32(src[4:8])
	r.Resv2[1] = binary.LittleEndian.Uint32(src[8:12])
	r.Resv2[2] = binary.LittleEndian.Uint32(src[12:16])
	return src[16:]
}

// IOUringBuf represents struct io_uring_buf.
type IOUringBuf struct {
	_    structs.HostLayout
	Addr uint64
	Len  uint32
	Bid  uint16
	Resv uint16
}

// SizeBytes returns the wire size of IOUringBuf in bytes.
func (*IOUringBuf) SizeBytes() int { return 16 }

// MarshalBytes serializes b into dst in little-endian order and returns the
// remaining slice.
func (b *IOUringBuf) MarshalBytes(dst []byte) []byte {
	_ = dst[15]
	binary.LittleEndian.PutUint64(dst[0:8], b.Addr)
	binary.LittleEndian.PutUint32(dst[8:12], b.Len)
	binary.LittleEndian.PutUint16(dst[12:14], b.Bid)
	binary.LittleEndian.PutUint16(dst[14:16], b.Resv)
	return dst[16:]
}

// UnmarshalBytes decodes b from src in little-endian order and returns the
// remaining slice.
func (b *IOUringBuf) UnmarshalBytes(src []byte) []byte {
	_ = src[15]
	b.Addr = binary.LittleEndian.Uint64(src[0:8])
	b.Len = binary.LittleEndian.Uint32(src[8:12])
	b.Bid = binary.LittleEndian.Uint16(src[12:14])
	b.Resv = binary.LittleEndian.Uint16(src[14:16])
	return src[16:]
}

// IOUringBufReg represents struct io_uring_buf_reg.
type IOUringBufReg struct {
	_           structs.HostLayout
	RingAddr    uint64
	RingEntries uint32
	Bgid        uint16
	Flags       uint16
	Resv        [3]uint64
}

// SizeBytes returns the wire size of IOUringBufReg in bytes.
func (*IOUringBufReg) SizeBytes() int { return 40 }

// MarshalBytes serializes r into dst in little-endian order and returns the
// remaining slice.
func (r *IOUringBufReg) MarshalBytes(dst []byte) []byte {
	_ = dst[39]
	binary.LittleEndian.PutUint64(dst[0:8], r.RingAddr)
	binary.LittleEndian.PutUint32(dst[8:12], r.RingEntries)
	binary.LittleEndian.PutUint16(dst[12:14], r.Bgid)
	binary.LittleEndian.PutUint16(dst[14:16], r.Flags)
	binary.LittleEndian.PutUint64(dst[16:24], r.Resv[0])
	binary.LittleEndian.PutUint64(dst[24:32], r.Resv[1])
	binary.LittleEndian.PutUint64(dst[32:40], r.Resv[2])
	return dst[40:]
}

// UnmarshalBytes decodes r from src in little-endian order and returns the
// remaining slice.
func (r *IOUringBufReg) UnmarshalBytes(src []byte) []byte {
	_ = src[39]
	r.RingAddr = binary.LittleEndian.Uint64(src[0:8])
	r.RingEntries = binary.LittleEndian.Uint32(src[8:12])
	r.Bgid = binary.LittleEndian.Uint16(src[12:14])
	r.Flags = binary.LittleEndian.Uint16(src[14:16])
	r.Resv[0] = binary.LittleEndian.Uint64(src[16:24])
	r.Resv[1] = binary.LittleEndian.Uint64(src[24:32])
	r.Resv[2] = binary.LittleEndian.Uint64(src[32:40])
	return src[40:]
}

// IOUringBufStatus represents struct io_uring_buf_status.
type IOUringBufStatus struct {
	_        structs.HostLayout
	BufGroup uint32
	Head     uint32
	Resv     [8]uint32
}

// SizeBytes returns the wire size of IOUringBufStatus in bytes.
func (*IOUringBufStatus) SizeBytes() int { return 40 }

// MarshalBytes serializes s into dst in little-endian order and returns the
// remaining slice.
func (s *IOUringBufStatus) MarshalBytes(dst []byte) []byte {
	_ = dst[39]
	binary.LittleEndian.PutUint32(dst[0:4], s.BufGroup)
	binary.LittleEndian.PutUint32(dst[4:8], s.Head)
	for i, v := range s.Resv {
		off := 8 + i*4
		binary.LittleEndian.PutUint32(dst[off:off+4], v)
	}
	return dst[40:]
}

// UnmarshalBytes decodes s from src in little-endian order and returns the
// remaining slice.
func (s *IOUringBufStatus) UnmarshalBytes(src []byte) []byte {
	_ = src[39]
	s.BufGroup = binary.LittleEndian.Uint32(src[0:4])
	s.Head = binary.LittleEndian.Uint32(src[4:8])
	for i := range s.Resv {
		off := 8 + i*4
		s.Resv[i] = binary.LittleEndian.Uint32(src[off : off+4])
	}
	return src[40:]
}

// IOUringSyncCancelReg represents struct io_uring_sync_cancel_reg.
type IOUringSyncCancelReg struct {
	_       structs.HostLayout
	Addr    uint64
	Fd      int32
	Flags   uint32
	Timeout Timespec
	Opcode  uint8
	Pad     [7]uint8
	Pad2    [3]uint64
}

// SizeBytes returns the wire size of IOUringSyncCancelReg in bytes.
func (*IOUringSyncCancelReg) SizeBytes() int { return 64 }

// MarshalBytes serializes r into dst in little-endian order and returns the
// remaining slice.
func (r *IOUringSyncCancelReg) MarshalBytes(dst []byte) []byte {
	_ = dst[63]
	binary.LittleEndian.PutUint64(dst[0:8], r.Addr)
	binary.LittleEndian.PutUint32(dst[8:12], uint32(r.Fd))
	binary.LittleEndian.PutUint32(dst[12:16], r.Flags)
	binary.LittleEndian.PutUint64(dst[16:24], uint64(r.Timeout.Sec))
	binary.LittleEndian.PutUint64(dst[24:32], uint64(r.Timeout.Nsec))
	dst[32] = r.Opcode
	copy(dst[33:40], r.Pad[:])
	binary.LittleEndian.PutUint64(dst[40:48], r.Pad2[0])
	binary.LittleEndian.PutUint64(dst[48:56], r.Pad2[1])
	binary.LittleEndian.PutUint64(dst[56:64], r.Pad2[2])
	return dst[64:]
}

// UnmarshalBytes decodes r from src in little-endian order and returns the
// remaining slice.
func (r *IOUringSyncCancelReg) UnmarshalBytes(src []byte) []byte {
	_ = src[63]
	r.Addr = binary.LittleEndian.Uint64(src[0:8])
	r.Fd = int32(binary.LittleEndian.Uint32(src[8:12]))
	r.Flags = binary.LittleEndian.Uint32(src[12:16])
	r.Timeout.Sec = int64(binary.LittleEndian.Uint64(src[16:24]))
	r.Timeout.Nsec = int64(binary.LittleEndian.Uint64(src[24:32]))
	r.Opcode = src[32]
	copy(r.Pad[:], src[33:40])
	r.Pad2[0] = binary.LittleEndian.Uint64(src[40:48])
	r.Pad2[1] = binary.LittleEndian.Uint64(src[48:56])
	r.Pad2[2] = binary.LittleEndian.Uint64(src[56:64])
	return src[64:]
}

// IOUringFileIndexRange represents struct io_uring_file_index_range.
type IOUringFileIndexRange struct {
	_    structs.HostLayout
	Off  uint32
	Len  uint32
	Resv uint64
}

// SizeBytes returns the wire size of IOUringFileIndexRange in bytes.
func (*IOUringFileIndexRange) SizeBytes() int { return 16 }

// MarshalBytes serializes r into dst in little-endian order and returns the
// remaining slice.
func (r *IOUringFileIndexRange) MarshalBytes(dst []byte) []byte {
	_ = dst[15]
	binary.LittleEndian.PutUint32(dst[0:4], r.Off)
	binary.LittleEndian.PutUint32(dst[4:8], r.Len)
	binary.LittleEndian.PutUint64(dst[8:16], r.Resv)
	return dst[16:]
}

// UnmarshalBytes decodes r from src in little-endian order and returns the
// remaining slice.
func (r *IOUringFileIndexRange) UnmarshalBytes(src []byte) []byte {
	_ = src[15]
	r.Off = binary.LittleEndian.Uint32(src[0:4])
	r.Len = binary.LittleEndian.Uint32(src[4:8])
	r.Resv = binary.LittleEndian.Uint64(src[8:16])
	return src[16:]
}

// IOUringRecvmsgOut represents struct io_uring_recvmsg_out.
type IOUringRecvmsgOut struct {
	_          structs.HostLayout
	Namelen    uint32
	Controllen uint32
	Payloadlen uint32
	Flags      uint32
}

// SizeBytes returns the wire size of IOUringRecvmsgOut in bytes.
func (*IOUringRecvmsgOut) SizeBytes() int { return 16 }

// MarshalBytes serializes o into dst in little-endian order and returns the
// remaining slice.
func (o *IOUringRecvmsgOut) MarshalBytes(dst []byte) []byte {
	_ = dst[15]
	binary.LittleEndian.PutUint32(dst[0:4], o.Namelen)
	binary.LittleEndian.PutUint32(dst[4:8], o.Controllen)
	binary.LittleEndian.PutUint32(dst[8:12], o.Payloadlen)
	binary.LittleEndian.PutUint32(dst[12:16], o.Flags)
	return dst[16:]
}

// UnmarshalBytes decodes o from src in little-endian order and returns the
// remaining slice.
func (o *IOUringRecvmsgOut) UnmarshalBytes(src []byte) []byte {
	_ = src[15]
	o.Namelen = binary.LittleEndian.Uint32(src[0:4])
	o.Controllen = binary.LittleEndian.Uint32(src[4:8])
	o.Payloadlen = binary.LittleEndian.Uint32(src[8:12])
	o.Flags = binary.LittleEndian.Uint32(src[12:16])
	return src[16:]
}

// IOUringClockRegister represents struct io_uring_clock_register.
type IOUringClockRegister struct {
	_       structs.HostLayout
	ClockID uint32
	Resv    [3]uint32
}

// SizeBytes returns the wire size of IOUringClockRegister in bytes.
func (*IOUringClockRegister) SizeBytes() int { return 16 }

// MarshalBytes serializes c into dst in little-endian order and returns the
// remaining slice.
func (c *IOUringClockRegister) MarshalBytes(dst []byte) []byte {
	_ = dst[15]
	binary.LittleEndian.PutUint32(dst[0:4], c.ClockID)
	binary.LittleEndian.PutUint32(dst[4:8], c.Resv[0])
	binary.LittleEndian.PutUint32(dst[8:12], c.Resv[1])
	binary.LittleEndian.PutUint32(dst[12:16], c.Resv[2])
	return dst[16:]
}

// UnmarshalBytes decodes c from src in little-endian order and returns the
// remaining slice.
func (c *IOUringClockRegister) UnmarshalBytes(src []byte) []byte {
	_ = src[15]
	c.ClockID = binary.LittleEndian.Uint32(src[0:4])
	c.Resv[0] = binary.LittleEndian.Uint32(src[4:8])
	c.Resv[1] = binary.LittleEndian.Uint32(src[8:12])
	c.Resv[2] = binary.LittleEndian.Uint32(src[12:16])
	return src[16:]
}

// IOUringCloneBuffers represents struct io_uring_clone_buffers.
type IOUringCloneBuffers struct {
	_      structs.HostLayout
	SrcFD  uint32
	Flags  uint32
	SrcOff uint32
	DstOff uint32
	Nr     uint32
	Pad    [3]uint32
}

// SizeBytes returns the wire size of IOUringCloneBuffers in bytes.
func (*IOUringCloneBuffers) SizeBytes() int { return 32 }

// MarshalBytes serializes c into dst in little-endian order and returns the
// remaining slice.
func (c *IOUringCloneBuffers) MarshalBytes(dst []byte) []byte {
	_ = dst[31]
	binary.LittleEndian.PutUint32(dst[0:4], c.SrcFD)
	binary.LittleEndian.PutUint32(dst[4:8], c.Flags)
	binary.LittleEndian.PutUint32(dst[8:12], c.SrcOff)
	binary.LittleEndian.PutUint32(dst[12:16], c.DstOff)
	binary.LittleEndian.PutUint32(dst[16:20], c.Nr)
	binary.LittleEndian.PutUint32(dst[20:24], c.Pad[0])
	binary.LittleEndian.PutUint32(dst[24:28], c.Pad[1])
	binary.LittleEndian.PutUint32(dst[28:32], c.Pad[2])
	return dst[32:]
}

// UnmarshalBytes decodes c from src in little-endian order and returns the
// remaining slice.
func (c *IOUringCloneBuffers) UnmarshalBytes(src []byte) []byte {
	_ = src[31]
	c.SrcFD = binary.LittleEndian.Uint32(src[0:4])
	c.Flags = binary.LittleEndian.Uint32(src[4:8])
	c.SrcOff = binary.LittleEndian.Uint32(src[8:12])
	c.DstOff = binary.LittleEndian.Uint32(src[12:16])
	c.Nr = binary.LittleEndian.Uint32(src[16:20])
	c.Pad[0] = binary.LittleEndian.Uint32(src[20:24])
	c.Pad[1] = binary.LittleEndian.Uint32(src[24:28])
	c.Pad[2] = binary.LittleEndian.Uint32(src[28:32])
	return src[32:]
}

// FutexWaitv represents struct futex_waitv from include/uapi/linux/futex.h.
type FutexWaitv struct {
	_        structs.HostLayout
	Val      uint64
	Uaddr    uint64
	Flags    uint32
	Reserved uint32
}

// SizeBytes returns the wire size of FutexWaitv in bytes.
func (*FutexWaitv) SizeBytes() int { return 24 }

// MarshalBytes serializes w into dst in little-endian order and returns the
// remaining slice.
func (w *FutexWaitv) MarshalBytes(dst []byte) []byte {
	_ = dst[23]
	binary.LittleEndian.PutUint64(dst[0:8], w.Val)
	binary.LittleEndian.PutUint64(dst[8:16], w.Uaddr)
	binary.LittleEndian.PutUint32(dst[16:20], w.Flags)
	binary.LittleEndian.PutUint32(dst[20:24], w.Reserved)
	return dst[24:]
}

// UnmarshalBytes decodes w from src in little-endian order and returns the
// remaining slice.
func (w *FutexWaitv) UnmarshalBytes(src []byte) []byte {
	_ = src[23]
	w.Val = binary.LittleEndian.Uint64(src[0:8])
	w.Uaddr = binary.LittleEndian.Uint64(src[8:16])
	w.Flags = binary.LittleEndian.Uint32(src[16:20])
	w.Reserved = binary.LittleEndian.Uint32(src[20:24])
	return src[24:]
}
