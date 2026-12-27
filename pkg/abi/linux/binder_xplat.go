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

// Binder protocol numbers and structures. Each constant is a literal from
// the binder protocol tables. The tests check the encoding of each value.

// Binder ioctl numbers.
const (
	BINDER_WRITE_READ                   = 0xc0306201
	BINDER_SET_IDLE_TIMEOUT             = 0x40086203
	BINDER_SET_MAX_THREADS              = 0x40046205
	BINDER_SET_IDLE_PRIORITY            = 0x40046206
	BINDER_SET_CONTEXT_MGR              = 0x40046207
	BINDER_THREAD_EXIT                  = 0x40046208
	BINDER_VERSION                      = 0xc0046209
	BINDER_GET_NODE_DEBUG_INFO          = 0xc018620b
	BINDER_GET_NODE_INFO_FOR_REF        = 0xc018620c
	BINDER_SET_CONTEXT_MGR_EXT          = 0x4018620d
	BINDER_FREEZE                       = 0x400c620e
	BINDER_GET_FROZEN_INFO              = 0xc00c620f
	BINDER_ENABLE_ONEWAY_SPAM_DETECTION = 0x40046210
	BINDER_GET_EXTENDED_ERROR           = 0xc00c6211
	BINDER_CTL_ADD                      = 0xc1086201
)

// BINDER_CURRENT_PROTOCOL_VERSION is the binder protocol version.
const BINDER_CURRENT_PROTOCOL_VERSION = 8

// Binder command codes that a process writes to the driver.
const (
	BC_TRANSACTION                = 0x40406300
	BC_REPLY                      = 0x40406301
	BC_ACQUIRE_RESULT             = 0x40046302
	BC_FREE_BUFFER                = 0x40086303
	BC_INCREFS                    = 0x40046304
	BC_ACQUIRE                    = 0x40046305
	BC_RELEASE                    = 0x40046306
	BC_DECREFS                    = 0x40046307
	BC_INCREFS_DONE               = 0x40106308
	BC_ACQUIRE_DONE               = 0x40106309
	BC_ATTEMPT_ACQUIRE            = 0x4008630a
	BC_REGISTER_LOOPER            = 0x0000630b
	BC_ENTER_LOOPER               = 0x0000630c
	BC_EXIT_LOOPER                = 0x0000630d
	BC_REQUEST_DEATH_NOTIFICATION = 0x400c630e
	BC_CLEAR_DEATH_NOTIFICATION   = 0x400c630f
	BC_DEAD_BINDER_DONE           = 0x40086310
	BC_TRANSACTION_SG             = 0x40486311
	BC_REPLY_SG                   = 0x40486312
)

// Binder return codes that the driver writes to a process.
const (
	BR_ERROR                         = 0x80047200
	BR_OK                            = 0x00007201
	BR_TRANSACTION                   = 0x80407202
	BR_TRANSACTION_SEC_CTX           = 0x80487202
	BR_REPLY                         = 0x80407203
	BR_DEAD_REPLY                    = 0x00007205
	BR_TRANSACTION_COMPLETE          = 0x00007206
	BR_INCREFS                       = 0x80107207
	BR_ACQUIRE                       = 0x80107208
	BR_RELEASE                       = 0x80107209
	BR_DECREFS                       = 0x8010720a
	BR_NOOP                          = 0x0000720c
	BR_SPAWN_LOOPER                  = 0x0000720d
	BR_DEAD_BINDER                   = 0x8008720f
	BR_CLEAR_DEATH_NOTIFICATION_DONE = 0x80087210
	BR_FAILED_REPLY                  = 0x00007211
	BR_FROZEN_REPLY                  = 0x00007212
	BR_ONEWAY_SPAM_SUSPECT           = 0x00007213
	BR_TRANSACTION_PENDING_FROZEN    = 0x00007214
)

// Binder object types in a transaction buffer.
const (
	BINDER_TYPE_BINDER      = 0x73622a85
	BINDER_TYPE_WEAK_BINDER = 0x77622a85
	BINDER_TYPE_HANDLE      = 0x73682a85
	BINDER_TYPE_WEAK_HANDLE = 0x77682a85
	BINDER_TYPE_FD          = 0x66642a85
	BINDER_TYPE_FDA         = 0x66646185
	BINDER_TYPE_PTR         = 0x70742a85
)

// Binder object and buffer flags.
const (
	BINDER_BUFFER_FLAG_HAS_PARENT     = 0x01
	FLAT_BINDER_FLAG_ACCEPTS_FDS      = 0x100
	FLAT_BINDER_FLAG_TXN_SECURITY_CTX = 0x1000
)

// Binder transaction flags.
const (
	TF_ONE_WAY    = 0x01
	TF_ACCEPT_FDS = 0x10
	TF_UPDATE_TXN = 0x40
)

// BINDERFS_SUPER_MAGIC is the file system magic number of binderfs.
const BINDERFS_SUPER_MAGIC = 0x6c6f6f70

// BinderWriteRead is the argument of BINDER_WRITE_READ.
type BinderWriteRead struct {
	WriteSize     uint64
	WriteConsumed uint64
	WriteBuffer   uint64
	ReadSize      uint64
	ReadConsumed  uint64
	ReadBuffer    uint64
}

// BinderTransactionData is the body of a transaction command or return.
type BinderTransactionData struct {
	Target      uint64
	Cookie      uint64
	Code        uint32
	Flags       uint32
	SenderPID   uint32
	SenderEUID  uint32
	DataSize    uint64
	OffsetsSize uint64
	Buffer      uint64
	Offsets     uint64
}

// FlatBinderObject is a binder object or a handle in a transaction buffer.
type FlatBinderObject struct {
	Type   uint32
	Flags  uint32
	Binder uint64
	Cookie uint64
}

// BinderNodeDebugInfo is the argument of BINDER_GET_NODE_DEBUG_INFO.
type BinderNodeDebugInfo struct {
	Ptr       uint64
	Cookie    uint64
	HasStrong uint32
	HasWeak   uint32
}

// BinderNodeInfoForRef is the argument of BINDER_GET_NODE_INFO_FOR_REF.
type BinderNodeInfoForRef struct {
	Handle uint32
	Strong uint32
	Weak   uint32
	R1     uint32
	R2     uint32
	R3     uint32
}

// BinderFreezeInfo is the argument of BINDER_FREEZE.
type BinderFreezeInfo struct {
	PID       uint32
	Enable    uint32
	TimeoutMS uint32
}

// BinderFrozenStatusInfo is the argument of BINDER_GET_FROZEN_INFO.
type BinderFrozenStatusInfo struct {
	PID       uint32
	SyncRecv  uint32
	AsyncRecv uint32
}

// BinderExtendedError is the argument of BINDER_GET_EXTENDED_ERROR.
type BinderExtendedError struct {
	ID      uint32
	Command uint32
	Param   int32
}
