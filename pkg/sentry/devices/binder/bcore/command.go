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

package bcore

import (
	"encoding/binary"
	"errors"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
)

// Command is one decoded BC command.
type Command struct {
	Code   uint32
	Handle uint32                      // reference and death commands
	Ptr    uint64                      // BC_FREE_BUFFER, *_DONE, BC_DEAD_BINDER_DONE
	Cookie uint64                      // *_DONE and death commands
	TD     linux.BinderTransactionData // transactions and replies
	Extra  uint64                      // the _SG commands
}

// ErrShort means that the buffer ends inside the command.
var ErrShort = errors.New("binder: short command")

// commandPayload gives the payload size of each command that a process
// writes. A code without a row is unknown or refused. BC_ACQUIRE_RESULT
// and BC_ATTEMPT_ACQUIRE are refused, so they have no row.
var commandPayload = map[uint32]int{
	uint32(linux.BC_TRANSACTION):                64,
	uint32(linux.BC_REPLY):                      64,
	uint32(linux.BC_FREE_BUFFER):                8,
	uint32(linux.BC_INCREFS):                    4,
	uint32(linux.BC_ACQUIRE):                    4,
	uint32(linux.BC_RELEASE):                    4,
	uint32(linux.BC_DECREFS):                    4,
	uint32(linux.BC_INCREFS_DONE):               16,
	uint32(linux.BC_ACQUIRE_DONE):               16,
	uint32(linux.BC_REGISTER_LOOPER):            0,
	uint32(linux.BC_ENTER_LOOPER):               0,
	uint32(linux.BC_EXIT_LOOPER):                0,
	uint32(linux.BC_REQUEST_DEATH_NOTIFICATION): 12,
	uint32(linux.BC_CLEAR_DEATH_NOTIFICATION):   12,
	uint32(linux.BC_DEAD_BINDER_DONE):           8,
	uint32(linux.BC_TRANSACTION_SG):             72,
	uint32(linux.BC_REPLY_SG):                   72,
}

// DecodeCommand decodes the first command of b. It returns the used bytes.
// An unknown or refused code gives linuxerr.EINVAL. A buffer that ends
// inside the command gives ErrShort. An error returns Command{} and 0.
func DecodeCommand(b []byte) (Command, int, error) {
	if len(b) < 4 {
		return Command{}, 0, ErrShort
	}
	code := binary.LittleEndian.Uint32(b)
	size, ok := commandPayload[code]
	if !ok {
		return Command{}, 0, linuxerr.EINVAL
	}
	if len(b) < 4+size {
		return Command{}, 0, ErrShort
	}
	p := b[4 : 4+size]
	c := Command{Code: code}
	switch code {
	case uint32(linux.BC_TRANSACTION), uint32(linux.BC_REPLY):
		c.TD = decodeTransactionData(p)
	case uint32(linux.BC_TRANSACTION_SG), uint32(linux.BC_REPLY_SG):
		c.TD = decodeTransactionData(p[:64])
		c.Extra = binary.LittleEndian.Uint64(p[64:72])
	case uint32(linux.BC_FREE_BUFFER), uint32(linux.BC_DEAD_BINDER_DONE):
		c.Ptr = binary.LittleEndian.Uint64(p[0:8])
	case uint32(linux.BC_INCREFS), uint32(linux.BC_ACQUIRE), uint32(linux.BC_RELEASE), uint32(linux.BC_DECREFS):
		c.Handle = binary.LittleEndian.Uint32(p[0:4])
	case uint32(linux.BC_INCREFS_DONE), uint32(linux.BC_ACQUIRE_DONE):
		c.Ptr = binary.LittleEndian.Uint64(p[0:8])
		c.Cookie = binary.LittleEndian.Uint64(p[8:16])
	case uint32(linux.BC_REQUEST_DEATH_NOTIFICATION), uint32(linux.BC_CLEAR_DEATH_NOTIFICATION):
		c.Handle = binary.LittleEndian.Uint32(p[0:4])
		c.Cookie = binary.LittleEndian.Uint64(p[4:12])
	}
	// The looper commands have no payload, so they set no field.
	return c, 4 + size, nil
}

// decodeTransactionData reads the 64-byte binder_transaction_data layout.
// The caller passes at least 64 bytes.
func decodeTransactionData(p []byte) linux.BinderTransactionData {
	le := binary.LittleEndian
	return linux.BinderTransactionData{
		Target:      le.Uint64(p[0:8]),
		Cookie:      le.Uint64(p[8:16]),
		Code:        le.Uint32(p[16:20]),
		Flags:       le.Uint32(p[20:24]),
		SenderPID:   le.Uint32(p[24:28]),
		SenderEUID:  le.Uint32(p[28:32]),
		DataSize:    le.Uint64(p[32:40]),
		OffsetsSize: le.Uint64(p[40:48]),
		Buffer:      le.Uint64(p[48:56]),
		Offsets:     le.Uint64(p[56:64]),
	}
}
