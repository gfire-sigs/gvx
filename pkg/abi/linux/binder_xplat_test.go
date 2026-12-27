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
	"testing"
)

// TestBinderABISizes checks the wire size of each binder structure.
// binary.Size has no padding, so it returns the packed size.
func TestBinderABISizes(t *testing.T) {
	tests := []struct {
		name  string
		value any
		want  int
	}{
		{"BinderWriteRead", BinderWriteRead{}, 48},
		{"BinderTransactionData", BinderTransactionData{}, 64},
		{"FlatBinderObject", FlatBinderObject{}, 24},
		{"BinderNodeDebugInfo", BinderNodeDebugInfo{}, 24},
		{"BinderNodeInfoForRef", BinderNodeInfoForRef{}, 24},
		{"BinderFreezeInfo", BinderFreezeInfo{}, 12},
		{"BinderFrozenStatusInfo", BinderFrozenStatusInfo{}, 12},
		{"BinderExtendedError", BinderExtendedError{}, 12},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := binary.Size(tc.value); got != tc.want {
				t.Errorf("binary.Size(%s) = %d, want %d", tc.name, got, tc.want)
			}
		})
	}
}

// TestBinderIoctlEncoding checks the payload size and the type byte of each
// ioctl, command, and return. Bits 16 to 29 hold the payload size. Bits 8 to
// 15 hold the type byte: 0x62 for ioctls, 0x63 for commands, 0x72 for returns.
// The expected payload sizes are written by hand from the argument structure
// of each ioctl and from the payload column of the command and return tables.
func TestBinderIoctlEncoding(t *testing.T) {
	tests := []struct {
		name    string
		value   uint32
		payload uint32
		typ     uint32
	}{
		// Ioctls.
		{"BINDER_WRITE_READ", BINDER_WRITE_READ, 48, 0x62},
		{"BINDER_SET_MAX_THREADS", BINDER_SET_MAX_THREADS, 4, 0x62},
		{"BINDER_SET_IDLE_TIMEOUT", BINDER_SET_IDLE_TIMEOUT, 8, 0x62},
		{"BINDER_SET_IDLE_PRIORITY", BINDER_SET_IDLE_PRIORITY, 4, 0x62},
		{"BINDER_SET_CONTEXT_MGR", BINDER_SET_CONTEXT_MGR, 4, 0x62},
		{"BINDER_THREAD_EXIT", BINDER_THREAD_EXIT, 4, 0x62},
		{"BINDER_VERSION", BINDER_VERSION, 4, 0x62},
		{"BINDER_GET_NODE_DEBUG_INFO", BINDER_GET_NODE_DEBUG_INFO, 24, 0x62},
		{"BINDER_GET_NODE_INFO_FOR_REF", BINDER_GET_NODE_INFO_FOR_REF, 24, 0x62},
		{"BINDER_SET_CONTEXT_MGR_EXT", BINDER_SET_CONTEXT_MGR_EXT, 24, 0x62},
		{"BINDER_FREEZE", BINDER_FREEZE, 12, 0x62},
		{"BINDER_GET_FROZEN_INFO", BINDER_GET_FROZEN_INFO, 12, 0x62},
		{"BINDER_ENABLE_ONEWAY_SPAM_DETECTION", BINDER_ENABLE_ONEWAY_SPAM_DETECTION, 4, 0x62},
		{"BINDER_GET_EXTENDED_ERROR", BINDER_GET_EXTENDED_ERROR, 12, 0x62},
		{"BINDER_CTL_ADD", BINDER_CTL_ADD, 264, 0x62},

		// Commands.
		{"BC_TRANSACTION", BC_TRANSACTION, 64, 0x63},
		{"BC_REPLY", BC_REPLY, 64, 0x63},
		{"BC_ACQUIRE_RESULT", BC_ACQUIRE_RESULT, 4, 0x63},
		{"BC_FREE_BUFFER", BC_FREE_BUFFER, 8, 0x63},
		{"BC_INCREFS", BC_INCREFS, 4, 0x63},
		{"BC_ACQUIRE", BC_ACQUIRE, 4, 0x63},
		{"BC_RELEASE", BC_RELEASE, 4, 0x63},
		{"BC_DECREFS", BC_DECREFS, 4, 0x63},
		{"BC_INCREFS_DONE", BC_INCREFS_DONE, 16, 0x63},
		{"BC_ACQUIRE_DONE", BC_ACQUIRE_DONE, 16, 0x63},
		{"BC_ATTEMPT_ACQUIRE", BC_ATTEMPT_ACQUIRE, 8, 0x63},
		{"BC_REGISTER_LOOPER", BC_REGISTER_LOOPER, 0, 0x63},
		{"BC_ENTER_LOOPER", BC_ENTER_LOOPER, 0, 0x63},
		{"BC_EXIT_LOOPER", BC_EXIT_LOOPER, 0, 0x63},
		{"BC_REQUEST_DEATH_NOTIFICATION", BC_REQUEST_DEATH_NOTIFICATION, 12, 0x63},
		{"BC_CLEAR_DEATH_NOTIFICATION", BC_CLEAR_DEATH_NOTIFICATION, 12, 0x63},
		{"BC_DEAD_BINDER_DONE", BC_DEAD_BINDER_DONE, 8, 0x63},
		{"BC_TRANSACTION_SG", BC_TRANSACTION_SG, 72, 0x63},
		{"BC_REPLY_SG", BC_REPLY_SG, 72, 0x63},

		// Returns.
		{"BR_ERROR", BR_ERROR, 4, 0x72},
		{"BR_OK", BR_OK, 0, 0x72},
		{"BR_TRANSACTION", BR_TRANSACTION, 64, 0x72},
		{"BR_TRANSACTION_SEC_CTX", BR_TRANSACTION_SEC_CTX, 72, 0x72},
		{"BR_REPLY", BR_REPLY, 64, 0x72},
		{"BR_DEAD_REPLY", BR_DEAD_REPLY, 0, 0x72},
		{"BR_TRANSACTION_COMPLETE", BR_TRANSACTION_COMPLETE, 0, 0x72},
		{"BR_INCREFS", BR_INCREFS, 16, 0x72},
		{"BR_ACQUIRE", BR_ACQUIRE, 16, 0x72},
		{"BR_RELEASE", BR_RELEASE, 16, 0x72},
		{"BR_DECREFS", BR_DECREFS, 16, 0x72},
		{"BR_NOOP", BR_NOOP, 0, 0x72},
		{"BR_SPAWN_LOOPER", BR_SPAWN_LOOPER, 0, 0x72},
		{"BR_DEAD_BINDER", BR_DEAD_BINDER, 8, 0x72},
		{"BR_CLEAR_DEATH_NOTIFICATION_DONE", BR_CLEAR_DEATH_NOTIFICATION_DONE, 8, 0x72},
		{"BR_FAILED_REPLY", BR_FAILED_REPLY, 0, 0x72},
		{"BR_FROZEN_REPLY", BR_FROZEN_REPLY, 0, 0x72},
		{"BR_ONEWAY_SPAM_SUSPECT", BR_ONEWAY_SPAM_SUSPECT, 0, 0x72},
		{"BR_TRANSACTION_PENDING_FROZEN", BR_TRANSACTION_PENDING_FROZEN, 0, 0x72},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := (tc.value >> 16) & 0x3fff; got != tc.payload {
				t.Errorf("%s payload bits = %d, want %d", tc.name, got, tc.payload)
			}
			if got := (tc.value >> 8) & 0xff; got != tc.typ {
				t.Errorf("%s type bits = %#x, want %#x", tc.name, got, tc.typ)
			}
		})
	}
}
