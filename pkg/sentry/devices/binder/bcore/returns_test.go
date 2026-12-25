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
	"bytes"
	"encoding/binary"
	"testing"

	"z.gfire.dev/gvx/pkg/abi/linux"
)

// encodeTestTD has a different byte value in each field. A swapped field
// therefore changes the encoded bytes.
var encodeTestTD = linux.BinderTransactionData{
	Target:      0x0102030405060708,
	Cookie:      0x1112131415161718,
	Code:        0x21222324,
	Flags:       0x31323334,
	SenderPID:   0x41424344,
	SenderEUID:  0x51525354,
	DataSize:    0x6162636465666768,
	OffsetsSize: 0x7172737475767778,
	Buffer:      0x8182838485868788,
	Offsets:     0x9192939495969798,
}

// encodeTestSecctx is the security label pointer for the 76-byte return.
const encodeTestSecctx = 0xa1a2a3a4a5a6a7a8

// encodeTestTransaction is the 68-byte BR_TRANSACTION of encodeTestTD.
var encodeTestTransaction = []byte{
	0x02, 0x72, 0x40, 0x80, // code BR_TRANSACTION 0x80407202
	0x08, 0x07, 0x06, 0x05, 0x04, 0x03, 0x02, 0x01, // Target
	0x18, 0x17, 0x16, 0x15, 0x14, 0x13, 0x12, 0x11, // Cookie
	0x24, 0x23, 0x22, 0x21, // Code
	0x34, 0x33, 0x32, 0x31, // Flags
	0x44, 0x43, 0x42, 0x41, // SenderPID
	0x54, 0x53, 0x52, 0x51, // SenderEUID
	0x68, 0x67, 0x66, 0x65, 0x64, 0x63, 0x62, 0x61, // DataSize
	0x78, 0x77, 0x76, 0x75, 0x74, 0x73, 0x72, 0x71, // OffsetsSize
	0x88, 0x87, 0x86, 0x85, 0x84, 0x83, 0x82, 0x81, // Buffer
	0x98, 0x97, 0x96, 0x95, 0x94, 0x93, 0x92, 0x91, // Offsets
}

// encodeTestSecCtx is the 76-byte BR_TRANSACTION_SEC_CTX of encodeTestTD
// and encodeTestSecctx.
var encodeTestSecCtx = []byte{
	0x02, 0x72, 0x48, 0x80, // code BR_TRANSACTION_SEC_CTX 0x80487202
	0x08, 0x07, 0x06, 0x05, 0x04, 0x03, 0x02, 0x01, // Target
	0x18, 0x17, 0x16, 0x15, 0x14, 0x13, 0x12, 0x11, // Cookie
	0x24, 0x23, 0x22, 0x21, // Code
	0x34, 0x33, 0x32, 0x31, // Flags
	0x44, 0x43, 0x42, 0x41, // SenderPID
	0x54, 0x53, 0x52, 0x51, // SenderEUID
	0x68, 0x67, 0x66, 0x65, 0x64, 0x63, 0x62, 0x61, // DataSize
	0x78, 0x77, 0x76, 0x75, 0x74, 0x73, 0x72, 0x71, // OffsetsSize
	0x88, 0x87, 0x86, 0x85, 0x84, 0x83, 0x82, 0x81, // Buffer
	0x98, 0x97, 0x96, 0x95, 0x94, 0x93, 0x92, 0x91, // Offsets
	0xa8, 0xa7, 0xa6, 0xa5, 0xa4, 0xa3, 0xa2, 0xa1, // secctx
}

func TestEncodeCode(t *testing.T) {
	got := encodeCode(uint32(linux.BR_OK))
	want := []byte{0x01, 0x72, 0x00, 0x00}
	if !bytes.Equal(got, want) {
		t.Errorf("encodeCode(BR_OK) = % x, want % x", got, want)
	}
}

func TestEncodePtrCookie(t *testing.T) {
	got := encodePtrCookie(uint32(linux.BR_INCREFS), 0x1122334455667788, 0x0102030405060708)
	want := []byte{
		0x07, 0x72, 0x10, 0x80, // code BR_INCREFS 0x80107207
		0x88, 0x77, 0x66, 0x55, 0x44, 0x33, 0x22, 0x11, // ptr
		0x08, 0x07, 0x06, 0x05, 0x04, 0x03, 0x02, 0x01, // cookie
	}
	if !bytes.Equal(got, want) {
		t.Errorf("encodePtrCookie(BR_INCREFS) = % x, want % x", got, want)
	}
}

func TestEncodeCookie(t *testing.T) {
	got := encodeCookie(uint32(linux.BR_DEAD_BINDER), 0x0102030405060708)
	want := []byte{
		0x0f, 0x72, 0x08, 0x80, // code BR_DEAD_BINDER 0x8008720f
		0x08, 0x07, 0x06, 0x05, 0x04, 0x03, 0x02, 0x01, // cookie
	}
	if !bytes.Equal(got, want) {
		t.Errorf("encodeCookie(BR_DEAD_BINDER) = % x, want % x", got, want)
	}
}

func TestEncodeTransaction(t *testing.T) {
	got := encodeTransaction(uint32(linux.BR_TRANSACTION), encodeTestTD, encodeTestSecctx)
	if len(got) != 68 {
		t.Fatalf("len(encodeTransaction(BR_TRANSACTION)) = %d, want 68", len(got))
	}
	if !bytes.Equal(got, encodeTestTransaction) {
		t.Errorf("encodeTransaction(BR_TRANSACTION) = % x, want % x", got, encodeTestTransaction)
	}

	got = encodeTransaction(uint32(linux.BR_TRANSACTION_SEC_CTX), encodeTestTD, encodeTestSecctx)
	if len(got) != 76 {
		t.Fatalf("len(encodeTransaction(BR_TRANSACTION_SEC_CTX)) = %d, want 76", len(got))
	}
	if !bytes.Equal(got, encodeTestSecCtx) {
		t.Errorf("encodeTransaction(BR_TRANSACTION_SEC_CTX) = % x, want % x", got, encodeTestSecCtx)
	}
}

func TestEncodeSizes(t *testing.T) {
	// Each row is a return of the ABI table, except BR_ERROR. BR_ERROR has
	// a payload of 4 bytes and no encoder, so it is left out.
	tests := []struct {
		name string
		code uint32
	}{
		{"BR_OK", uint32(linux.BR_OK)},
		{"BR_TRANSACTION", uint32(linux.BR_TRANSACTION)},
		{"BR_TRANSACTION_SEC_CTX", uint32(linux.BR_TRANSACTION_SEC_CTX)},
		{"BR_REPLY", uint32(linux.BR_REPLY)},
		{"BR_DEAD_REPLY", uint32(linux.BR_DEAD_REPLY)},
		{"BR_TRANSACTION_COMPLETE", uint32(linux.BR_TRANSACTION_COMPLETE)},
		{"BR_INCREFS", uint32(linux.BR_INCREFS)},
		{"BR_ACQUIRE", uint32(linux.BR_ACQUIRE)},
		{"BR_RELEASE", uint32(linux.BR_RELEASE)},
		{"BR_DECREFS", uint32(linux.BR_DECREFS)},
		{"BR_NOOP", uint32(linux.BR_NOOP)},
		{"BR_SPAWN_LOOPER", uint32(linux.BR_SPAWN_LOOPER)},
		{"BR_DEAD_BINDER", uint32(linux.BR_DEAD_BINDER)},
		{"BR_CLEAR_DEATH_NOTIFICATION_DONE", uint32(linux.BR_CLEAR_DEATH_NOTIFICATION_DONE)},
		{"BR_FAILED_REPLY", uint32(linux.BR_FAILED_REPLY)},
		{"BR_FROZEN_REPLY", uint32(linux.BR_FROZEN_REPLY)},
		{"BR_ONEWAY_SPAM_SUSPECT", uint32(linux.BR_ONEWAY_SPAM_SUSPECT)},
		{"BR_TRANSACTION_PENDING_FROZEN", uint32(linux.BR_TRANSACTION_PENDING_FROZEN)},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			payload := (tc.code >> 16) & 0x3fff
			var got []byte
			switch payload {
			case 0:
				got = encodeCode(tc.code)
			case 8:
				got = encodeCookie(tc.code, 3)
			case 16:
				got = encodePtrCookie(tc.code, 1, 2)
			case 64, 72:
				got = encodeTransaction(tc.code, encodeTestTD, 0)
			default:
				t.Fatalf("no encoder for payload %d of %s", payload, tc.name)
			}
			if want := 4 + int(payload); len(got) != want {
				t.Errorf("len(encode %s) = %d, want %d", tc.name, len(got), want)
			}
		})
	}
}

func TestEncodeMaxItem(t *testing.T) {
	if MaxItem != 76 {
		t.Errorf("MaxItem = %d, want 76", MaxItem)
	}
	got := encodeTransaction(uint32(linux.BR_TRANSACTION_SEC_CTX), encodeTestTD, encodeTestSecctx)
	if len(got) != MaxItem {
		t.Errorf("len of the largest return = %d, want MaxItem = %d", len(got), MaxItem)
	}
}

func TestEncodeRoundTrip(t *testing.T) {
	codes := []uint32{
		uint32(linux.BR_TRANSACTION),
		uint32(linux.BR_REPLY),
		uint32(linux.BR_TRANSACTION_SEC_CTX),
	}
	for _, code := range codes {
		got := encodeTransaction(code, encodeTestTD, encodeTestSecctx)
		if c := binary.LittleEndian.Uint32(got[0:4]); c != code {
			t.Errorf("code = %#x, want %#x", c, code)
		}
		if td := decodeTransactionData(got[4:68]); td != encodeTestTD {
			t.Errorf("code %#x: decoded %+v, want %+v", code, td, encodeTestTD)
		}
		if code == uint32(linux.BR_TRANSACTION_SEC_CTX) {
			if s := binary.LittleEndian.Uint64(got[68:76]); s != encodeTestSecctx {
				t.Errorf("secctx = %#x, want %#x", s, uint64(encodeTestSecctx))
			}
		}
	}
}
