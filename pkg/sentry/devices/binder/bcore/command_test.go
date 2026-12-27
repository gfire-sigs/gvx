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
	"errors"
	"testing"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
)

// decodeRow is one valid command with its exact bytes and its fields.
type decodeRow struct {
	name string
	in   []byte
	want Command
	used int
}

// sampleTDBytes is a 64-byte binder_transaction_data in little-endian order.
var sampleTDBytes = []byte{
	0x08, 0x07, 0x06, 0x05, 0x04, 0x03, 0x02, 0x01, // Target 0x0102030405060708
	0x18, 0x17, 0x16, 0x15, 0x14, 0x13, 0x12, 0x11, // Cookie 0x1112131415161718
	0x07, 0x00, 0x00, 0x00, // Code 7
	0x01, 0x00, 0x00, 0x00, // Flags 1
	0x2a, 0x00, 0x00, 0x00, // SenderPID 42
	0xe8, 0x03, 0x00, 0x00, // SenderEUID 1000
	0x10, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // DataSize 16
	0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // OffsetsSize 8
	0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, // Buffer 0x10000
	0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, // Offsets 0x20000
}

// sampleTD holds the fields of sampleTDBytes.
var sampleTD = linux.BinderTransactionData{
	Target:      0x0102030405060708,
	Cookie:      0x1112131415161718,
	Code:        7,
	Flags:       1,
	SenderPID:   42,
	SenderEUID:  1000,
	DataSize:    16,
	OffsetsSize: 8,
	Buffer:      0x10000,
	Offsets:     0x20000,
}

// sampleExtraBytes is the Extra field of a _SG command: 64 bytes.
var sampleExtraBytes = []byte{0x40, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00}

// decodeRows lists one valid command of each code that a process writes.
var decodeRows = []decodeRow{
	{
		name: "BC_TRANSACTION",
		in:   append([]byte{0x00, 0x63, 0x40, 0x40}, sampleTDBytes...),
		want: Command{Code: 0x40406300, TD: sampleTD},
		used: 68,
	},
	{
		name: "BC_REPLY",
		in:   append([]byte{0x01, 0x63, 0x40, 0x40}, sampleTDBytes...),
		want: Command{Code: 0x40406301, TD: sampleTD},
		used: 68,
	},
	{
		name: "BC_TRANSACTION_SG",
		in:   append(append([]byte{0x11, 0x63, 0x48, 0x40}, sampleTDBytes...), sampleExtraBytes...),
		want: Command{Code: 0x40486311, TD: sampleTD, Extra: 0x40},
		used: 76,
	},
	{
		name: "BC_REPLY_SG",
		in:   append(append([]byte{0x12, 0x63, 0x48, 0x40}, sampleTDBytes...), sampleExtraBytes...),
		want: Command{Code: 0x40486312, TD: sampleTD, Extra: 0x40},
		used: 76,
	},
	{
		name: "BC_FREE_BUFFER",
		in:   []byte{0x03, 0x63, 0x08, 0x40, 0x00, 0x00, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00},
		want: Command{Code: 0x40086303, Ptr: 0x30000},
		used: 12,
	},
	{
		name: "BC_INCREFS",
		in:   []byte{0x04, 0x63, 0x04, 0x40, 0x03, 0x00, 0x00, 0x00},
		want: Command{Code: 0x40046304, Handle: 3},
		used: 8,
	},
	{
		name: "BC_ACQUIRE",
		in:   []byte{0x05, 0x63, 0x04, 0x40, 0x05, 0x00, 0x00, 0x00},
		want: Command{Code: 0x40046305, Handle: 5},
		used: 8,
	},
	{
		name: "BC_RELEASE",
		in:   []byte{0x06, 0x63, 0x04, 0x40, 0x02, 0x00, 0x00, 0x00},
		want: Command{Code: 0x40046306, Handle: 2},
		used: 8,
	},
	{
		name: "BC_DECREFS",
		in:   []byte{0x07, 0x63, 0x04, 0x40, 0x04, 0x00, 0x00, 0x00},
		want: Command{Code: 0x40046307, Handle: 4},
		used: 8,
	},
	{
		name: "BC_INCREFS_DONE",
		in: []byte{
			0x08, 0x63, 0x10, 0x40,
			0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00, // Ptr 0x40000
			0x08, 0x07, 0x06, 0x05, 0x04, 0x03, 0x02, 0x01, // Cookie 0x0102030405060708
		},
		want: Command{Code: 0x40106308, Ptr: 0x40000, Cookie: 0x0102030405060708},
		used: 20,
	},
	{
		name: "BC_ACQUIRE_DONE",
		in: []byte{
			0x09, 0x63, 0x10, 0x40,
			0x00, 0x00, 0x05, 0x00, 0x00, 0x00, 0x00, 0x00, // Ptr 0x50000
			0x18, 0x17, 0x16, 0x15, 0x14, 0x13, 0x12, 0x11, // Cookie 0x1112131415161718
		},
		want: Command{Code: 0x40106309, Ptr: 0x50000, Cookie: 0x1112131415161718},
		used: 20,
	},
	{
		name: "BC_REGISTER_LOOPER",
		in:   []byte{0x0b, 0x63, 0x00, 0x00},
		want: Command{Code: 0x0000630b},
		used: 4,
	},
	{
		name: "BC_ENTER_LOOPER",
		in:   []byte{0x0c, 0x63, 0x00, 0x00},
		want: Command{Code: 0x0000630c},
		used: 4,
	},
	{
		name: "BC_EXIT_LOOPER",
		in:   []byte{0x0d, 0x63, 0x00, 0x00},
		want: Command{Code: 0x0000630d},
		used: 4,
	},
	{
		name: "BC_REQUEST_DEATH_NOTIFICATION",
		in: []byte{
			0x0e, 0x63, 0x0c, 0x40,
			0x09, 0x00, 0x00, 0x00, // Handle 9
			0x88, 0x77, 0x66, 0x55, 0x44, 0x33, 0x22, 0x11, // Cookie 0x1122334455667788
		},
		want: Command{Code: 0x400c630e, Handle: 9, Cookie: 0x1122334455667788},
		used: 16,
	},
	{
		name: "BC_CLEAR_DEATH_NOTIFICATION",
		in: []byte{
			0x0f, 0x63, 0x0c, 0x40,
			0x09, 0x00, 0x00, 0x00, // Handle 9
			0x88, 0x77, 0x66, 0x55, 0x44, 0x33, 0x22, 0x11, // Cookie 0x1122334455667788
		},
		want: Command{Code: 0x400c630f, Handle: 9, Cookie: 0x1122334455667788},
		used: 16,
	},
	{
		name: "BC_DEAD_BINDER_DONE",
		in:   []byte{0x10, 0x63, 0x08, 0x40, 0x00, 0x00, 0x06, 0x00, 0x00, 0x00, 0x00, 0x00},
		want: Command{Code: 0x40086310, Ptr: 0x60000},
		used: 12,
	},
}

// refusedRows lists codes that DecodeCommand must reject with EINVAL.
// Each row has one short input, so the code check runs before the size check.
var refusedRows = []struct {
	name string
	in   []byte
}{
	{name: "BC_ACQUIRE_RESULT full", in: []byte{0x02, 0x63, 0x04, 0x40, 0x01, 0x00, 0x00, 0x00}},
	{name: "BC_ACQUIRE_RESULT code only", in: []byte{0x02, 0x63, 0x04, 0x40}},
	{name: "BC_ATTEMPT_ACQUIRE full", in: []byte{0x0a, 0x63, 0x08, 0x40, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00}},
	{name: "BC_ATTEMPT_ACQUIRE code only", in: []byte{0x0a, 0x63, 0x08, 0x40}},
	{name: "code 0", in: []byte{0x00, 0x00, 0x00, 0x00}},
	{name: "unknown code", in: []byte{0x78, 0x56, 0x34, 0x12}},
	{name: "BR_OK is not a write code", in: []byte{0x01, 0x72, 0x00, 0x00}},
}

func TestDecodeCommandRows(t *testing.T) {
	for _, r := range decodeRows {
		t.Run(r.name, func(t *testing.T) {
			got, used, err := DecodeCommand(r.in)
			if err != nil {
				t.Fatalf("DecodeCommand() error = %v, want nil", err)
			}
			if got != r.want || used != r.used {
				t.Fatalf("DecodeCommand() = %+v, %d; want %+v, %d", got, used, r.want, r.used)
			}
		})
	}
}

func TestDecodeShortPrefixes(t *testing.T) {
	for _, r := range decodeRows {
		for n := 0; n < len(r.in); n++ {
			got, used, err := DecodeCommand(r.in[:n])
			if err != ErrShort || got != (Command{}) || used != 0 {
				t.Fatalf("%s: DecodeCommand(in[:%d]) = %+v, %d, %v; want Command{}, 0, ErrShort", r.name, n, got, used, err)
			}
		}
	}
}

func TestDecodeRefusedCodes(t *testing.T) {
	for _, r := range refusedRows {
		got, used, err := DecodeCommand(r.in)
		if !errors.Is(err, linuxerr.EINVAL) || got != (Command{}) || used != 0 {
			t.Errorf("%s: DecodeCommand() = %+v, %d, %v; want Command{}, 0, EINVAL", r.name, got, used, err)
		}
	}
}

func TestDecodeSequence(t *testing.T) {
	// BC_REGISTER_LOOPER, then BC_INCREFS of handle 3, then BC_FREE_BUFFER of 0x30000.
	buf := []byte{
		0x0b, 0x63, 0x00, 0x00,
		0x04, 0x63, 0x04, 0x40, 0x03, 0x00, 0x00, 0x00,
		0x03, 0x63, 0x08, 0x40, 0x00, 0x00, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00,
	}
	want := []Command{
		{Code: 0x0000630b},
		{Code: 0x40046304, Handle: 3},
		{Code: 0x40086303, Ptr: 0x30000},
	}
	used := []int{4, 8, 12}
	for i := range want {
		got, n, err := DecodeCommand(buf)
		if err != nil || got != want[i] || n != used[i] {
			t.Fatalf("command %d: DecodeCommand() = %+v, %d, %v; want %+v, %d, nil", i, got, n, err, want[i], used[i])
		}
		buf = buf[n:]
	}
	if len(buf) != 0 {
		t.Fatalf("%d bytes left after three commands, want 0", len(buf))
	}
}

func FuzzDecodeCommand(f *testing.F) {
	for _, r := range decodeRows {
		f.Add(r.in)
	}
	for _, r := range refusedRows {
		f.Add(r.in)
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		got, used, err := DecodeCommand(b)
		if err != nil {
			if got != (Command{}) || used != 0 {
				t.Fatalf("DecodeCommand(%x) error %v returned %+v, %d; want Command{}, 0", b, err, got, used)
			}
			return
		}
		if used < 4 || used > len(b) {
			t.Fatalf("DecodeCommand(%x) used = %d, want 4 <= used <= %d", b, used, len(b))
		}
	})
}
