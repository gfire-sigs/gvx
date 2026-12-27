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

package loopdev

import (
	"testing"

	"z.gfire.dev/gvx/pkg/errors/linuxerr"
)

// testInfo is the Info that the layout tests encode and decode.
var testInfo = Info{
	Device:    0x0102030405060708,
	Inode:     0x1112131415161718,
	RDevice:   0x2122232425262728,
	Offset:    0x3132333435363738,
	SizeLimit: 0x4142434445464748,
	Number:    0x51525354,
	Flags:     0x61626364,
	FileName:  testFileName("system.img"),
}

// testFileName returns a 64-byte file name field that holds s and then zeros.
func testFileName(s string) [64]byte {
	var b [64]byte
	copy(b[:], s)
	return b
}

// handInfoBytes returns the loop_info64 encoding of testInfo.
// This helper writes every byte by hand. It does not call the code under test.
func handInfoBytes() [232]byte {
	var b [232]byte
	copy(b[0:], []byte{0x08, 0x07, 0x06, 0x05, 0x04, 0x03, 0x02, 0x01})  // device at 0
	copy(b[8:], []byte{0x18, 0x17, 0x16, 0x15, 0x14, 0x13, 0x12, 0x11})  // inode at 8
	copy(b[16:], []byte{0x28, 0x27, 0x26, 0x25, 0x24, 0x23, 0x22, 0x21}) // rdevice at 16
	copy(b[24:], []byte{0x38, 0x37, 0x36, 0x35, 0x34, 0x33, 0x32, 0x31}) // offset at 24
	copy(b[32:], []byte{0x48, 0x47, 0x46, 0x45, 0x44, 0x43, 0x42, 0x41}) // sizelimit at 32
	copy(b[40:], []byte{0x54, 0x53, 0x52, 0x51})                         // number at 40
	copy(b[52:], []byte{0x64, 0x63, 0x62, 0x61})                         // flags at 52
	copy(b[56:], "system.img")                                           // file_name at 56
	return b
}

// handConfigBytes returns a loop_config with fd 3, block size 4096, and the hand-written info.
// This helper writes every byte by hand. It does not call the code under test.
func handConfigBytes() [304]byte {
	var b [304]byte
	copy(b[0:], []byte{0x03, 0x00, 0x00, 0x00}) // fd at 0
	copy(b[4:], []byte{0x00, 0x10, 0x00, 0x00}) // block_size at 4
	info := handInfoBytes()
	copy(b[8:], info[:]) // info at 8
	return b
}

// parseInfoErr returns only the error of ParseInfo.
func parseInfoErr(b []byte) error {
	_, err := ParseInfo(b)
	return err
}

// parseConfigErr returns only the error of ParseConfig.
func parseConfigErr(b []byte) error {
	_, err := ParseConfig(b)
	return err
}

// TestABIParseInfoOffsets decodes hand-written bytes. Each field must come from its offset.
func TestABIParseInfoOffsets(t *testing.T) {
	raw := handInfoBytes()
	got, err := ParseInfo(raw[:])
	if err != nil {
		t.Fatalf("ParseInfo() error = %v, want nil", err)
	}
	if got != testInfo {
		t.Errorf("ParseInfo() = %+v, want %+v", got, testInfo)
	}
}

// TestABIInfoBytesOffsets compares the encoding of testInfo with the hand-written bytes.
func TestABIInfoBytesOffsets(t *testing.T) {
	got := testInfo.Bytes()
	want := handInfoBytes()
	for i := range got {
		if got[i] != want[i] {
			t.Fatalf("Info.Bytes()[%d] = %#x, want %#x", i, got[i], want[i])
		}
	}
}

// TestABIInfoRoundTrip encodes testInfo and decodes the result.
func TestABIInfoRoundTrip(t *testing.T) {
	b := testInfo.Bytes()
	got, err := ParseInfo(b[:])
	if err != nil {
		t.Fatalf("ParseInfo(Bytes()) error = %v, want nil", err)
	}
	if got != testInfo {
		t.Errorf("ParseInfo(Bytes()) = %+v, want %+v", got, testInfo)
	}
}

// TestABIParseConfigOffsets decodes a hand-written loop_config.
func TestABIParseConfigOffsets(t *testing.T) {
	raw := handConfigBytes()
	got, err := ParseConfig(raw[:])
	if err != nil {
		t.Fatalf("ParseConfig() error = %v, want nil", err)
	}
	want := Config{FD: 3, BlockSize: 4096, Info: testInfo}
	if got != want {
		t.Errorf("ParseConfig() = %+v, want %+v", got, want)
	}
}

// TestABIConfigRoundTrip places the encoding of testInfo into a loop_config and decodes it.
// The package has no Config encoder, so the info part comes from Info.Bytes.
func TestABIConfigRoundTrip(t *testing.T) {
	raw := handConfigBytes()
	info := testInfo.Bytes()
	copy(raw[8:], info[:])
	got, err := ParseConfig(raw[:])
	if err != nil {
		t.Fatalf("ParseConfig() error = %v, want nil", err)
	}
	want := Config{FD: 3, BlockSize: 4096, Info: testInfo}
	if got != want {
		t.Errorf("ParseConfig() = %+v, want %+v", got, want)
	}
}

// TestABIErrors verifies the error cases. Each case changes one byte or one length.
func TestABIErrors(t *testing.T) {
	encryptType := handInfoBytes()
	encryptType[44] = 0x01

	offsetTooLarge := handInfoBytes()
	copy(offsetTooLarge[24:], []byte{0, 0, 0, 0, 0, 0, 0, 0x80}) // offset is 1<<63

	sizeLimitTooLarge := handInfoBytes()
	copy(sizeLimitTooLarge[32:], []byte{0, 0, 0, 0, 0, 0, 0, 0x80}) // sizelimit is 1<<63

	reservedFirst := handConfigBytes()
	reservedFirst[240] = 0x01

	reservedLast := handConfigBytes()
	reservedLast[303] = 0x01

	infoOffsetTooLarge := handConfigBytes()
	copy(infoOffsetTooLarge[32:], []byte{0, 0, 0, 0, 0, 0, 0, 0x80}) // info offset is 1<<63

	infoEncryptType := handConfigBytes()
	infoEncryptType[52] = 0x01 // info encrypt_type

	cases := []struct {
		name string
		err  error
		want error
	}{
		{"info shorter than 232 bytes", parseInfoErr(make([]byte, 231)), linuxerr.EINVAL},
		{"info encrypt_type is 1", parseInfoErr(encryptType[:]), linuxerr.EINVAL},
		{"info offset is 1<<63", parseInfoErr(offsetTooLarge[:]), linuxerr.EOVERFLOW},
		{"info sizelimit is 1<<63", parseInfoErr(sizeLimitTooLarge[:]), linuxerr.EOVERFLOW},
		{"config shorter than 304 bytes", parseConfigErr(make([]byte, 303)), linuxerr.EINVAL},
		{"config reserved byte 240 is 1", parseConfigErr(reservedFirst[:]), linuxerr.EINVAL},
		{"config reserved byte 303 is 1", parseConfigErr(reservedLast[:]), linuxerr.EINVAL},
		{"config info offset is 1<<63", parseConfigErr(infoOffsetTooLarge[:]), linuxerr.EOVERFLOW},
		{"config info encrypt_type is 1", parseConfigErr(infoEncryptType[:]), linuxerr.EINVAL},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if tc.err != tc.want {
				t.Errorf("error = %v, want %v", tc.err, tc.want)
			}
		})
	}
}

// TestABIOffsetLimitAccepted verifies the largest offset and sizelimit that ParseInfo accepts.
func TestABIOffsetLimitAccepted(t *testing.T) {
	raw := handInfoBytes()
	copy(raw[24:], []byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f}) // offset is 1<<63-1
	copy(raw[32:], []byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f}) // sizelimit is 1<<63-1
	got, err := ParseInfo(raw[:])
	if err != nil {
		t.Fatalf("ParseInfo() error = %v, want nil", err)
	}
	const largest = 1<<63 - 1
	if got.Offset != largest || got.SizeLimit != largest {
		t.Errorf("Offset = %#x, SizeLimit = %#x, want %#x for both", got.Offset, got.SizeLimit, uint64(largest))
	}
}

// TestABIFileNameStopsAtZero verifies that ParseInfo clears the bytes after the first zero byte.
func TestABIFileNameStopsAtZero(t *testing.T) {
	raw := handInfoBytes()
	name := raw[56:120]
	for i := range name {
		name[i] = 0xff
	}
	copy(name, "dev")
	name[3] = 0x00
	got, err := ParseInfo(raw[:])
	if err != nil {
		t.Fatalf("ParseInfo() error = %v, want nil", err)
	}
	if want := testFileName("dev"); got.FileName != want {
		t.Errorf("FileName = %q, want %q", got.FileName, want)
	}
}

// TestABIFileNameFullKeepsAllBytes verifies that ParseInfo keeps 64 bytes when none is zero.
func TestABIFileNameFullKeepsAllBytes(t *testing.T) {
	raw := handInfoBytes()
	var want [64]byte
	for i := range want {
		want[i] = 0x41
	}
	copy(raw[56:120], want[:])
	got, err := ParseInfo(raw[:])
	if err != nil {
		t.Fatalf("ParseInfo() error = %v, want nil", err)
	}
	if got.FileName != want {
		t.Errorf("FileName = %q, want %q", got.FileName, want)
	}
}

// TestABICapacity verifies the capacity for file sizes, offsets, and limits.
func TestABICapacity(t *testing.T) {
	const maxU64 = 1<<64 - 1
	cases := []struct {
		name                    string
		fileSize, offset, limit uint64
		want                    uint64
	}{
		{"offset beyond the file", 4096, 8192, 0, 0},
		{"offset equal to the file size", 4096, 4096, 0, 0},
		{"offset maximum", maxU64, maxU64, 0, 0},
		{"fewer than 512 bytes left", 1000, 900, 0, 0},
		{"aligned file", 4096, 0, 0, 4096},
		{"offset inside the file", 4096, 512, 0, 3584},
		{"limit zero means no limit", 8192, 0, 0, 8192},
		{"limit below the size", 4096, 0, 1024, 1024},
		{"limit equal to the size", 4096, 0, 4096, 4096},
		{"limit above the size", 4096, 0, 8192, 4096},
		{"limit with an offset", 8192, 1024, 2048, 2048},
		{"limit not a multiple of 512", 4096, 0, 1000, 512},
		{"limit of 511", 4096, 0, 511, 0},
		{"limit of 1023", 4096, 0, 1023, 512},
		{"file of 1023", 1023, 0, 0, 512},
		{"file of 511", 511, 0, 0, 0},
		{"file of 513", 513, 0, 0, 512},
		{"file of 1025", 1025, 0, 0, 1024},
		{"largest file", maxU64, 0, 0, maxU64 - 511},
		{"largest file at offset 1", maxU64, 1, 0, maxU64 - 511},
		{"largest limit", maxU64, 0, 1 << 63, 1 << 63},
		{"largest file at offset 1<<63", maxU64, 1 << 63, 0, 1<<63 - 512},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := Capacity(tc.fileSize, tc.offset, tc.limit); got != tc.want {
				t.Errorf("Capacity(%d, %d, %d) = %d, want %d", tc.fileSize, tc.offset, tc.limit, got, tc.want)
			}
		})
	}
}

// TestABIValidBlockSize verifies which block sizes ValidBlockSize accepts.
func TestABIValidBlockSize(t *testing.T) {
	cases := []struct {
		n    uint32
		want bool
	}{
		{0, false},
		{256, false},
		{512, true},
		{1024, true},
		{2048, true},
		{4096, true},
		{8192, false},
		{513, false},
	}
	for _, tc := range cases {
		if got := ValidBlockSize(tc.n); got != tc.want {
			t.Errorf("ValidBlockSize(%d) = %t, want %t", tc.n, got, tc.want)
		}
	}
}

// TestABIConstants compares the constants with the values of the specification table.
func TestABIConstants(t *testing.T) {
	cases := []struct {
		name      string
		got, want uint32
	}{
		{"LOOP_SET_FD", LOOP_SET_FD, 0x4C00},
		{"LOOP_CLR_FD", LOOP_CLR_FD, 0x4C01},
		{"LOOP_SET_STATUS64", LOOP_SET_STATUS64, 0x4C04},
		{"LOOP_GET_STATUS64", LOOP_GET_STATUS64, 0x4C05},
		{"LOOP_SET_CAPACITY", LOOP_SET_CAPACITY, 0x4C07},
		{"LOOP_SET_DIRECT_IO", LOOP_SET_DIRECT_IO, 0x4C08},
		{"LOOP_SET_BLOCK_SIZE", LOOP_SET_BLOCK_SIZE, 0x4C09},
		{"LOOP_CONFIGURE", LOOP_CONFIGURE, 0x4C0A},
		{"LOOP_CTL_ADD", LOOP_CTL_ADD, 0x4C80},
		{"LOOP_CTL_REMOVE", LOOP_CTL_REMOVE, 0x4C81},
		{"LOOP_CTL_GET_FREE", LOOP_CTL_GET_FREE, 0x4C82},
		{"BLKROSET", BLKROSET, 0x125D},
		{"BLKROGET", BLKROGET, 0x125E},
		{"BLKGETSIZE", BLKGETSIZE, 0x1260},
		{"BLKFLSBUF", BLKFLSBUF, 0x1261},
		{"BLKRASET", BLKRASET, 0x1262},
		{"BLKRAGET", BLKRAGET, 0x1263},
		{"BLKSSZGET", BLKSSZGET, 0x1268},
		{"BLKPBSZGET", BLKPBSZGET, 0x127B},
		{"BLKGETSIZE64", BLKGETSIZE64, 0x80081272},
		{"LO_FLAGS_READ_ONLY", LO_FLAGS_READ_ONLY, 1},
		{"LO_FLAGS_AUTOCLEAR", LO_FLAGS_AUTOCLEAR, 4},
		{"LO_FLAGS_PARTSCAN", LO_FLAGS_PARTSCAN, 8},
		{"LO_FLAGS_DIRECT_IO", LO_FLAGS_DIRECT_IO, 16},
	}
	for _, tc := range cases {
		if tc.got != tc.want {
			t.Errorf("%s = %#x, want %#x", tc.name, tc.got, tc.want)
		}
	}
	if InfoSize != 232 {
		t.Errorf("InfoSize = %d, want 232", InfoSize)
	}
	if ConfigSize != 304 {
		t.Errorf("ConfigSize = %d, want 304", ConfigSize)
	}
}
