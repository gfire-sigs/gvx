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
	"bytes"
	"encoding/binary"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"unsafe"
)

type uapiField struct {
	Name   string `json:"name"`
	Offset int    `json:"offset"`
	Size   int    `json:"size"`
}

type uapiStruct struct {
	Size   int         `json:"size"`
	Fields []uapiField `json:"fields"`
}

type ioUringUAPISpec struct {
	KernelTag       string                `json:"kernel_tag"`
	Sources         []string              `json:"sources"`
	Constants       map[string]uint64     `json:"constants"`
	SignedConstants map[string]int64      `json:"signed_constants"`
	Structs         map[string]uapiStruct `json:"structs"`
}

func loadIOUringUAPISpec(t *testing.T) ioUringUAPISpec {
	t.Helper()
	path := filepath.Join("testdata", "iouring_uapi.json")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	var spec ioUringUAPISpec
	if err := json.Unmarshal(raw, &spec); err != nil {
		t.Fatalf("decode %s: %v", path, err)
	}
	if spec.KernelTag == "" {
		t.Fatalf("%s: empty kernel_tag", path)
	}
	return spec
}

type byteMarshaler interface {
	SizeBytes() int
	MarshalBytes(dst []byte) []byte
	UnmarshalBytes(src []byte) []byte
}

type goFieldLayout struct {
	uapiName string
	offset   uintptr
	size     uintptr
}

type layoutCase struct {
	uapiName string
	goSize   uintptr
	fields   []goFieldLayout
	sample   byteMarshaler
	zero     func() byteMarshaler
	wantWire func() []byte
}

func TestIOUringLayoutsMatchUAPI(t *testing.T) {
	spec := loadIOUringUAPISpec(t)

	var (
		getevents  IOUringGeteventsArg
		rsrcReg    IOUringRsrcRegister
		rsrcUpd2   IOUringRsrcUpdate2
		filesUpd   IOUringFilesUpdate
		probeHdr   IOUringProbeHeader
		probeOp    IOUringProbeOp
		restrict   IOUringRestriction
		bufEntry   IOUringBuf
		bufReg     IOUringBufReg
		bufStatus  IOUringBufStatus
		syncCancel IOUringSyncCancelReg
		fileRange  IOUringFileIndexRange
		recvOut    IOUringRecvmsgOut
		clockReg   IOUringClockRegister
		cloneBufs  IOUringCloneBuffers
		futexWaitv FutexWaitv
	)

	cases := []layoutCase{
		{
			uapiName: "io_uring_getevents_arg",
			goSize:   unsafe.Sizeof(getevents),
			fields: []goFieldLayout{
				{"sigmask", unsafe.Offsetof(getevents.Sigmask), unsafe.Sizeof(getevents.Sigmask)},
				{"sigmask_sz", unsafe.Offsetof(getevents.SigmaskSz), unsafe.Sizeof(getevents.SigmaskSz)},
				{"min_wait_usec", unsafe.Offsetof(getevents.MinWaitUsec), unsafe.Sizeof(getevents.MinWaitUsec)},
				{"ts", unsafe.Offsetof(getevents.Ts), unsafe.Sizeof(getevents.Ts)},
			},
			sample: &IOUringGeteventsArg{
				Sigmask:     0x0102030405060708,
				SigmaskSz:   0x11121314,
				MinWaitUsec: 0x21222324,
				Ts:          0x3132333435363738,
			},
			zero: func() byteMarshaler { return &IOUringGeteventsArg{} },
			wantWire: func() []byte {
				b := make([]byte, 24)
				binary.LittleEndian.PutUint64(b[0:8], 0x0102030405060708)
				binary.LittleEndian.PutUint32(b[8:12], 0x11121314)
				binary.LittleEndian.PutUint32(b[12:16], 0x21222324)
				binary.LittleEndian.PutUint64(b[16:24], 0x3132333435363738)
				return b
			},
		},
		{
			uapiName: "io_uring_rsrc_register",
			goSize:   unsafe.Sizeof(rsrcReg),
			fields: []goFieldLayout{
				{"nr", unsafe.Offsetof(rsrcReg.Nr), unsafe.Sizeof(rsrcReg.Nr)},
				{"flags", unsafe.Offsetof(rsrcReg.Flags), unsafe.Sizeof(rsrcReg.Flags)},
				{"resv2", unsafe.Offsetof(rsrcReg.Resv2), unsafe.Sizeof(rsrcReg.Resv2)},
				{"data", unsafe.Offsetof(rsrcReg.Data), unsafe.Sizeof(rsrcReg.Data)},
				{"tags", unsafe.Offsetof(rsrcReg.Tags), unsafe.Sizeof(rsrcReg.Tags)},
			},
			sample: &IOUringRsrcRegister{
				Nr:    0x01020304,
				Flags: 0x11121314,
				Resv2: 0x2122232425262728,
				Data:  0x3132333435363738,
				Tags:  0x4142434445464748,
			},
			zero: func() byteMarshaler { return &IOUringRsrcRegister{} },
			wantWire: func() []byte {
				b := make([]byte, 32)
				binary.LittleEndian.PutUint32(b[0:4], 0x01020304)
				binary.LittleEndian.PutUint32(b[4:8], 0x11121314)
				binary.LittleEndian.PutUint64(b[8:16], 0x2122232425262728)
				binary.LittleEndian.PutUint64(b[16:24], 0x3132333435363738)
				binary.LittleEndian.PutUint64(b[24:32], 0x4142434445464748)
				return b
			},
		},
		{
			uapiName: "io_uring_rsrc_update2",
			goSize:   unsafe.Sizeof(rsrcUpd2),
			fields: []goFieldLayout{
				{"offset", unsafe.Offsetof(rsrcUpd2.Offset), unsafe.Sizeof(rsrcUpd2.Offset)},
				{"resv", unsafe.Offsetof(rsrcUpd2.Resv), unsafe.Sizeof(rsrcUpd2.Resv)},
				{"data", unsafe.Offsetof(rsrcUpd2.Data), unsafe.Sizeof(rsrcUpd2.Data)},
				{"tags", unsafe.Offsetof(rsrcUpd2.Tags), unsafe.Sizeof(rsrcUpd2.Tags)},
				{"nr", unsafe.Offsetof(rsrcUpd2.Nr), unsafe.Sizeof(rsrcUpd2.Nr)},
				{"resv2", unsafe.Offsetof(rsrcUpd2.Resv2), unsafe.Sizeof(rsrcUpd2.Resv2)},
			},
			sample: &IOUringRsrcUpdate2{
				Offset: 0x01020304,
				Resv:   0x11121314,
				Data:   0x2122232425262728,
				Tags:   0x3132333435363738,
				Nr:     0x41424344,
				Resv2:  0x51525354,
			},
			zero: func() byteMarshaler { return &IOUringRsrcUpdate2{} },
			wantWire: func() []byte {
				b := make([]byte, 32)
				binary.LittleEndian.PutUint32(b[0:4], 0x01020304)
				binary.LittleEndian.PutUint32(b[4:8], 0x11121314)
				binary.LittleEndian.PutUint64(b[8:16], 0x2122232425262728)
				binary.LittleEndian.PutUint64(b[16:24], 0x3132333435363738)
				binary.LittleEndian.PutUint32(b[24:28], 0x41424344)
				binary.LittleEndian.PutUint32(b[28:32], 0x51525354)
				return b
			},
		},
		{
			uapiName: "io_uring_files_update",
			goSize:   unsafe.Sizeof(filesUpd),
			fields: []goFieldLayout{
				{"offset", unsafe.Offsetof(filesUpd.Offset), unsafe.Sizeof(filesUpd.Offset)},
				{"resv", unsafe.Offsetof(filesUpd.Resv), unsafe.Sizeof(filesUpd.Resv)},
				{"fds", unsafe.Offsetof(filesUpd.Fds), unsafe.Sizeof(filesUpd.Fds)},
			},
			sample: &IOUringFilesUpdate{
				Offset: 0x01020304,
				Resv:   0x11121314,
				Fds:    0x2122232425262728,
			},
			zero: func() byteMarshaler { return &IOUringFilesUpdate{} },
			wantWire: func() []byte {
				b := make([]byte, 16)
				binary.LittleEndian.PutUint32(b[0:4], 0x01020304)
				binary.LittleEndian.PutUint32(b[4:8], 0x11121314)
				binary.LittleEndian.PutUint64(b[8:16], 0x2122232425262728)
				return b
			},
		},
		{
			uapiName: "io_uring_probe",
			goSize:   unsafe.Sizeof(probeHdr),
			fields: []goFieldLayout{
				{"last_op", unsafe.Offsetof(probeHdr.LastOp), unsafe.Sizeof(probeHdr.LastOp)},
				{"ops_len", unsafe.Offsetof(probeHdr.OpsLen), unsafe.Sizeof(probeHdr.OpsLen)},
				{"resv", unsafe.Offsetof(probeHdr.Resv), unsafe.Sizeof(probeHdr.Resv)},
				{"resv2", unsafe.Offsetof(probeHdr.Resv2), unsafe.Sizeof(probeHdr.Resv2)},
			},
			sample: &IOUringProbeHeader{
				LastOp: 0x3e,
				OpsLen: 0x3f,
				Resv:   0x1234,
				Resv2:  [3]uint32{0x11121314, 0x21222324, 0x31323334},
			},
			zero: func() byteMarshaler { return &IOUringProbeHeader{} },
			wantWire: func() []byte {
				b := make([]byte, 16)
				b[0] = 0x3e
				b[1] = 0x3f
				binary.LittleEndian.PutUint16(b[2:4], 0x1234)
				binary.LittleEndian.PutUint32(b[4:8], 0x11121314)
				binary.LittleEndian.PutUint32(b[8:12], 0x21222324)
				binary.LittleEndian.PutUint32(b[12:16], 0x31323334)
				return b
			},
		},
		{
			uapiName: "io_uring_probe_op",
			goSize:   unsafe.Sizeof(probeOp),
			fields: []goFieldLayout{
				{"op", unsafe.Offsetof(probeOp.Op), unsafe.Sizeof(probeOp.Op)},
				{"resv", unsafe.Offsetof(probeOp.Resv), unsafe.Sizeof(probeOp.Resv)},
				{"flags", unsafe.Offsetof(probeOp.Flags), unsafe.Sizeof(probeOp.Flags)},
				{"resv2", unsafe.Offsetof(probeOp.Resv2), unsafe.Sizeof(probeOp.Resv2)},
			},
			sample: &IOUringProbeOp{
				Op:    0x2a,
				Resv:  0x55,
				Flags: 0x0102,
				Resv2: 0x11223344,
			},
			zero: func() byteMarshaler { return &IOUringProbeOp{} },
			wantWire: func() []byte {
				b := make([]byte, 8)
				b[0] = 0x2a
				b[1] = 0x55
				binary.LittleEndian.PutUint16(b[2:4], 0x0102)
				binary.LittleEndian.PutUint32(b[4:8], 0x11223344)
				return b
			},
		},
		{
			uapiName: "io_uring_restriction",
			goSize:   unsafe.Sizeof(restrict),
			fields: []goFieldLayout{
				{"opcode", unsafe.Offsetof(restrict.Opcode), unsafe.Sizeof(restrict.Opcode)},
				{"register_op", unsafe.Offsetof(restrict.OpOrFlags), unsafe.Sizeof(restrict.OpOrFlags)},
				{"resv", unsafe.Offsetof(restrict.Resv), unsafe.Sizeof(restrict.Resv)},
				{"resv2", unsafe.Offsetof(restrict.Resv2), unsafe.Sizeof(restrict.Resv2)},
			},
			sample: &IOUringRestriction{
				Opcode:    0x0102,
				OpOrFlags: 0x1f,
				Resv:      0x2f,
				Resv2:     [3]uint32{0x11121314, 0x21222324, 0x31323334},
			},
			zero: func() byteMarshaler { return &IOUringRestriction{} },
			wantWire: func() []byte {
				b := make([]byte, 16)
				binary.LittleEndian.PutUint16(b[0:2], 0x0102)
				b[2] = 0x1f
				b[3] = 0x2f
				binary.LittleEndian.PutUint32(b[4:8], 0x11121314)
				binary.LittleEndian.PutUint32(b[8:12], 0x21222324)
				binary.LittleEndian.PutUint32(b[12:16], 0x31323334)
				return b
			},
		},
		{
			uapiName: "io_uring_buf",
			goSize:   unsafe.Sizeof(bufEntry),
			fields: []goFieldLayout{
				{"addr", unsafe.Offsetof(bufEntry.Addr), unsafe.Sizeof(bufEntry.Addr)},
				{"len", unsafe.Offsetof(bufEntry.Len), unsafe.Sizeof(bufEntry.Len)},
				{"bid", unsafe.Offsetof(bufEntry.Bid), unsafe.Sizeof(bufEntry.Bid)},
				{"resv", unsafe.Offsetof(bufEntry.Resv), unsafe.Sizeof(bufEntry.Resv)},
			},
			sample: &IOUringBuf{
				Addr: 0x0102030405060708,
				Len:  0x11121314,
				Bid:  0x2122,
				Resv: 0x3132,
			},
			zero: func() byteMarshaler { return &IOUringBuf{} },
			wantWire: func() []byte {
				b := make([]byte, 16)
				binary.LittleEndian.PutUint64(b[0:8], 0x0102030405060708)
				binary.LittleEndian.PutUint32(b[8:12], 0x11121314)
				binary.LittleEndian.PutUint16(b[12:14], 0x2122)
				binary.LittleEndian.PutUint16(b[14:16], 0x3132)
				return b
			},
		},
		{
			uapiName: "io_uring_buf_reg",
			goSize:   unsafe.Sizeof(bufReg),
			fields: []goFieldLayout{
				{"ring_addr", unsafe.Offsetof(bufReg.RingAddr), unsafe.Sizeof(bufReg.RingAddr)},
				{"ring_entries", unsafe.Offsetof(bufReg.RingEntries), unsafe.Sizeof(bufReg.RingEntries)},
				{"bgid", unsafe.Offsetof(bufReg.Bgid), unsafe.Sizeof(bufReg.Bgid)},
				{"flags", unsafe.Offsetof(bufReg.Flags), unsafe.Sizeof(bufReg.Flags)},
				{"resv", unsafe.Offsetof(bufReg.Resv), unsafe.Sizeof(bufReg.Resv)},
			},
			sample: &IOUringBufReg{
				RingAddr:    0x0102030405060708,
				RingEntries: 0x11121314,
				Bgid:        0x2122,
				Flags:       0x3132,
				Resv:        [3]uint64{0x4142434445464748, 0x5152535455565758, 0x6162636465666768},
			},
			zero: func() byteMarshaler { return &IOUringBufReg{} },
			wantWire: func() []byte {
				b := make([]byte, 40)
				binary.LittleEndian.PutUint64(b[0:8], 0x0102030405060708)
				binary.LittleEndian.PutUint32(b[8:12], 0x11121314)
				binary.LittleEndian.PutUint16(b[12:14], 0x2122)
				binary.LittleEndian.PutUint16(b[14:16], 0x3132)
				binary.LittleEndian.PutUint64(b[16:24], 0x4142434445464748)
				binary.LittleEndian.PutUint64(b[24:32], 0x5152535455565758)
				binary.LittleEndian.PutUint64(b[32:40], 0x6162636465666768)
				return b
			},
		},
		{
			uapiName: "io_uring_buf_status",
			goSize:   unsafe.Sizeof(bufStatus),
			fields: []goFieldLayout{
				{"buf_group", unsafe.Offsetof(bufStatus.BufGroup), unsafe.Sizeof(bufStatus.BufGroup)},
				{"head", unsafe.Offsetof(bufStatus.Head), unsafe.Sizeof(bufStatus.Head)},
				{"resv", unsafe.Offsetof(bufStatus.Resv), unsafe.Sizeof(bufStatus.Resv)},
			},
			sample: &IOUringBufStatus{
				BufGroup: 0x01020304,
				Head:     0x11121314,
				Resv: [8]uint32{
					0x21222324, 0x31323334, 0x41424344, 0x51525354,
					0x61626364, 0x71727374, 0x81828384, 0x91929394,
				},
			},
			zero: func() byteMarshaler { return &IOUringBufStatus{} },
			wantWire: func() []byte {
				b := make([]byte, 40)
				binary.LittleEndian.PutUint32(b[0:4], 0x01020304)
				binary.LittleEndian.PutUint32(b[4:8], 0x11121314)
				for i := range 8 {
					v := uint32(0x21222324) + uint32(i)*0x10101010
					binary.LittleEndian.PutUint32(b[8+i*4:12+i*4], v)
				}
				return b
			},
		},
		{
			uapiName: "io_uring_sync_cancel_reg",
			goSize:   unsafe.Sizeof(syncCancel),
			fields: []goFieldLayout{
				{"addr", unsafe.Offsetof(syncCancel.Addr), unsafe.Sizeof(syncCancel.Addr)},
				{"fd", unsafe.Offsetof(syncCancel.Fd), unsafe.Sizeof(syncCancel.Fd)},
				{"flags", unsafe.Offsetof(syncCancel.Flags), unsafe.Sizeof(syncCancel.Flags)},
				{"timeout", unsafe.Offsetof(syncCancel.Timeout), unsafe.Sizeof(syncCancel.Timeout)},
				{"opcode", unsafe.Offsetof(syncCancel.Opcode), unsafe.Sizeof(syncCancel.Opcode)},
				{"pad", unsafe.Offsetof(syncCancel.Pad), unsafe.Sizeof(syncCancel.Pad)},
				{"pad2", unsafe.Offsetof(syncCancel.Pad2), unsafe.Sizeof(syncCancel.Pad2)},
			},
			sample: &IOUringSyncCancelReg{
				Addr:    0x0102030405060708,
				Fd:      -17,
				Flags:   0x11121314,
				Timeout: Timespec{Sec: 0x2122232425262728, Nsec: 0x3132333435363738},
				Opcode:  0x2b,
				Pad:     [7]uint8{0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47},
				Pad2:    [3]uint64{0x5152535455565758, 0x6162636465666768, 0x7172737475767778},
			},
			zero: func() byteMarshaler { return &IOUringSyncCancelReg{} },
			wantWire: func() []byte {
				b := make([]byte, 64)
				binary.LittleEndian.PutUint64(b[0:8], 0x0102030405060708)
				fd := int32(-17)
				binary.LittleEndian.PutUint32(b[8:12], uint32(fd))
				binary.LittleEndian.PutUint32(b[12:16], 0x11121314)
				binary.LittleEndian.PutUint64(b[16:24], 0x2122232425262728)
				binary.LittleEndian.PutUint64(b[24:32], 0x3132333435363738)
				b[32] = 0x2b
				copy(b[33:40], []byte{0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47})
				binary.LittleEndian.PutUint64(b[40:48], 0x5152535455565758)
				binary.LittleEndian.PutUint64(b[48:56], 0x6162636465666768)
				binary.LittleEndian.PutUint64(b[56:64], 0x7172737475767778)
				return b
			},
		},
		{
			uapiName: "io_uring_file_index_range",
			goSize:   unsafe.Sizeof(fileRange),
			fields: []goFieldLayout{
				{"off", unsafe.Offsetof(fileRange.Off), unsafe.Sizeof(fileRange.Off)},
				{"len", unsafe.Offsetof(fileRange.Len), unsafe.Sizeof(fileRange.Len)},
				{"resv", unsafe.Offsetof(fileRange.Resv), unsafe.Sizeof(fileRange.Resv)},
			},
			sample: &IOUringFileIndexRange{
				Off:  0x01020304,
				Len:  0x11121314,
				Resv: 0x2122232425262728,
			},
			zero: func() byteMarshaler { return &IOUringFileIndexRange{} },
			wantWire: func() []byte {
				b := make([]byte, 16)
				binary.LittleEndian.PutUint32(b[0:4], 0x01020304)
				binary.LittleEndian.PutUint32(b[4:8], 0x11121314)
				binary.LittleEndian.PutUint64(b[8:16], 0x2122232425262728)
				return b
			},
		},
		{
			uapiName: "io_uring_recvmsg_out",
			goSize:   unsafe.Sizeof(recvOut),
			fields: []goFieldLayout{
				{"namelen", unsafe.Offsetof(recvOut.Namelen), unsafe.Sizeof(recvOut.Namelen)},
				{"controllen", unsafe.Offsetof(recvOut.Controllen), unsafe.Sizeof(recvOut.Controllen)},
				{"payloadlen", unsafe.Offsetof(recvOut.Payloadlen), unsafe.Sizeof(recvOut.Payloadlen)},
				{"flags", unsafe.Offsetof(recvOut.Flags), unsafe.Sizeof(recvOut.Flags)},
			},
			sample: &IOUringRecvmsgOut{
				Namelen:    0x01020304,
				Controllen: 0x11121314,
				Payloadlen: 0x21222324,
				Flags:      0x31323334,
			},
			zero: func() byteMarshaler { return &IOUringRecvmsgOut{} },
			wantWire: func() []byte {
				b := make([]byte, 16)
				binary.LittleEndian.PutUint32(b[0:4], 0x01020304)
				binary.LittleEndian.PutUint32(b[4:8], 0x11121314)
				binary.LittleEndian.PutUint32(b[8:12], 0x21222324)
				binary.LittleEndian.PutUint32(b[12:16], 0x31323334)
				return b
			},
		},
		{
			uapiName: "io_uring_clock_register",
			goSize:   unsafe.Sizeof(clockReg),
			fields: []goFieldLayout{
				{"clockid", unsafe.Offsetof(clockReg.ClockID), unsafe.Sizeof(clockReg.ClockID)},
				{"__resv", unsafe.Offsetof(clockReg.Resv), unsafe.Sizeof(clockReg.Resv)},
			},
			sample: &IOUringClockRegister{
				ClockID: 0x01020304,
				Resv:    [3]uint32{0x11121314, 0x21222324, 0x31323334},
			},
			zero: func() byteMarshaler { return &IOUringClockRegister{} },
			wantWire: func() []byte {
				b := make([]byte, 16)
				binary.LittleEndian.PutUint32(b[0:4], 0x01020304)
				binary.LittleEndian.PutUint32(b[4:8], 0x11121314)
				binary.LittleEndian.PutUint32(b[8:12], 0x21222324)
				binary.LittleEndian.PutUint32(b[12:16], 0x31323334)
				return b
			},
		},
		{
			uapiName: "io_uring_clone_buffers",
			goSize:   unsafe.Sizeof(cloneBufs),
			fields: []goFieldLayout{
				{"src_fd", unsafe.Offsetof(cloneBufs.SrcFD), unsafe.Sizeof(cloneBufs.SrcFD)},
				{"flags", unsafe.Offsetof(cloneBufs.Flags), unsafe.Sizeof(cloneBufs.Flags)},
				{"src_off", unsafe.Offsetof(cloneBufs.SrcOff), unsafe.Sizeof(cloneBufs.SrcOff)},
				{"dst_off", unsafe.Offsetof(cloneBufs.DstOff), unsafe.Sizeof(cloneBufs.DstOff)},
				{"nr", unsafe.Offsetof(cloneBufs.Nr), unsafe.Sizeof(cloneBufs.Nr)},
				{"pad", unsafe.Offsetof(cloneBufs.Pad), unsafe.Sizeof(cloneBufs.Pad)},
			},
			sample: &IOUringCloneBuffers{
				SrcFD:  0x01020304,
				Flags:  0x11121314,
				SrcOff: 0x21222324,
				DstOff: 0x31323334,
				Nr:     0x41424344,
				Pad:    [3]uint32{0x51525354, 0x61626364, 0x71727374},
			},
			zero: func() byteMarshaler { return &IOUringCloneBuffers{} },
			wantWire: func() []byte {
				b := make([]byte, 32)
				binary.LittleEndian.PutUint32(b[0:4], 0x01020304)
				binary.LittleEndian.PutUint32(b[4:8], 0x11121314)
				binary.LittleEndian.PutUint32(b[8:12], 0x21222324)
				binary.LittleEndian.PutUint32(b[12:16], 0x31323334)
				binary.LittleEndian.PutUint32(b[16:20], 0x41424344)
				binary.LittleEndian.PutUint32(b[20:24], 0x51525354)
				binary.LittleEndian.PutUint32(b[24:28], 0x61626364)
				binary.LittleEndian.PutUint32(b[28:32], 0x71727374)
				return b
			},
		},
		{
			uapiName: "futex_waitv",
			goSize:   unsafe.Sizeof(futexWaitv),
			fields: []goFieldLayout{
				{"val", unsafe.Offsetof(futexWaitv.Val), unsafe.Sizeof(futexWaitv.Val)},
				{"uaddr", unsafe.Offsetof(futexWaitv.Uaddr), unsafe.Sizeof(futexWaitv.Uaddr)},
				{"flags", unsafe.Offsetof(futexWaitv.Flags), unsafe.Sizeof(futexWaitv.Flags)},
				{"__reserved", unsafe.Offsetof(futexWaitv.Reserved), unsafe.Sizeof(futexWaitv.Reserved)},
			},
			sample: &FutexWaitv{
				Val:      0x0102030405060708,
				Uaddr:    0x1112131415161718,
				Flags:    0x21222324,
				Reserved: 0x31323334,
			},
			zero: func() byteMarshaler { return &FutexWaitv{} },
			wantWire: func() []byte {
				b := make([]byte, 24)
				binary.LittleEndian.PutUint64(b[0:8], 0x0102030405060708)
				binary.LittleEndian.PutUint64(b[8:16], 0x1112131415161718)
				binary.LittleEndian.PutUint32(b[16:20], 0x21222324)
				binary.LittleEndian.PutUint32(b[20:24], 0x31323334)
				return b
			},
		},
	}

	tested := map[string]bool{"io_uring_sqe": true}
	for _, tc := range cases {
		tested[tc.uapiName] = true
		t.Run(tc.uapiName, func(t *testing.T) {
			uapi, ok := spec.Structs[tc.uapiName]
			if !ok {
				t.Fatalf("struct %q absent from testdata/iouring_uapi.json", tc.uapiName)
			}
			if got := tc.sample.SizeBytes(); got != uapi.Size {
				t.Errorf("%s.SizeBytes() = %d, want uapi %d", tc.uapiName, got, uapi.Size)
			}
			if got := int(tc.goSize); got != uapi.Size {
				t.Errorf("unsafe.Sizeof(%s) = %d, want uapi %d", tc.uapiName, got, uapi.Size)
			}
			if len(tc.fields) != len(uapi.Fields) {
				t.Fatalf("%s field count = %d, want uapi %d", tc.uapiName, len(tc.fields), len(uapi.Fields))
			}

			var prevEnd int
			for i, f := range tc.fields {
				uf := uapi.Fields[i]
				if f.uapiName != uf.Name {
					t.Errorf("%s field[%d] name = %q, want %q", tc.uapiName, i, f.uapiName, uf.Name)
				}
				if int(f.offset) != uf.Offset {
					t.Errorf("%s.%s offset = %d, want uapi %d", tc.uapiName, uf.Name, f.offset, uf.Offset)
				}
				if int(f.size) != uf.Size {
					t.Errorf("%s.%s size = %d, want uapi %d", tc.uapiName, uf.Name, f.size, uf.Size)
				}
				if prevEnd != int(f.offset) {
					t.Errorf("%s.%s has unrecorded padding: prevEnd=%d offset=%d", tc.uapiName, uf.Name, prevEnd, f.offset)
				}
				prevEnd = int(f.offset + f.size)
			}
			if prevEnd != uapi.Size {
				t.Errorf("%s has trailing padding: prevEnd=%d size=%d", tc.uapiName, prevEnd, uapi.Size)
			}

			sentinel := []byte{0xde, 0xad, 0xbe, 0xef}
			buf := make([]byte, uapi.Size+len(sentinel))
			copy(buf[uapi.Size:], sentinel)

			rem := tc.sample.MarshalBytes(buf)
			if len(rem) != len(sentinel) {
				t.Fatalf("%s.MarshalBytes returned tail len %d, want %d", tc.uapiName, len(rem), len(sentinel))
			}
			if !bytes.Equal(rem, sentinel) {
				t.Errorf("%s.MarshalBytes overwrote trailing sentinel: got %x, want %x", tc.uapiName, rem, sentinel)
			}

			wantWire := tc.wantWire()
			if !bytes.Equal(buf[:uapi.Size], wantWire) {
				t.Errorf("%s.MarshalBytes =\n%x\nwant:\n%x", tc.uapiName, buf[:uapi.Size], wantWire)
			}

			decoded := tc.zero()
			unmarshalRem := decoded.UnmarshalBytes(buf)
			if len(unmarshalRem) != len(sentinel) {
				t.Fatalf("%s.UnmarshalBytes returned tail len %d, want %d", tc.uapiName, len(unmarshalRem), len(sentinel))
			}
			if !reflect.DeepEqual(decoded, tc.sample) {
				t.Errorf("%s round-trip mismatch:\ngot:  %#v\nwant: %#v", tc.uapiName, decoded, tc.sample)
			}
		})
	}

	for name := range spec.Structs {
		if !tested[name] {
			t.Errorf("struct %q in testdata/iouring_uapi.json has no layout test", name)
		}
	}
}

func TestIOUringConstantsMatchUAPI(t *testing.T) {
	spec := loadIOUringUAPISpec(t)

	gotUnsigned := map[string]uint64{
		// Setup flags.
		"IORING_SETUP_SINGLE_ISSUER":      IORING_SETUP_SINGLE_ISSUER,
		"IORING_SETUP_DEFER_TASKRUN":      IORING_SETUP_DEFER_TASKRUN,
		"IORING_SETUP_NO_MMAP":            IORING_SETUP_NO_MMAP,
		"IORING_SETUP_REGISTERED_FD_ONLY": IORING_SETUP_REGISTERED_FD_ONLY,
		"IORING_SETUP_NO_SQARRAY":         IORING_SETUP_NO_SQARRAY,
		"IORING_SETUP_HYBRID_IOPOLL":      IORING_SETUP_HYBRID_IOPOLL,

		// Feature bits.
		"IORING_FEAT_NODROP":          IORING_FEAT_NODROP,
		"IORING_FEAT_SUBMIT_STABLE":   IORING_FEAT_SUBMIT_STABLE,
		"IORING_FEAT_RW_CUR_POS":      IORING_FEAT_RW_CUR_POS,
		"IORING_FEAT_CUR_PERSONALITY": IORING_FEAT_CUR_PERSONALITY,
		"IORING_FEAT_FAST_POLL":       IORING_FEAT_FAST_POLL,
		"IORING_FEAT_POLL_32BITS":     IORING_FEAT_POLL_32BITS,
		"IORING_FEAT_SQPOLL_NONFIXED": IORING_FEAT_SQPOLL_NONFIXED,
		"IORING_FEAT_EXT_ARG":         IORING_FEAT_EXT_ARG,
		"IORING_FEAT_NATIVE_WORKERS":  IORING_FEAT_NATIVE_WORKERS,
		"IORING_FEAT_RSRC_TAGS":       IORING_FEAT_RSRC_TAGS,
		"IORING_FEAT_CQE_SKIP":        IORING_FEAT_CQE_SKIP,
		"IORING_FEAT_LINKED_FILE":     IORING_FEAT_LINKED_FILE,
		"IORING_FEAT_REG_REG_RING":    IORING_FEAT_REG_REG_RING,
		"IORING_FEAT_RECVSEND_BUNDLE": IORING_FEAT_RECVSEND_BUNDLE,
		"IORING_FEAT_MIN_TIMEOUT":     IORING_FEAT_MIN_TIMEOUT,
		"IORING_FEAT_RW_ATTR":         IORING_FEAT_RW_ATTR,
		"IORING_FEAT_NO_IOWAIT":       IORING_FEAT_NO_IOWAIT,

		// Enter flags.
		"IORING_ENTER_SQ_WAKEUP":       IORING_ENTER_SQ_WAKEUP,
		"IORING_ENTER_SQ_WAIT":         IORING_ENTER_SQ_WAIT,
		"IORING_ENTER_EXT_ARG":         IORING_ENTER_EXT_ARG,
		"IORING_ENTER_REGISTERED_RING": IORING_ENTER_REGISTERED_RING,
		"IORING_ENTER_ABS_TIMER":       IORING_ENTER_ABS_TIMER,
		"IORING_ENTER_EXT_ARG_REG":     IORING_ENTER_EXT_ARG_REG,
		"IORING_ENTER_NO_IOWAIT":       IORING_ENTER_NO_IOWAIT,

		// Mmap offsets.
		"IORING_OFF_PBUF_RING":  IORING_OFF_PBUF_RING,
		"IORING_OFF_PBUF_SHIFT": IORING_OFF_PBUF_SHIFT,
		"IORING_OFF_MMAP_MASK":  IORING_OFF_MMAP_MASK,

		// Ring flags.
		"IORING_SQ_NEED_WAKEUP":      IORING_SQ_NEED_WAKEUP,
		"IORING_SQ_CQ_OVERFLOW":      IORING_SQ_CQ_OVERFLOW,
		"IORING_SQ_TASKRUN":          IORING_SQ_TASKRUN,
		"IORING_CQ_EVENTFD_DISABLED": IORING_CQ_EVENTFD_DISABLED,

		// SQE flags.
		"IOSQE_FIXED_FILE_BIT":       IOSQE_FIXED_FILE_BIT,
		"IOSQE_IO_DRAIN_BIT":         IOSQE_IO_DRAIN_BIT,
		"IOSQE_IO_LINK_BIT":          IOSQE_IO_LINK_BIT,
		"IOSQE_IO_HARDLINK_BIT":      IOSQE_IO_HARDLINK_BIT,
		"IOSQE_ASYNC_BIT":            IOSQE_ASYNC_BIT,
		"IOSQE_BUFFER_SELECT_BIT":    IOSQE_BUFFER_SELECT_BIT,
		"IOSQE_CQE_SKIP_SUCCESS_BIT": IOSQE_CQE_SKIP_SUCCESS_BIT,
		"IOSQE_FIXED_FILE":           IOSQE_FIXED_FILE,
		"IOSQE_IO_DRAIN":             IOSQE_IO_DRAIN,
		"IOSQE_IO_LINK":              IOSQE_IO_LINK,
		"IOSQE_IO_HARDLINK":          IOSQE_IO_HARDLINK,
		"IOSQE_ASYNC":                IOSQE_ASYNC,
		"IOSQE_BUFFER_SELECT":        IOSQE_BUFFER_SELECT,
		"IOSQE_CQE_SKIP_SUCCESS":     IOSQE_CQE_SKIP_SUCCESS,

		// Direct descriptor allocation.
		"IORING_FILE_INDEX_ALLOC": IORING_FILE_INDEX_ALLOC,

		// Opcodes 2..62 and LAST.
		"IORING_OP_WRITEV":           IORING_OP_WRITEV,
		"IORING_OP_FSYNC":            IORING_OP_FSYNC,
		"IORING_OP_READ_FIXED":       IORING_OP_READ_FIXED,
		"IORING_OP_WRITE_FIXED":      IORING_OP_WRITE_FIXED,
		"IORING_OP_POLL_ADD":         IORING_OP_POLL_ADD,
		"IORING_OP_POLL_REMOVE":      IORING_OP_POLL_REMOVE,
		"IORING_OP_SYNC_FILE_RANGE":  IORING_OP_SYNC_FILE_RANGE,
		"IORING_OP_SENDMSG":          IORING_OP_SENDMSG,
		"IORING_OP_RECVMSG":          IORING_OP_RECVMSG,
		"IORING_OP_TIMEOUT":          IORING_OP_TIMEOUT,
		"IORING_OP_TIMEOUT_REMOVE":   IORING_OP_TIMEOUT_REMOVE,
		"IORING_OP_ACCEPT":           IORING_OP_ACCEPT,
		"IORING_OP_ASYNC_CANCEL":     IORING_OP_ASYNC_CANCEL,
		"IORING_OP_LINK_TIMEOUT":     IORING_OP_LINK_TIMEOUT,
		"IORING_OP_CONNECT":          IORING_OP_CONNECT,
		"IORING_OP_FALLOCATE":        IORING_OP_FALLOCATE,
		"IORING_OP_OPENAT":           IORING_OP_OPENAT,
		"IORING_OP_CLOSE":            IORING_OP_CLOSE,
		"IORING_OP_FILES_UPDATE":     IORING_OP_FILES_UPDATE,
		"IORING_OP_STATX":            IORING_OP_STATX,
		"IORING_OP_READ":             IORING_OP_READ,
		"IORING_OP_WRITE":            IORING_OP_WRITE,
		"IORING_OP_FADVISE":          IORING_OP_FADVISE,
		"IORING_OP_MADVISE":          IORING_OP_MADVISE,
		"IORING_OP_SEND":             IORING_OP_SEND,
		"IORING_OP_RECV":             IORING_OP_RECV,
		"IORING_OP_OPENAT2":          IORING_OP_OPENAT2,
		"IORING_OP_EPOLL_CTL":        IORING_OP_EPOLL_CTL,
		"IORING_OP_SPLICE":           IORING_OP_SPLICE,
		"IORING_OP_PROVIDE_BUFFERS":  IORING_OP_PROVIDE_BUFFERS,
		"IORING_OP_REMOVE_BUFFERS":   IORING_OP_REMOVE_BUFFERS,
		"IORING_OP_TEE":              IORING_OP_TEE,
		"IORING_OP_SHUTDOWN":         IORING_OP_SHUTDOWN,
		"IORING_OP_RENAMEAT":         IORING_OP_RENAMEAT,
		"IORING_OP_UNLINKAT":         IORING_OP_UNLINKAT,
		"IORING_OP_MKDIRAT":          IORING_OP_MKDIRAT,
		"IORING_OP_SYMLINKAT":        IORING_OP_SYMLINKAT,
		"IORING_OP_LINKAT":           IORING_OP_LINKAT,
		"IORING_OP_MSG_RING":         IORING_OP_MSG_RING,
		"IORING_OP_FSETXATTR":        IORING_OP_FSETXATTR,
		"IORING_OP_SETXATTR":         IORING_OP_SETXATTR,
		"IORING_OP_FGETXATTR":        IORING_OP_FGETXATTR,
		"IORING_OP_GETXATTR":         IORING_OP_GETXATTR,
		"IORING_OP_SOCKET":           IORING_OP_SOCKET,
		"IORING_OP_URING_CMD":        IORING_OP_URING_CMD,
		"IORING_OP_SEND_ZC":          IORING_OP_SEND_ZC,
		"IORING_OP_SENDMSG_ZC":       IORING_OP_SENDMSG_ZC,
		"IORING_OP_READ_MULTISHOT":   IORING_OP_READ_MULTISHOT,
		"IORING_OP_WAITID":           IORING_OP_WAITID,
		"IORING_OP_FUTEX_WAIT":       IORING_OP_FUTEX_WAIT,
		"IORING_OP_FUTEX_WAKE":       IORING_OP_FUTEX_WAKE,
		"IORING_OP_FUTEX_WAITV":      IORING_OP_FUTEX_WAITV,
		"IORING_OP_FIXED_FD_INSTALL": IORING_OP_FIXED_FD_INSTALL,
		"IORING_OP_FTRUNCATE":        IORING_OP_FTRUNCATE,
		"IORING_OP_BIND":             IORING_OP_BIND,
		"IORING_OP_LISTEN":           IORING_OP_LISTEN,
		"IORING_OP_RECV_ZC":          IORING_OP_RECV_ZC,
		"IORING_OP_EPOLL_WAIT":       IORING_OP_EPOLL_WAIT,
		"IORING_OP_READV_FIXED":      IORING_OP_READV_FIXED,
		"IORING_OP_WRITEV_FIXED":     IORING_OP_WRITEV_FIXED,
		"IORING_OP_PIPE":             IORING_OP_PIPE,
		"IORING_OP_LAST":             IORING_OP_LAST,

		// Opcode flags.
		"IORING_FSYNC_DATASYNC":        IORING_FSYNC_DATASYNC,
		"IORING_TIMEOUT_ABS":           IORING_TIMEOUT_ABS,
		"IORING_TIMEOUT_UPDATE":        IORING_TIMEOUT_UPDATE,
		"IORING_TIMEOUT_BOOTTIME":      IORING_TIMEOUT_BOOTTIME,
		"IORING_TIMEOUT_REALTIME":      IORING_TIMEOUT_REALTIME,
		"IORING_LINK_TIMEOUT_UPDATE":   IORING_LINK_TIMEOUT_UPDATE,
		"IORING_TIMEOUT_ETIME_SUCCESS": IORING_TIMEOUT_ETIME_SUCCESS,
		"IORING_TIMEOUT_MULTISHOT":     IORING_TIMEOUT_MULTISHOT,
		"IORING_TIMEOUT_CLOCK_MASK":    IORING_TIMEOUT_CLOCK_MASK,
		"IORING_TIMEOUT_UPDATE_MASK":   IORING_TIMEOUT_UPDATE_MASK,
		"SPLICE_F_FD_IN_FIXED":         SPLICE_F_FD_IN_FIXED,
		"IORING_POLL_ADD_MULTI":        IORING_POLL_ADD_MULTI,
		"IORING_POLL_UPDATE_EVENTS":    IORING_POLL_UPDATE_EVENTS,
		"IORING_POLL_UPDATE_USER_DATA": IORING_POLL_UPDATE_USER_DATA,
		"IORING_POLL_ADD_LEVEL":        IORING_POLL_ADD_LEVEL,
		"IORING_ASYNC_CANCEL_ALL":      IORING_ASYNC_CANCEL_ALL,
		"IORING_ASYNC_CANCEL_FD":       IORING_ASYNC_CANCEL_FD,
		"IORING_ASYNC_CANCEL_ANY":      IORING_ASYNC_CANCEL_ANY,
		"IORING_ASYNC_CANCEL_FD_FIXED": IORING_ASYNC_CANCEL_FD_FIXED,
		"IORING_ASYNC_CANCEL_USERDATA": IORING_ASYNC_CANCEL_USERDATA,
		"IORING_ASYNC_CANCEL_OP":       IORING_ASYNC_CANCEL_OP,
		"IORING_RECVSEND_POLL_FIRST":   IORING_RECVSEND_POLL_FIRST,
		"IORING_RECV_MULTISHOT":        IORING_RECV_MULTISHOT,
		"IORING_RECVSEND_FIXED_BUF":    IORING_RECVSEND_FIXED_BUF,
		"IORING_SEND_ZC_REPORT_USAGE":  IORING_SEND_ZC_REPORT_USAGE,
		"IORING_RECVSEND_BUNDLE":       IORING_RECVSEND_BUNDLE,
		"IORING_NOTIF_USAGE_ZC_COPIED": IORING_NOTIF_USAGE_ZC_COPIED,
		"IORING_ACCEPT_MULTISHOT":      IORING_ACCEPT_MULTISHOT,
		"IORING_ACCEPT_DONTWAIT":       IORING_ACCEPT_DONTWAIT,
		"IORING_ACCEPT_POLL_FIRST":     IORING_ACCEPT_POLL_FIRST,
		"IORING_MSG_DATA":              IORING_MSG_DATA,
		"IORING_MSG_SEND_FD":           IORING_MSG_SEND_FD,
		"IORING_MSG_RING_CQE_SKIP":     IORING_MSG_RING_CQE_SKIP,
		"IORING_MSG_RING_FLAGS_PASS":   IORING_MSG_RING_FLAGS_PASS,
		"IORING_FIXED_FD_NO_CLOEXEC":   IORING_FIXED_FD_NO_CLOEXEC,

		// CQE flags.
		"IORING_CQE_F_BUFFER":        IORING_CQE_F_BUFFER,
		"IORING_CQE_F_MORE":          IORING_CQE_F_MORE,
		"IORING_CQE_F_SOCK_NONEMPTY": IORING_CQE_F_SOCK_NONEMPTY,
		"IORING_CQE_F_NOTIF":         IORING_CQE_F_NOTIF,
		"IORING_CQE_F_BUF_MORE":      IORING_CQE_F_BUF_MORE,
		"IORING_CQE_BUFFER_SHIFT":    IORING_CQE_BUFFER_SHIFT,

		// Register opcodes.
		"IORING_REGISTER_BUFFERS":             IORING_REGISTER_BUFFERS,
		"IORING_UNREGISTER_BUFFERS":           IORING_UNREGISTER_BUFFERS,
		"IORING_UNREGISTER_FILES":             IORING_UNREGISTER_FILES,
		"IORING_REGISTER_EVENTFD":             IORING_REGISTER_EVENTFD,
		"IORING_UNREGISTER_EVENTFD":           IORING_UNREGISTER_EVENTFD,
		"IORING_REGISTER_FILES_UPDATE":        IORING_REGISTER_FILES_UPDATE,
		"IORING_REGISTER_EVENTFD_ASYNC":       IORING_REGISTER_EVENTFD_ASYNC,
		"IORING_REGISTER_PROBE":               IORING_REGISTER_PROBE,
		"IORING_REGISTER_PERSONALITY":         IORING_REGISTER_PERSONALITY,
		"IORING_UNREGISTER_PERSONALITY":       IORING_UNREGISTER_PERSONALITY,
		"IORING_REGISTER_RESTRICTIONS":        IORING_REGISTER_RESTRICTIONS,
		"IORING_REGISTER_ENABLE_RINGS":        IORING_REGISTER_ENABLE_RINGS,
		"IORING_REGISTER_FILES2":              IORING_REGISTER_FILES2,
		"IORING_REGISTER_FILES_UPDATE2":       IORING_REGISTER_FILES_UPDATE2,
		"IORING_REGISTER_BUFFERS2":            IORING_REGISTER_BUFFERS2,
		"IORING_REGISTER_BUFFERS_UPDATE":      IORING_REGISTER_BUFFERS_UPDATE,
		"IORING_REGISTER_IOWQ_AFF":            IORING_REGISTER_IOWQ_AFF,
		"IORING_UNREGISTER_IOWQ_AFF":          IORING_UNREGISTER_IOWQ_AFF,
		"IORING_REGISTER_IOWQ_MAX_WORKERS":    IORING_REGISTER_IOWQ_MAX_WORKERS,
		"IORING_REGISTER_RING_FDS":            IORING_REGISTER_RING_FDS,
		"IORING_UNREGISTER_RING_FDS":          IORING_UNREGISTER_RING_FDS,
		"IORING_REGISTER_PBUF_RING":           IORING_REGISTER_PBUF_RING,
		"IORING_UNREGISTER_PBUF_RING":         IORING_UNREGISTER_PBUF_RING,
		"IORING_REGISTER_SYNC_CANCEL":         IORING_REGISTER_SYNC_CANCEL,
		"IORING_REGISTER_FILE_ALLOC_RANGE":    IORING_REGISTER_FILE_ALLOC_RANGE,
		"IORING_REGISTER_PBUF_STATUS":         IORING_REGISTER_PBUF_STATUS,
		"IORING_REGISTER_NAPI":                IORING_REGISTER_NAPI,
		"IORING_UNREGISTER_NAPI":              IORING_UNREGISTER_NAPI,
		"IORING_REGISTER_CLOCK":               IORING_REGISTER_CLOCK,
		"IORING_REGISTER_CLONE_BUFFERS":       IORING_REGISTER_CLONE_BUFFERS,
		"IORING_REGISTER_SEND_MSG_RING":       IORING_REGISTER_SEND_MSG_RING,
		"IORING_REGISTER_ZCRX_IFQ":            IORING_REGISTER_ZCRX_IFQ,
		"IORING_REGISTER_RESIZE_RINGS":        IORING_REGISTER_RESIZE_RINGS,
		"IORING_REGISTER_MEM_REGION":          IORING_REGISTER_MEM_REGION,
		"IORING_REGISTER_USE_REGISTERED_RING": IORING_REGISTER_USE_REGISTERED_RING,

		// Register helpers and buffer rings.
		"IO_WQ_BOUND":                           IO_WQ_BOUND,
		"IO_WQ_UNBOUND":                         IO_WQ_UNBOUND,
		"IORING_RSRC_REGISTER_SPARSE":           IORING_RSRC_REGISTER_SPARSE,
		"IO_URING_OP_SUPPORTED":                 IO_URING_OP_SUPPORTED,
		"IORING_RESTRICTION_REGISTER_OP":        IORING_RESTRICTION_REGISTER_OP,
		"IORING_RESTRICTION_SQE_OP":             IORING_RESTRICTION_SQE_OP,
		"IORING_RESTRICTION_SQE_FLAGS_ALLOWED":  IORING_RESTRICTION_SQE_FLAGS_ALLOWED,
		"IORING_RESTRICTION_SQE_FLAGS_REQUIRED": IORING_RESTRICTION_SQE_FLAGS_REQUIRED,
		"IORING_RESTRICTION_LAST":               IORING_RESTRICTION_LAST,
		"IORING_REGISTER_SRC_REGISTERED":        IORING_REGISTER_SRC_REGISTERED,
		"IORING_REGISTER_DST_REPLACE":           IORING_REGISTER_DST_REPLACE,
		"IOU_PBUF_RING_MMAP":                    IOU_PBUF_RING_MMAP,
		"IOU_PBUF_RING_INC":                     IOU_PBUF_RING_INC,

		// Futex2 and futex_waitv constants.
		"FUTEX2_SIZE_U8":   FUTEX2_SIZE_U8,
		"FUTEX2_SIZE_U16":  FUTEX2_SIZE_U16,
		"FUTEX2_SIZE_U32":  FUTEX2_SIZE_U32,
		"FUTEX2_SIZE_U64":  FUTEX2_SIZE_U64,
		"FUTEX2_NUMA":      FUTEX2_NUMA,
		"FUTEX2_MPOL":      FUTEX2_MPOL,
		"FUTEX2_PRIVATE":   FUTEX2_PRIVATE,
		"FUTEX2_SIZE_MASK": FUTEX2_SIZE_MASK,
		"FUTEX_WAITV_MAX":  FUTEX_WAITV_MAX,
	}

	for name, want := range spec.Constants {
		got, ok := gotUnsigned[name]
		if !ok {
			t.Errorf("constant %s from uapi (%#x) is missing in Go map", name, want)
			continue
		}
		if got != want {
			t.Errorf("%s = %#x (%d), want uapi %#x (%d)", name, got, got, want, want)
		}
	}
	for name := range gotUnsigned {
		if _, ok := spec.Constants[name]; !ok {
			t.Errorf("Go constant %s is missing from testdata/iouring_uapi.json", name)
		}
	}

	gotSigned := map[string]int64{
		"IORING_REGISTER_FILES_SKIP": IORING_REGISTER_FILES_SKIP,
	}
	for name, want := range spec.SignedConstants {
		got, ok := gotSigned[name]
		if !ok {
			t.Errorf("signed constant %s from uapi (%d) is missing in Go map", name, want)
			continue
		}
		if got != want {
			t.Errorf("%s = %d, want uapi %d", name, got, want)
		}
	}
	for name := range gotSigned {
		if _, ok := spec.SignedConstants[name]; !ok {
			t.Errorf("Go signed constant %s is missing from testdata/iouring_uapi.json", name)
		}
	}
}

func TestIOUringSqeAccessorsDecodeUnionFields(t *testing.T) {
	spec := loadIOUringUAPISpec(t)
	uapi, ok := spec.Structs["io_uring_sqe"]
	if !ok {
		t.Fatal("io_uring_sqe absent from testdata/iouring_uapi.json")
	}
	if got := (*IOUringSqe)(nil).SizeBytes(); got != uapi.Size {
		t.Fatalf("IOUringSqe.SizeBytes() = %d, want uapi %d", got, uapi.Size)
	}

	fieldOffset := make(map[string]int, len(uapi.Fields))
	for _, f := range uapi.Fields {
		fieldOffset[f.Name] = f.Offset
	}

	for _, tc := range []struct {
		name         string
		opFlags      uint32
		personality  uint16
		spliceOrFile int32
		wantAddrLen  uint16
		addr3        uint64
	}{
		{
			name:         "positive file index and distinct addr_len low half",
			opFlags:      0x12345678,
			personality:  0xabcd,
			spliceOrFile: 0x00ef001c,
			wantAddrLen:  0x001c,
			addr3:        0x0102030405060708,
		},
		{
			name:         "negative splice fd with high bits set",
			opFlags:      0x89abcdef,
			personality:  0x0042,
			spliceOrFile: -123456, // 0xfffe1dc0: low 16 bits are 0x1dc0.
			wantAddrLen:  0x1dc0,
			addr3:        0xfedcba9876543210,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			raw := make([]byte, uapi.Size)
			binary.LittleEndian.PutUint32(raw[fieldOffset["rw_flags"]:fieldOffset["rw_flags"]+4], tc.opFlags)
			binary.LittleEndian.PutUint16(raw[fieldOffset["personality"]:fieldOffset["personality"]+2], tc.personality)
			binary.LittleEndian.PutUint32(raw[fieldOffset["splice_fd_in"]:fieldOffset["splice_fd_in"]+4], uint32(tc.spliceOrFile))
			binary.LittleEndian.PutUint64(raw[fieldOffset["addr3"]:fieldOffset["addr3"]+8], tc.addr3)

			// Verify addr_len shares the offset of splice_fd_in in the real header.
			if fieldOffset["addr_len"] != fieldOffset["splice_fd_in"] {
				t.Fatalf("uapi offset mismatch: addr_len=%d splice_fd_in=%d", fieldOffset["addr_len"], fieldOffset["splice_fd_in"])
			}

			var sqe IOUringSqe
			rem := sqe.UnmarshalBytes(raw)
			if len(rem) != 0 {
				t.Fatalf("IOUringSqe.UnmarshalBytes left %d bytes, want 0", len(rem))
			}
			if got := sqe.OpFlags(); got != tc.opFlags {
				t.Errorf("OpFlags() = %#x, want %#x", got, tc.opFlags)
			}
			if got := sqe.Personality(); got != tc.personality {
				t.Errorf("Personality() = %#x, want %#x", got, tc.personality)
			}
			if got := sqe.SpliceFDOrFileIndex(); got != tc.spliceOrFile {
				t.Errorf("SpliceFDOrFileIndex() = %d (%#x), want %d (%#x)", got, uint32(got), tc.spliceOrFile, uint32(tc.spliceOrFile))
			}
			if got := sqe.AddrLen(); got != tc.wantAddrLen {
				t.Errorf("AddrLen() = %#x, want %#x", got, tc.wantAddrLen)
			}
			if got := sqe.Addr3(); got != tc.addr3 {
				t.Errorf("Addr3() = %#x, want %#x", got, tc.addr3)
			}
		})
	}
}
