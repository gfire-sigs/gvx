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

//go:build linux

package main

import (
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"os"
	"strings"
	"syscall"
	"unsafe"
)

// fatal prints an error to standard error and exits with status 1.
func fatal(format string, a ...any) {
	fmt.Fprintf(os.Stderr, "binderprobe: "+format+"\n", a...)
	os.Exit(1)
}

// anonBuf returns anonymous memory of at least one page. The memory does not
// move, so the kernel can read and write it during a call.
func anonBuf(n int) []byte {
	if n < 4096 {
		n = 4096
	}
	r, _, e := syscall.Syscall6(syscall.SYS_MMAP, 0, uintptr(n),
		syscall.PROT_READ|syscall.PROT_WRITE, syscall.MAP_ANON|syscall.MAP_PRIVATE, ^uintptr(0), 0)
	if e != 0 {
		fatal("mmap anonymous memory: %v", e)
	}
	return unsafe.Slice((*byte)(*(*unsafe.Pointer)(unsafe.Pointer(&r))), n)
}

// newBuf returns anonymous memory with exactly n bytes.
func newBuf(n int) []byte {
	return anonBuf(n)[:n]
}

// pinBytes copies b into anonymous memory and returns the copy.
func pinBytes(b []byte) []byte {
	if len(b) == 0 {
		return nil
	}
	p := newBuf(len(b))
	copy(p, b)
	return p
}

// addrOf returns the user address of the first byte of b, or 0.
func addrOf(b []byte) uint64 {
	if len(b) == 0 {
		return 0
	}
	return uint64(uintptr(unsafe.Pointer(&b[0])))
}

// dev is one open binder device and its buffer map.
type dev struct {
	fd     int
	mapped []byte
	base   uintptr // user address of offset 0 of the map
}

// openDev opens path with O_RDWR. It sets O_NONBLOCK when nonblock is true.
func openDev(path string, nonblock bool) (*dev, syscall.Errno) {
	p, err := syscall.BytePtrFromString(path)
	if err != nil {
		return nil, syscall.EINVAL
	}
	flags := uintptr(syscall.O_RDWR | syscall.O_CLOEXEC)
	if nonblock {
		flags |= syscall.O_NONBLOCK
	}
	var atFD int64 = -100 // AT_FDCWD
	fd, _, e := syscall.Syscall6(syscall.SYS_OPENAT, uintptr(atFD),
		uintptr(unsafe.Pointer(p)), flags, 0, 0, 0)
	if e != 0 {
		return nil, e
	}
	return &dev{fd: int(fd)}, 0
}

// ioctl runs one ioctl with a pointer argument.
func (d *dev) ioctl(req uintptr, arg unsafe.Pointer) syscall.Errno {
	_, _, e := syscall.Syscall(syscall.SYS_IOCTL, uintptr(d.fd), req, uintptr(arg))
	return e
}

// ioctlRaw runs one ioctl with a plain number as argument. A case uses it to
// pass a bad address on purpose.
func (d *dev) ioctlRaw(req uintptr, arg uintptr) syscall.Errno {
	_, _, e := syscall.Syscall(syscall.SYS_IOCTL, uintptr(d.fd), req, arg)
	return e
}

// setNonblock sets or clears O_NONBLOCK on the open file.
func (d *dev) setNonblock(on bool) syscall.Errno {
	fl, _, e := syscall.Syscall(syscall.SYS_FCNTL, uintptr(d.fd), syscall.F_GETFL, 0)
	if e != 0 {
		return e
	}
	if on {
		fl |= syscall.O_NONBLOCK
	} else {
		fl &^= syscall.O_NONBLOCK
	}
	_, _, e = syscall.Syscall(syscall.SYS_FCNTL, uintptr(d.fd), syscall.F_SETFL, fl)
	return e
}

// mmap maps size bytes of the device with prot and stores the map.
func (d *dev) mmap(size int, prot uintptr) syscall.Errno {
	r, _, e := syscall.Syscall6(syscall.SYS_MMAP, 0, uintptr(size), prot,
		syscall.MAP_PRIVATE|syscall.MAP_NORESERVE, uintptr(d.fd), 0)
	if e != 0 {
		return e
	}
	d.base = r
	d.mapped = unsafe.Slice((*byte)(*(*unsafe.Pointer)(unsafe.Pointer(&r))), size)
	return 0
}

// version runs BINDER_VERSION.
func (d *dev) version() (int32, syscall.Errno) {
	var v int32 = -1
	e := d.ioctl(BINDER_VERSION, unsafe.Pointer(&v))
	return v, e
}

// setMgrExt runs BINDER_SET_CONTEXT_MGR_EXT with a binder object of the
// given flags, binder, and cookie.
func (d *dev) setMgrExt(flags uint32, binder, cookie uint64) syscall.Errno {
	obj := flatObj(BINDER_TYPE_BINDER, flags, binder, cookie)
	return d.ioctl(BINDER_SET_CONTEXT_MGR_EXT, unsafe.Pointer(&obj[0]))
}

// setMgr runs the legacy BINDER_SET_CONTEXT_MGR.
func (d *dev) setMgr() syscall.Errno {
	return d.ioctlRaw(BINDER_SET_CONTEXT_MGR, 0)
}

// setMaxThreads runs BINDER_SET_MAX_THREADS.
func (d *dev) setMaxThreads(n uint32) syscall.Errno {
	return d.ioctl(BINDER_SET_MAX_THREADS, unsafe.Pointer(&n))
}

// threadExit runs BINDER_THREAD_EXIT on the calling thread.
func (d *dev) threadExit() syscall.Errno {
	return d.ioctlRaw(BINDER_THREAD_EXIT, 0)
}

// enableSpam runs BINDER_ENABLE_ONEWAY_SPAM_DETECTION.
func (d *dev) enableSpam(on bool) syscall.Errno {
	var v uint32
	if on {
		v = 1
	}
	return d.ioctl(BINDER_ENABLE_ONEWAY_SPAM_DETECTION, unsafe.Pointer(&v))
}

// freeze runs BINDER_FREEZE for pid with a timeout of 0.
func (d *dev) freeze(pid, enable uint32) syscall.Errno {
	x := BinderFreezeInfo{PID: pid, Enable: enable}
	return d.ioctl(BINDER_FREEZE, unsafe.Pointer(&x))
}

// frozenInfo runs BINDER_GET_FROZEN_INFO for pid.
func (d *dev) frozenInfo(pid uint32) (BinderFrozenStatusInfo, syscall.Errno) {
	x := BinderFrozenStatusInfo{PID: pid}
	e := d.ioctl(BINDER_GET_FROZEN_INFO, unsafe.Pointer(&x))
	return x, e
}

// extError runs BINDER_GET_EXTENDED_ERROR on the calling thread.
func (d *dev) extError() (BinderExtendedError, syscall.Errno) {
	var x BinderExtendedError
	e := d.ioctl(BINDER_GET_EXTENDED_ERROR, unsafe.Pointer(&x))
	return x, e
}

// nodeDebug runs BINDER_GET_NODE_DEBUG_INFO from the given pointer.
func (d *dev) nodeDebug(ptr uint64) (BinderNodeDebugInfo, syscall.Errno) {
	x := BinderNodeDebugInfo{Ptr: ptr}
	e := d.ioctl(BINDER_GET_NODE_DEBUG_INFO, unsafe.Pointer(&x))
	return x, e
}

// nodeInfoForRef runs BINDER_GET_NODE_INFO_FOR_REF for handle.
func (d *dev) nodeInfoForRef(handle uint32) (BinderNodeInfoForRef, syscall.Errno) {
	x := BinderNodeInfoForRef{Handle: handle}
	e := d.ioctl(BINDER_GET_NODE_INFO_FOR_REF, unsafe.Pointer(&x))
	return x, e
}

// newBWR returns the BINDER_WRITE_READ structure for one write and one read.
// The write bytes are copied into anonymous memory, because the kernel reads
// them during the call. The read buffer must be anonymous memory too.
func newBWR(write, read []byte, readConsumed uint64) BinderWriteRead {
	w := pinBytes(write) // the kernel reads the copy, which is not on the Go heap
	var bwr BinderWriteRead
	bwr.WriteSize = uint64(len(w))
	bwr.WriteBuffer = addrOf(w)
	bwr.ReadSize = uint64(len(read))
	bwr.ReadBuffer = addrOf(read)
	bwr.ReadConsumed = readConsumed
	return bwr
}

// writeReadRaw runs BINDER_WRITE_READ once. It does not repeat the call after
// EINTR, so a caller sees the signal. It returns write_consumed and
// read_consumed as the kernel leaves them.
func (d *dev) writeReadRaw(write, read []byte, readConsumed uint64) (uint64, uint64, syscall.Errno) {
	bwr := newBWR(write, read, readConsumed)
	e := d.ioctl(BINDER_WRITE_READ, unsafe.Pointer(&bwr))
	return bwr.WriteConsumed, bwr.ReadConsumed, e
}

// writeRead runs BINDER_WRITE_READ. Like libbinder, it repeats the call after
// EINTR with the same structure. The driver then resumes from write_consumed
// and read_consumed, which it updates in that structure. It returns
// write_consumed and read_consumed as the kernel leaves them.
func (d *dev) writeRead(write, read []byte, readConsumed uint64) (uint64, uint64, syscall.Errno) {
	bwr := newBWR(write, read, readConsumed)
	for {
		e := d.ioctl(BINDER_WRITE_READ, unsafe.Pointer(&bwr))
		if e != syscall.EINTR {
			return bwr.WriteConsumed, bwr.ReadConsumed, e
		}
	}
}

// send runs only the write half of BINDER_WRITE_READ.
func (d *dev) send(cmds []byte) (uint64, syscall.Errno) {
	wc, _, e := d.writeRead(cmds, nil, 0)
	return wc, e
}

// decodeReadResult turns the result of one read half into the decoded codes.
// It refuses a read_consumed that is outside the buffer.
func decodeReadResult(buf []byte, rc uint64, e syscall.Errno) ([]ret, syscall.Errno) {
	if e != 0 {
		return nil, e
	}
	if rc > uint64(len(buf)) {
		return nil, syscall.EINVAL
	}
	return decodeReturns(buf[:rc]), 0
}

// read runs only the read half, from the start of buf. It repeats the call
// after EINTR. It returns the decoded codes.
func (d *dev) read(buf []byte) ([]ret, syscall.Errno) {
	_, rc, e := d.writeRead(nil, buf, 0)
	return decodeReadResult(buf, rc, e)
}

// readRaw is read without the EINTR loop. A thread that waits for a signal
// uses it, so the signal shows as an error.
func (d *dev) readRaw(buf []byte) ([]ret, syscall.Errno) {
	_, rc, e := d.writeReadRaw(nil, buf, 0)
	return decodeReadResult(buf, rc, e)
}

// putU32 appends v in little-endian order.
func putU32(b []byte, v uint32) []byte {
	return binary.LittleEndian.AppendUint32(b, v)
}

// putU64 appends v in little-endian order.
func putU64(b []byte, v uint64) []byte {
	return binary.LittleEndian.AppendUint64(b, v)
}

// u64s returns the little-endian bytes of each value.
func u64s(vals ...uint64) []byte {
	var b []byte
	for _, v := range vals {
		b = putU64(b, v)
	}
	return b
}

// txn holds the fields of a transaction or reply command.
type txn struct {
	cmd    uint32 // BC_TRANSACTION, BC_REPLY, or the _SG form of one of them
	target uint32 // the handle of a transaction
	code   uint32
	flags  uint32
	data   []byte
	offs   []byte // the raw offsets array, so a case can send a bad size
	sg     uint64 // the buffers size, which only the _SG commands carry
}

// txnCmd returns the command of t. The data and the offsets are copied into
// anonymous memory, because the kernel reads them during the call.
func txnCmd(t txn) []byte {
	db := newBuf(len(t.data))
	copy(db, t.data)
	ob := newBuf(len(t.offs))
	copy(ob, t.offs)
	out := putU32(nil, t.cmd)
	out = putU64(out, uint64(t.target))
	out = putU64(out, 0) // the cookie, which no case sets
	out = putU32(out, t.code)
	out = putU32(out, t.flags)
	out = putU32(out, 0) // sender PID, filled by the kernel
	out = putU32(out, 0) // sender EUID, filled by the kernel
	out = putU64(out, uint64(len(t.data)))
	out = putU64(out, uint64(len(t.offs)))
	out = putU64(out, addrOf(db))
	out = putU64(out, addrOf(ob))
	if t.cmd == BC_TRANSACTION_SG || t.cmd == BC_REPLY_SG {
		out = putU64(out, t.sg)
	}
	return out
}

// flatObj returns a flat binder object or handle (24 bytes).
func flatObj(typ, flags uint32, binder, cookie uint64) []byte {
	b := make([]byte, 24)
	le := binary.LittleEndian
	le.PutUint32(b[0:], typ)
	le.PutUint32(b[4:], flags)
	le.PutUint64(b[8:], binder)
	le.PutUint64(b[16:], cookie)
	return b
}

// fdObj returns a file descriptor object for descriptor fd (24 bytes).
func fdObj(fd uint32) []byte {
	b := make([]byte, 24)
	le := binary.LittleEndian
	le.PutUint32(b[0:], BINDER_TYPE_FD)
	le.PutUint32(b[8:], fd)
	return b
}

// ptrObj returns a buffer object (40 bytes). buf is the user address of the
// bytes to copy, and length is their size. When hasParent is true, the parent
// is the object with the index 0, and parentOff is the fixup offset.
func ptrObj(buf, length, parentOff uint64, hasParent bool) []byte {
	b := make([]byte, 40)
	le := binary.LittleEndian
	le.PutUint32(b[0:], BINDER_TYPE_PTR)
	if hasParent {
		le.PutUint32(b[4:], BINDER_BUFFER_FLAG_HAS_PARENT)
	}
	le.PutUint64(b[8:], buf)
	le.PutUint64(b[16:], length)
	le.PutUint64(b[24:], 0) // the index of the parent object
	le.PutUint64(b[32:], parentOff)
	return b
}

// fdaObj returns a file descriptor array object (32 bytes). The parent is the
// index of a buffer object that holds the descriptor numbers.
func fdaObj(num, parent, parentOff uint64) []byte {
	b := make([]byte, 32)
	le := binary.LittleEndian
	le.PutUint32(b[0:], BINDER_TYPE_FDA)
	le.PutUint64(b[8:], num)
	le.PutUint64(b[16:], parent)
	le.PutUint64(b[24:], parentOff)
	return b
}

// ret is one decoded return code of a read.
type ret struct {
	code   uint32
	name   string
	td     BinderTransactionData // transactions and replies
	secctx uint64
	ptr    uint64 // reference commands
	cookie uint64 // death and reference commands
}

type retKind struct {
	name string
	size int // payload size after the code
}

// retKinds lists each return code that the probe knows, with its payload size.
var retKinds = map[uint32]retKind{
	BR_ERROR:                         {"BR_ERROR", 4},
	BR_OK:                            {"BR_OK", 0},
	BR_TRANSACTION:                   {"BR_TRANSACTION", 64},
	BR_TRANSACTION_SEC_CTX:           {"BR_TRANSACTION_SEC_CTX", 72},
	BR_REPLY:                         {"BR_REPLY", 64},
	BR_DEAD_REPLY:                    {"BR_DEAD_REPLY", 0},
	BR_TRANSACTION_COMPLETE:          {"BR_TRANSACTION_COMPLETE", 0},
	BR_INCREFS:                       {"BR_INCREFS", 16},
	BR_ACQUIRE:                       {"BR_ACQUIRE", 16},
	BR_RELEASE:                       {"BR_RELEASE", 16},
	BR_DECREFS:                       {"BR_DECREFS", 16},
	BR_NOOP:                          {"BR_NOOP", 0},
	BR_SPAWN_LOOPER:                  {"BR_SPAWN_LOOPER", 0},
	BR_DEAD_BINDER:                   {"BR_DEAD_BINDER", 8},
	BR_CLEAR_DEATH_NOTIFICATION_DONE: {"BR_CLEAR_DEATH_NOTIFICATION_DONE", 8},
	BR_FAILED_REPLY:                  {"BR_FAILED_REPLY", 0},
	BR_FROZEN_REPLY:                  {"BR_FROZEN_REPLY", 0},
	BR_ONEWAY_SPAM_SUSPECT:           {"BR_ONEWAY_SPAM_SUSPECT", 0},
	BR_TRANSACTION_PENDING_FROZEN:    {"BR_TRANSACTION_PENDING_FROZEN", 0},
}

// decodeReturns decodes the return codes in b. An unknown code is returned as
// hex, and the decoding ends there.
func decodeReturns(b []byte) []ret {
	le := binary.LittleEndian
	var out []ret
	for len(b) >= 4 {
		code := le.Uint32(b)
		k, ok := retKinds[code]
		if !ok {
			return append(out, ret{code: code, name: fmt.Sprintf("0x%08x", code)})
		}
		if len(b)-4 < k.size {
			return append(out, ret{code: code, name: k.name + " truncated"})
		}
		p := b[4 : 4+k.size]
		r := ret{code: code, name: k.name}
		switch code {
		case BR_TRANSACTION, BR_REPLY, BR_TRANSACTION_SEC_CTX:
			r.td = decodeTD(p[:64])
			if code == BR_TRANSACTION_SEC_CTX {
				r.secctx = le.Uint64(p[64:72])
			}
		case BR_INCREFS, BR_ACQUIRE, BR_RELEASE, BR_DECREFS:
			r.ptr = le.Uint64(p[0:8])
			r.cookie = le.Uint64(p[8:16])
		case BR_DEAD_BINDER, BR_CLEAR_DEATH_NOTIFICATION_DONE:
			r.cookie = le.Uint64(p[0:8])
		}
		out = append(out, r)
		b = b[4+k.size:]
	}
	return out
}

// decodeTD decodes the 64-byte binder_transaction_data layout.
func decodeTD(p []byte) BinderTransactionData {
	le := binary.LittleEndian
	return BinderTransactionData{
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

// bytesAt returns n bytes of the map at user address addr. It reports false
// when the range is not inside the map.
func (d *dev) bytesAt(addr, n uint64) ([]byte, bool) {
	if addr < uint64(d.base) {
		return nil, false
	}
	off := addr - uint64(d.base)
	if off > uint64(len(d.mapped)) || n > uint64(len(d.mapped))-off {
		return nil, false
	}
	return d.mapped[off : off+n], true
}

// objects describes each object of a transaction. It reads the offsets array
// and each object in the data, and it refuses a bad range.
func (d *dev) objects(td BinderTransactionData) []string {
	if td.OffsetsSize == 0 {
		return nil
	}
	offs, ok := d.bytesAt(td.Offsets, td.OffsetsSize)
	data, ok2 := d.bytesAt(td.Buffer, td.DataSize)
	if !ok || !ok2 {
		return []string{"bad-range"}
	}
	le := binary.LittleEndian
	var out []string
	for i := 0; i+8 <= len(offs); i += 8 {
		o := le.Uint64(offs[i:])
		if o+4 > uint64(len(data)) {
			out = append(out, "bad-offset")
			continue
		}
		typ := le.Uint32(data[o:])
		switch typ {
		case BINDER_TYPE_BINDER, BINDER_TYPE_WEAK_BINDER:
			out = append(out, fmt.Sprintf("type=%s ptr=0x%x cookie=0x%x", typeName(typ),
				le.Uint64(data[o+8:]), le.Uint64(data[o+16:])))
		case BINDER_TYPE_HANDLE, BINDER_TYPE_WEAK_HANDLE:
			out = append(out, fmt.Sprintf("type=%s handle=%d", typeName(typ), le.Uint64(data[o+8:])))
		case BINDER_TYPE_FD:
			out = append(out, "type=FD")
		case BINDER_TYPE_PTR:
			out = append(out, fmt.Sprintf("type=PTR len=%d", le.Uint64(data[o+16:])))
		case BINDER_TYPE_FDA:
			out = append(out, fmt.Sprintf("type=FDA num=%d", le.Uint64(data[o+8:])))
		default:
			out = append(out, fmt.Sprintf("type=0x%x", typ))
		}
	}
	return out
}

// typeName returns the name of a binder object type.
func typeName(t uint32) string {
	switch t {
	case BINDER_TYPE_BINDER:
		return "BINDER"
	case BINDER_TYPE_WEAK_BINDER:
		return "WEAK_BINDER"
	case BINDER_TYPE_HANDLE:
		return "HANDLE"
	case BINDER_TYPE_WEAK_HANDLE:
		return "WEAK_HANDLE"
	case BINDER_TYPE_FD:
		return "FD"
	case BINDER_TYPE_FDA:
		return "FDA"
	case BINDER_TYPE_PTR:
		return "PTR"
	}
	return fmt.Sprintf("0x%x", t)
}

// maskedData returns a copy of the data of a transaction for printing. The
// buffer address of each PTR object and the descriptor number of each FD
// object are zeroed, because the kernel picks those values.
func (d *dev) maskedData(td BinderTransactionData) ([]byte, bool) {
	data, ok := d.bytesAt(td.Buffer, td.DataSize)
	if !ok {
		return nil, false
	}
	out := append([]byte(nil), data...)
	offs, ok := d.bytesAt(td.Offsets, td.OffsetsSize)
	if !ok {
		return out, true
	}
	le := binary.LittleEndian
	for i := 0; i+8 <= len(offs); i += 8 {
		o := le.Uint64(offs[i:])
		if o+4 > uint64(len(out)) {
			continue
		}
		switch le.Uint32(out[o:]) {
		case BINDER_TYPE_PTR:
			if o+16 <= uint64(len(out)) {
				clear(out[o+8 : o+16])
			}
		case BINDER_TYPE_FD:
			if o+12 <= uint64(len(out)) {
				clear(out[o+8 : o+12])
			}
		}
	}
	return out, true
}

// describe returns one return code as text. A transaction shows its fields
// and its objects. The data is printed as hex.
func (d *dev) describe(r ret) string {
	switch r.code {
	case BR_TRANSACTION, BR_REPLY, BR_TRANSACTION_SEC_CTX:
		data, ok := d.maskedData(r.td)
		hexData := hex.EncodeToString(data)
		if !ok {
			hexData = "bad-range"
		}
		s := fmt.Sprintf("%s code=%d flags=0x%x data_size=%d offsets_size=%d data=%s target=0x%x cookie=0x%x",
			r.name, r.td.Code, r.td.Flags, r.td.DataSize, r.td.OffsetsSize, hexData, r.td.Target, r.td.Cookie)
		if objs := d.objects(r.td); len(objs) > 0 {
			s += " objects=[" + strings.Join(objs, "; ") + "]"
		}
		return s
	case BR_INCREFS, BR_ACQUIRE, BR_RELEASE, BR_DECREFS:
		return fmt.Sprintf("%s ptr=0x%x cookie=0x%x", r.name, r.ptr, r.cookie)
	case BR_DEAD_BINDER, BR_CLEAR_DEATH_NOTIFICATION_DONE:
		return fmt.Sprintf("%s cookie=0x%x", r.name, r.cookie)
	}
	return r.name
}

// describeAll joins the text of each code of a read. An empty read gives none.
func (d *dev) describeAll(rets []ret) string {
	if len(rets) == 0 {
		return "none"
	}
	parts := make([]string, 0, len(rets))
	for _, r := range rets {
		parts = append(parts, d.describe(r))
	}
	return strings.Join(parts, " ")
}

// errnoNames maps the errors that the probe prints to their names.
var errnoNames = map[syscall.Errno]string{
	syscall.EPERM:      "EPERM",
	syscall.ENOENT:     "ENOENT",
	syscall.ESRCH:      "ESRCH",
	syscall.EINTR:      "EINTR",
	syscall.EIO:        "EIO",
	syscall.EBADF:      "EBADF",
	syscall.EAGAIN:     "EAGAIN",
	syscall.ENOMEM:     "ENOMEM",
	syscall.EACCES:     "EACCES",
	syscall.EFAULT:     "EFAULT",
	syscall.EBUSY:      "EBUSY",
	syscall.EEXIST:     "EEXIST",
	syscall.ENODEV:     "ENODEV",
	syscall.EINVAL:     "EINVAL",
	syscall.ENOTTY:     "ENOTTY",
	syscall.ENOSPC:     "ENOSPC",
	syscall.EPIPE:      "EPIPE",
	syscall.EPROTO:     "EPROTO",
	syscall.ENOSYS:     "ENOSYS",
	syscall.EOPNOTSUPP: "EOPNOTSUPP",
	syscall.ETIMEDOUT:  "ETIMEDOUT",
}

// errnoName returns the name of an error. Zero is OK.
func errnoName(e syscall.Errno) string {
	if e == 0 {
		return "OK"
	}
	if n, ok := errnoNames[e]; ok {
		return n
	}
	return fmt.Sprintf("E%d", int(e))
}
