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

package binder

import (
	"bytes"
	"encoding/binary"
	"math"
	"slices"
	"testing"
	"time"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/fspath"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/sentry/devices/binder/bcore"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/sentry/memmap"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
)

const (
	wrSBase     = 0x10000  // user address of offset 0 of the manager
	wrCBase     = 0x20000  // user address of offset 0 of the client
	wrNBase     = 0x30000  // user address of offset 0 of the node owner
	wrMgrPtr    = 0x7000   // pointer of the manager node
	wrGuestAt   = 0x100000 // user address of offset 0 of the guest window
	wrSpace     = 64 << 10 // buffer space of each process
	wrAcceptFDs = linux.FLAT_BINDER_FLAG_ACCEPTS_FDS
)

// wrGuest is a fake guest memory. Its bytes start at base. A byte at or after
// limit cannot be read, so a copy stops there. It also records the checks of
// the write path: a copy at a wrapped address, and the largest copy of the
// watched write buffer.
type wrGuest struct {
	base     hostarch.Addr
	mem      []byte
	limit    uint64 // readable bytes of mem
	next     uint64 // offset of the next free byte for put
	copied   uint64 // bytes that CopyInBytes has copied
	intr     bool   // what Interrupted reports
	wrapped  bool   // a copy asked for an address that wraps
	watchLo  hostarch.Addr
	watchHi  hostarch.Addr
	watchMax uint64 // the largest copy that touched [watchLo, watchHi)
}

func newWrGuest(size int) *wrGuest {
	return &wrGuest{base: wrGuestAt, mem: make([]byte, size), limit: uint64(size)}
}

// span returns how many bytes of [addr, addr+n) can be read.
func (g *wrGuest) span(addr hostarch.Addr, n int) int {
	if addr < g.base {
		return 0
	}
	off := uint64(addr - g.base)
	if off >= g.limit {
		return 0
	}
	return int(min(uint64(n), g.limit-off))
}

// note records the checks for one copy of n bytes at addr.
func (g *wrGuest) note(addr hostarch.Addr, n int) {
	end := uint64(addr) + uint64(n)
	if end < uint64(addr) {
		g.wrapped = true
		return
	}
	if uint64(addr) < uint64(g.watchHi) && end > uint64(g.watchLo) {
		g.watchMax = max(g.watchMax, uint64(n))
	}
}

func (g *wrGuest) CopyInBytes(addr hostarch.Addr, dst []byte) (int, error) {
	g.note(addr, len(dst))
	n := g.span(addr, len(dst))
	if n > 0 {
		copy(dst, g.mem[addr-g.base:][:n])
	}
	g.copied += uint64(n)
	if n < len(dst) {
		return n, linuxerr.EFAULT
	}
	return n, nil
}

func (g *wrGuest) CopyOutBytes(addr hostarch.Addr, src []byte) (int, error) {
	n := g.span(addr, len(src))
	if n > 0 {
		copy(g.mem[addr-g.base:][:n], src)
	}
	if n < len(src) {
		return n, linuxerr.EFAULT
	}
	return n, nil
}

// Interrupted reports the interrupt that the test sets.
func (g *wrGuest) Interrupted() bool { return g.intr }

// put stores b at the next free place of the guest memory. It returns the
// user address of b.
func (g *wrGuest) put(b []byte) hostarch.Addr {
	g.next = (g.next + 7) &^ 7
	if g.next+uint64(len(b)) > uint64(len(g.mem)) {
		panic("wrGuest: out of guest memory")
	}
	copy(g.mem[g.next:], b)
	addr := g.base + hostarch.Addr(g.next)
	g.next += uint64(len(b))
	return addr
}

// wrMem is the buffer memory of one process.
type wrMem struct{ b []byte }

func (m *wrMem) WriteAt(off uint64, p []byte) error {
	if off > uint64(len(m.b)) || uint64(len(m.b))-off < uint64(len(p)) {
		return linuxerr.EFAULT
	}
	copy(m.b[off:], p)
	return nil
}

func (m *wrMem) ReadAt(off uint64, p []byte) error {
	if off > uint64(len(m.b)) || uint64(len(m.b))-off < uint64(len(p)) {
		return linuxerr.EFAULT
	}
	copy(p, m.b[off:])
	return nil
}

// wrFiles is the descriptor table of the fake sender. Each call of source
// records the number. A descriptor in bad gives nil. made counts the files that
// source returned, and released counts the files that were released.
type wrFiles struct {
	calls    []int32
	bad      map[int32]bool
	made     int
	released int
}

func (f *wrFiles) source(fd int32) bcore.File {
	f.calls = append(f.calls, fd)
	if f.bad[fd] {
		return nil
	}
	f.made++
	return &wrFile{f: f}
}

// wrFile counts its Release calls in the table that made it.
type wrFile struct{ f *wrFiles }

func (w *wrFile) Release() { w.f.released++ }

// wrEnv is one domain with a manager S (PID 1) and a client C (PID 2). The
// guest memory is the memory of the commands. Only the client writes commands
// in the tests, unless a test says otherwise.
type wrEnv struct {
	t      *testing.T
	d      *bcore.Domain
	s, c   *bcore.Proc
	sm, cm *wrMem
	g      *wrGuest
	fds    *wrFiles
	closed []int32
	st, ct *bcore.Thread // thread 1 of S, thread 2 of C
}

func newWrEnv(t *testing.T, mgrFlags uint32) *wrEnv {
	t.Helper()
	return newWrEnvSpace(t, mgrFlags, wrSpace, 4<<20)
}

func newWrEnvSize(t *testing.T, mgrFlags uint32, guestSize int) *wrEnv {
	t.Helper()
	return newWrEnvSpace(t, mgrFlags, wrSpace, guestSize)
}

func newWrEnvSpace(t *testing.T, mgrFlags uint32, space uint64, guestSize int) *wrEnv {
	t.Helper()
	e := &wrEnv{
		t:   t,
		d:   bcore.NewDomain(),
		sm:  &wrMem{b: make([]byte, space)},
		cm:  &wrMem{b: make([]byte, space)},
		g:   newWrGuest(guestSize),
		fds: &wrFiles{bad: map[int32]bool{}},
	}
	e.s = e.d.OpenProc(bcore.ProcOptions{PID: 1, KUID: 0})
	e.c = e.d.OpenProc(bcore.ProcOptions{PID: 2, KUID: 1000})
	if err := e.s.SetBuffer(space, e.sm); err != nil {
		t.Fatalf("SetBuffer(S): %v", err)
	}
	if err := e.c.SetBuffer(space, e.cm); err != nil {
		t.Fatalf("SetBuffer(C): %v", err)
	}
	e.s.SetBase(wrSBase)
	e.c.SetBase(wrCBase)
	if err := e.s.SetContextManager(0, wrMgrPtr, 0, mgrFlags); err != nil {
		t.Fatalf("SetContextManager: %v", err)
	}
	e.st = e.s.Thread(1)
	e.ct = e.c.Thread(2)
	return e
}

// watch starts the checks of the fake memory for the write buffer of bwr.
func (e *wrEnv) watch(bwr *linux.BinderWriteRead) {
	e.g.watchLo = hostarch.Addr(bwr.WriteBuffer)
	e.g.watchHi = e.g.watchLo + hostarch.Addr(bwr.WriteSize)
	e.g.watchMax = 0
	e.g.wrapped = false
}

// checkCopies fails the test when a copy of the watched buffer took more than
// 4096 bytes, or when a copy used a wrapped address.
func (e *wrEnv) checkCopies() {
	e.t.Helper()
	if e.g.watchMax > 4096 {
		e.t.Errorf("a copy of the write buffer took %d bytes, more than 4096", e.g.watchMax)
	}
	if e.g.wrapped {
		e.t.Error("a copy used a wrapped address")
	}
}

// write runs writeCommands of the thread th of the process p on cmds. It stores
// cmds in the guest memory first. It returns the bwr that was used.
func (e *wrEnv) write(p *bcore.Proc, th *bcore.Thread, cmds []byte) (*linux.BinderWriteRead, error) {
	bwr := &linux.BinderWriteRead{WriteSize: uint64(len(cmds)), WriteBuffer: uint64(e.g.put(cmds))}
	e.watch(bwr)
	err := writeCommands(e.g, e.fds.source, e.closeFD, p, th, bwr)
	e.checkCopies()
	return bwr, err
}

func (e *wrEnv) closeFD(fd int32) { e.closed = append(e.closed, fd) }

// place stores data and offsets in the guest memory. It returns their user addresses.
func (e *wrEnv) place(data []byte, offs []uint64) (uint64, uint64) {
	return uint64(e.g.put(data)), uint64(e.g.put(wrLE64(offs...)))
}

// tdFor stores data and offsets in the guest memory. It returns the body of a
// transaction that sends them. The binder transaction code is 1.
func (e *wrEnv) tdFor(data []byte, offs []uint64) wrTD {
	buf, at := e.place(data, offs)
	return wrTD{code: 1, dataSize: uint64(len(data)), offsSize: uint64(8 * len(offs)), buf: buf, offs: at}
}

// txn returns a transaction command to the manager with the given data and
// offsets.
func (e *wrEnv) txn(bc uint32, data []byte, offs []uint64, extra uint64) []byte {
	return wrTxn(bc, e.tdFor(data, offs), extra)
}

// wrLE32 returns the little-endian bytes of the values.
func wrLE32(vs ...uint32) []byte {
	b := make([]byte, 0, 4*len(vs))
	for _, v := range vs {
		b = binary.LittleEndian.AppendUint32(b, v)
	}
	return b
}

// wrLE64 returns the little-endian bytes of the values.
func wrLE64(vs ...uint64) []byte {
	b := make([]byte, 0, 8*len(vs))
	for _, v := range vs {
		b = binary.LittleEndian.AppendUint64(b, v)
	}
	return b
}

// wrCmd returns one command: its code, then its payload.
func wrCmd(code uint32, payload []byte) []byte {
	return append(wrLE32(code), payload...)
}

// wrTD is the body of a transaction command. The sizes and the addresses are
// written as they are, so a test can send a bad value.
type wrTD struct {
	target      uint64
	code, flags uint32
	dataSize    uint64
	offsSize    uint64
	buf, offs   uint64
}

func (t wrTD) bytes() []byte {
	b := wrLE64(t.target, 0)                        // target and cookie
	b = append(b, wrLE32(t.code, t.flags, 0, 0)...) // flags, sender PID, sender EUID
	return append(b, wrLE64(t.dataSize, t.offsSize, t.buf, t.offs)...)
}

// wrTxn returns a transaction command bc with the body td. The _SG codes add
// the extra size after the body.
func wrTxn(bc uint32, td wrTD, extra uint64) []byte {
	payload := td.bytes()
	if bc == uint32(linux.BC_TRANSACTION_SG) || bc == uint32(linux.BC_REPLY_SG) {
		payload = append(payload, wrLE64(extra)...)
	}
	return wrCmd(bc, payload)
}

// wrFlat returns a flat binder object of 24 bytes. Its flags are 0.
func wrFlat(typ uint32, binder, cookie uint64) []byte {
	return append(wrLE32(typ, 0), wrLE64(binder, cookie)...)
}

// wrFD returns a descriptor object of 24 bytes for the number fd.
func wrFD(fd uint32) []byte {
	return append(wrLE32(linux.BINDER_TYPE_FD, 0, fd, 0), wrLE64(0)...)
}

// wrPTR returns a scatter-gather object of 40 bytes. It has no parent, so its
// flags, its parent index, and its parent offset are 0.
func wrPTR(buf, length uint64) []byte {
	return append(wrLE32(linux.BINDER_TYPE_PTR, 0), wrLE64(buf, length, 0, 0)...)
}

// wrFDA returns a descriptor array object of 32 bytes.
func wrFDA(num, parent, parentOff uint64) []byte {
	return append(wrLE32(linux.BINDER_TYPE_FDA, 0), wrLE64(num, parent, parentOff)...)
}

// wrSplit splits return bytes into commands. The payload size of each command
// comes from bits 16 to 29 of its code.
func wrSplit(b []byte) [][]byte {
	var out [][]byte
	for len(b) >= 4 {
		n := 4 + int((binary.LittleEndian.Uint32(b)>>16)&0x3fff)
		n = min(n, len(b))
		out = append(out, b[:n])
		b = b[n:]
	}
	return out
}

// wrCodes returns the code of each command.
func wrCodes(cmds [][]byte) []uint32 {
	codes := make([]uint32, 0, len(cmds))
	for _, c := range cmds {
		codes = append(codes, binary.LittleEndian.Uint32(c))
	}
	return codes
}

// wrTDOf reads the transaction body of a BR_TRANSACTION or BR_REPLY command.
func wrTDOf(cmd []byte) linux.BinderTransactionData {
	if len(cmd) < 68 {
		return linux.BinderTransactionData{}
	}
	p := cmd[4:68]
	le := binary.LittleEndian
	return linux.BinderTransactionData{
		Target:      le.Uint64(p[0:]),
		Cookie:      le.Uint64(p[8:]),
		Code:        le.Uint32(p[16:]),
		Flags:       le.Uint32(p[20:]),
		SenderPID:   le.Uint32(p[24:]),
		SenderEUID:  le.Uint32(p[28:]),
		DataSize:    le.Uint64(p[32:]),
		OffsetsSize: le.Uint64(p[40:]),
		Buffer:      le.Uint64(p[48:]),
		Offsets:     le.Uint64(p[56:]),
	}
}

// wrAt returns n bytes of the buffer memory m at the user address addr. The
// offset 0 of m is at base.
func wrAt(m *wrMem, base, addr uint64, n int) []byte {
	off := addr - base
	return m.b[off : off+uint64(n)]
}

// wrRead reads the thread th until nothing more is ready, or until an item
// ends the read. It finishes each delivery as the glue does. It returns each
// command and each delivery.
func wrRead(t *testing.T, th *bcore.Thread) (cmds [][]byte, dls []*bcore.Delivery) {
	t.Helper()
	th.BeginRead()
	for {
		it := th.Next(bcore.MaxItem)
		if it == nil {
			break
		}
		if it.Delivery != nil {
			dls = append(dls, it.Delivery)
			cmds = append(cmds, th.EncodeDelivery(it.Delivery))
			th.FinishDelivery(it.Delivery)
		} else {
			cmds = append(cmds, wrSplit(it.Bytes)...)
		}
		if it.Stop {
			break
		}
	}
	th.FinishRead(false)
	return cmds, dls
}

// wrWantCodes fails the test unless the commands are exactly the codes in want.
func wrWantCodes(t *testing.T, cmds [][]byte, want ...uint32) {
	t.Helper()
	if got := wrCodes(cmds); !slices.Equal(got, want) {
		t.Fatalf("return codes = %#x, want %#x", got, want)
	}
}

// wrHasCode reports whether one of the commands has the code.
func wrHasCode(cmds [][]byte, code uint32) bool {
	return slices.Contains(wrCodes(cmds), code)
}

// wrEntered reports whether the thread th may take a spawn request. The thread
// has that right only after BC_ENTER_LOOPER.
func wrEntered(th *bcore.Thread) bool {
	th.BeginRead()
	return th.FinishRead(true)
}

// wrReadAll reads the thread th until a read returns nothing. A thread reads its
// own work before the process work, so one call can need several reads.
func wrReadAll(t *testing.T, th *bcore.Thread) [][]byte {
	t.Helper()
	var cmds [][]byte
	for {
		got, _ := wrRead(t, th)
		if len(got) == 0 {
			return cmds
		}
		cmds = append(cmds, got...)
	}
}

// wrCall makes the client thread th call the manager, and it makes the manager
// read the call.
func wrCall(t *testing.T, e *wrEnv, th *bcore.Thread) {
	t.Helper()
	cmd := e.txn(linux.BC_TRANSACTION, []byte("call"), nil, 0)
	if _, err := e.write(e.c, th, cmd); err != nil {
		t.Fatalf("writeCommands(call): %v", err)
	}
	if cmds := wrReadAll(t, e.st); !wrHasCode(cmds, linux.BR_TRANSACTION) {
		t.Fatalf("the manager got %#x, want BR_TRANSACTION", wrCodes(cmds))
	}
}

// wrExtError fails the test unless th has the extended error BR_FAILED_REPLY
// with param. param is the negative errno.
func wrExtError(t *testing.T, th *bcore.Thread, param int32) {
	t.Helper()
	const br = linux.BR_FAILED_REPLY
	ext := th.TakeExtendedError()
	if ext.Command != br || ext.Param != param {
		t.Fatalf("extended error = {command %#x, param %d}, want {command %#x, param %d}", ext.Command, ext.Param, br, param)
	}
}

func TestWriteTwoCommands(t *testing.T) {
	e := newWrEnv(t, wrAcceptFDs)
	e.c.SetMaxThreads(1)
	cmds := append(wrCmd(linux.BC_ENTER_LOOPER, nil), wrCmd(linux.BC_ACQUIRE, wrLE32(0))...)
	bwr, err := e.write(e.c, e.ct, cmds)
	if err != nil {
		t.Fatalf("writeCommands: %v", err)
	}
	if bwr.WriteConsumed != uint64(len(cmds)) {
		t.Fatalf("WriteConsumed = %d, want %d", bwr.WriteConsumed, len(cmds))
	}
	// BC_ENTER_LOOPER lets the thread take a spawn request.
	if !wrEntered(e.ct) {
		t.Error("BC_ENTER_LOOPER had no effect")
	}
	// BC_ACQUIRE of handle 0 takes a strong reference to the manager. A flat
	// handle object needs that reference, so the manager gets a binder object.
	data := wrFlat(linux.BINDER_TYPE_HANDLE, 0, 0)
	if _, err := e.write(e.c, e.ct, e.txn(linux.BC_TRANSACTION, data, []uint64{0}, 0)); err != nil {
		t.Fatalf("writeCommands(handle): %v", err)
	}
	got, _ := wrRead(t, e.st)
	wrWantCodes(t, got, linux.BR_TRANSACTION)
	body := wrAt(e.sm, wrSBase, wrTDOf(got[0]).Buffer, 4)
	if binary.LittleEndian.Uint32(body) != linux.BINDER_TYPE_BINDER {
		t.Error("BC_ACQUIRE had no effect: the handle object was not translated")
	}
}

func TestWriteBadAfterGood(t *testing.T) {
	e := newWrEnv(t, wrAcceptFDs)
	good := wrCmd(linux.BC_ENTER_LOOPER, nil)
	cmds := append(append([]byte{}, good...), wrLE32(0xdeadbeef)...)
	bwr, err := e.write(e.c, e.ct, cmds)
	if !linuxerr.Equals(linuxerr.EINVAL, err) {
		t.Fatalf("writeCommands = %v, want EINVAL", err)
	}
	if bwr.WriteConsumed != uint64(len(good)) {
		t.Fatalf("WriteConsumed = %d, want %d", bwr.WriteConsumed, len(good))
	}
}

// TestWriteExecError checks that a command that fails is not counted. The
// manager cannot take a reference to itself, so its BC_ACQUIRE of handle 0 fails.
func TestWriteExecError(t *testing.T) {
	e := newWrEnv(t, wrAcceptFDs)
	cmds := append(wrCmd(linux.BC_ENTER_LOOPER, nil), wrCmd(linux.BC_ACQUIRE, wrLE32(0))...)
	bwr, err := e.write(e.s, e.st, cmds)
	if !linuxerr.Equals(linuxerr.EINVAL, err) {
		t.Fatalf("writeCommands = %v, want EINVAL", err)
	}
	if bwr.WriteConsumed != 4 {
		t.Fatalf("WriteConsumed = %d, want 4 (only BC_ENTER_LOOPER ran)", bwr.WriteConsumed)
	}
}

func TestWriteShort(t *testing.T) {
	e := newWrEnv(t, wrAcceptFDs)
	full := [][]byte{
		e.txn(linux.BC_TRANSACTION, []byte("0123456789abcdef"), nil, 0),
		wrCmd(linux.BC_INCREFS, wrLE32(0)),
		e.txn(linux.BC_TRANSACTION_SG, nil, nil, 16),
	}
	for _, cmd := range full {
		for n := 1; n < len(cmd); n++ {
			bwr, err := e.write(e.c, e.ct, cmd[:n])
			if !linuxerr.Equals(linuxerr.EINVAL, err) {
				t.Fatalf("%d of %d bytes: writeCommands = %v, want EINVAL", n, len(cmd), err)
			}
			if bwr.WriteConsumed != 0 {
				t.Fatalf("%d of %d bytes: WriteConsumed = %d, want 0", n, len(cmd), bwr.WriteConsumed)
			}
		}
	}
	if cmds, _ := wrRead(t, e.st); len(cmds) != 0 {
		t.Fatalf("a short command ran: manager got %#x", wrCodes(cmds))
	}
}

func TestWriteManyCommands(t *testing.T) {
	e := newWrEnv(t, wrAcceptFDs)
	cmds := bytes.Repeat(wrCmd(linux.BC_INCREFS, wrLE32(0)), 100000)
	start := time.Now()
	bwr, err := e.write(e.c, e.ct, cmds)
	elapsed := time.Since(start)
	if err != nil {
		t.Fatalf("writeCommands: %v", err)
	}
	// Each command adds its size only after it ran without an error.
	if bwr.WriteConsumed != uint64(len(cmds)) {
		t.Fatalf("WriteConsumed = %d, want %d", bwr.WriteConsumed, len(cmds))
	}
	if elapsed > 5*time.Second {
		t.Fatalf("100000 commands took %v", elapsed)
	}
	// The copies must stay linear in the buffer size.
	if e.g.copied > 2*uint64(len(cmds)) {
		t.Fatalf("copied %d bytes for a buffer of %d bytes", e.g.copied, len(cmds))
	}
}

// TestWriteCopySize checks that each copy of the write buffer is a full chunk
// of 4096 bytes, and never more.
func TestWriteCopySize(t *testing.T) {
	e := newWrEnv(t, wrAcceptFDs)
	cmds := bytes.Repeat(wrCmd(linux.BC_ENTER_LOOPER, nil), 16384) // 64 KiB
	if _, err := e.write(e.c, e.ct, cmds); err != nil {
		t.Fatalf("writeCommands: %v", err)
	}
	if e.g.watchMax != 4096 {
		t.Fatalf("the largest copy of the write buffer = %d bytes, want 4096", e.g.watchMax)
	}
}

func TestWriteChunkBorder(t *testing.T) {
	data := []byte("0123456789abcdef")
	for _, tc := range []struct {
		name string
		skip int // WriteConsumed at the start
	}{
		{"crosses the 4096 border", 0},
		{"starts at offset 4095", 3},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newWrEnv(t, wrAcceptFDs)
			// 4 + 511*8 = 4092 bytes of commands, so the transaction starts at
			// skip+4092. It is 68 bytes long.
			prefix := wrCmd(linux.BC_ENTER_LOOPER, nil)
			for range 511 {
				prefix = append(prefix, wrCmd(linux.BC_INCREFS, wrLE32(0))...)
			}
			txn := e.txn(linux.BC_TRANSACTION, data, nil, 0)
			cmds := append(append(bytes.Repeat([]byte{0xee}, tc.skip), prefix...), txn...)
			bwr := &linux.BinderWriteRead{
				WriteConsumed: uint64(tc.skip),
				WriteSize:     uint64(len(cmds)),
				WriteBuffer:   uint64(e.g.put(cmds)),
			}
			if err := writeCommands(e.g, e.fds.source, e.closeFD, e.c, e.ct, bwr); err != nil {
				t.Fatalf("writeCommands: %v", err)
			}
			if bwr.WriteConsumed != uint64(len(cmds)) {
				t.Fatalf("WriteConsumed = %d, want %d", bwr.WriteConsumed, len(cmds))
			}
			got, _ := wrRead(t, e.st)
			wrWantCodes(t, got, linux.BR_TRANSACTION)
			if !bytes.Equal(wrAt(e.sm, wrSBase, wrTDOf(got[0]).Buffer, len(data)), data) {
				t.Fatal("the transaction data did not arrive")
			}
		})
	}
}

func TestWriteFault(t *testing.T) {
	cmds := append(append(wrCmd(linux.BC_ENTER_LOOPER, nil), wrCmd(linux.BC_INCREFS, wrLE32(0))...), wrCmd(linux.BC_INCREFS, wrLE32(0))...)
	run := func(e *wrEnv, readable int, size uint64) (*linux.BinderWriteRead, error) {
		addr := e.g.put(cmds)
		e.g.limit = uint64(addr-e.g.base) + uint64(readable)
		bwr := &linux.BinderWriteRead{WriteSize: size, WriteBuffer: uint64(addr)}
		return bwr, writeCommands(e.g, e.fds.source, e.closeFD, e.c, e.ct, bwr)
	}
	t.Run("third command faults", func(t *testing.T) {
		e := newWrEnv(t, wrAcceptFDs)
		// 4 + 8 bytes are whole. The third command has 5 of its 8 bytes.
		bwr, err := run(e, 17, uint64(len(cmds)))
		if !linuxerr.Equals(linuxerr.EFAULT, err) {
			t.Fatalf("writeCommands = %v, want EFAULT", err)
		}
		if bwr.WriteConsumed != 12 {
			t.Fatalf("WriteConsumed = %d, want 12", bwr.WriteConsumed)
		}
	})
	t.Run("first byte faults", func(t *testing.T) {
		e := newWrEnv(t, wrAcceptFDs)
		bwr, err := run(e, 0, uint64(len(cmds)))
		if !linuxerr.Equals(linuxerr.EFAULT, err) {
			t.Fatalf("writeCommands = %v, want EFAULT", err)
		}
		if bwr.WriteConsumed != 0 {
			t.Fatalf("WriteConsumed = %d, want 0", bwr.WriteConsumed)
		}
	})
	t.Run("buffer ends after the last command", func(t *testing.T) {
		e := newWrEnv(t, wrAcceptFDs)
		bwr, err := run(e, len(cmds), uint64(len(cmds)))
		if err != nil {
			t.Fatalf("writeCommands = %v, want nil", err)
		}
		if bwr.WriteConsumed != uint64(len(cmds)) {
			t.Fatalf("WriteConsumed = %d, want %d", bwr.WriteConsumed, len(cmds))
		}
	})
	t.Run("address outside the guest", func(t *testing.T) {
		e := newWrEnv(t, wrAcceptFDs)
		bwr := &linux.BinderWriteRead{WriteSize: uint64(len(cmds)), WriteBuffer: 0x10}
		if err := writeCommands(e.g, e.fds.source, e.closeFD, e.c, e.ct, bwr); !linuxerr.Equals(linuxerr.EFAULT, err) {
			t.Fatalf("writeCommands = %v, want EFAULT", err)
		}
		if bwr.WriteConsumed != 0 {
			t.Fatalf("WriteConsumed = %d, want 0", bwr.WriteConsumed)
		}
	})
}

func TestWriteConsumedOffset(t *testing.T) {
	e := newWrEnv(t, wrAcceptFDs)
	// The first 4 bytes are junk, so they must be skipped.
	cmds := append(wrLE32(0xdeadbeef), wrCmd(linux.BC_ENTER_LOOPER, nil)...)
	cmds = append(cmds, wrCmd(linux.BC_INCREFS, wrLE32(0))...)
	bwr := &linux.BinderWriteRead{WriteConsumed: 4, WriteSize: uint64(len(cmds)), WriteBuffer: uint64(e.g.put(cmds))}
	if err := writeCommands(e.g, e.fds.source, e.closeFD, e.c, e.ct, bwr); err != nil {
		t.Fatalf("writeCommands: %v", err)
	}
	if bwr.WriteConsumed != uint64(len(cmds)) {
		t.Fatalf("WriteConsumed = %d, want %d", bwr.WriteConsumed, len(cmds))
	}

	// Above WriteSize nothing runs. The junk would give EINVAL if it ran.
	bwr2 := &linux.BinderWriteRead{WriteConsumed: 12, WriteSize: 8, WriteBuffer: uint64(e.g.put(wrLE32(0xdeadbeef)))}
	if err := writeCommands(e.g, e.fds.source, e.closeFD, e.c, e.ct, bwr2); err != nil {
		t.Fatalf("WriteConsumed above WriteSize: writeCommands = %v, want nil", err)
	}
	if bwr2.WriteConsumed != 12 {
		t.Fatalf("WriteConsumed = %d, want 12", bwr2.WriteConsumed)
	}

	// The buffer ends at the top of the address space. The end must not wrap.
	bwr3 := &linux.BinderWriteRead{WriteSize: 0x200, WriteBuffer: 0xffff_ffff_ffff_ff00}
	if err := writeCommands(e.g, e.fds.source, e.closeFD, e.c, e.ct, bwr3); !linuxerr.Equals(linuxerr.EFAULT, err) {
		t.Fatalf("buffer at the top of the address space: writeCommands = %v, want EFAULT", err)
	}
	if bwr3.WriteConsumed != 0 {
		t.Fatalf("WriteConsumed = %d, want 0", bwr3.WriteConsumed)
	}
}

// TestWriteInterrupted checks the interrupt check. After every 256 commands the
// write returns EINTR while the task is interrupted.
func TestWriteInterrupted(t *testing.T) {
	e := newWrEnv(t, wrAcceptFDs)
	cmds := bytes.Repeat(wrCmd(linux.BC_ENTER_LOOPER, nil), 10000)
	bwr := &linux.BinderWriteRead{WriteSize: uint64(len(cmds)), WriteBuffer: uint64(e.g.put(cmds))}
	run := func() error {
		return writeCommands(e.g, e.fds.source, e.closeFD, e.c, e.ct, bwr)
	}
	e.g.intr = true
	if err := run(); !linuxerr.Equals(linuxerr.EINTR, err) {
		t.Fatalf("first call = %v, want EINTR", err)
	}
	if bwr.WriteConsumed != 256*4 {
		t.Fatalf("WriteConsumed = %d, want %d", bwr.WriteConsumed, 256*4)
	}
	// The same bwr continues where the first call stopped.
	if err := run(); !linuxerr.Equals(linuxerr.EINTR, err) {
		t.Fatalf("second call = %v, want EINTR", err)
	}
	if bwr.WriteConsumed != 2*256*4 {
		t.Fatalf("WriteConsumed = %d, want %d", bwr.WriteConsumed, 2*256*4)
	}
	// Without an interrupt the rest runs.
	e.g.intr = false
	if err := run(); err != nil {
		t.Fatalf("third call = %v, want nil", err)
	}
	if bwr.WriteConsumed != uint64(len(cmds)) {
		t.Fatalf("WriteConsumed = %d, want %d", bwr.WriteConsumed, len(cmds))
	}
}

// TestWriteInterruptedBelowLimit checks that fewer than 256 commands complete
// with nil, even when an interrupt is pending.
func TestWriteInterruptedBelowLimit(t *testing.T) {
	e := newWrEnv(t, wrAcceptFDs)
	e.g.intr = true
	cmds := bytes.Repeat(wrCmd(linux.BC_ENTER_LOOPER, nil), 255)
	bwr, err := e.write(e.c, e.ct, cmds)
	if err != nil {
		t.Fatalf("writeCommands = %v, want nil", err)
	}
	if bwr.WriteConsumed != uint64(len(cmds)) {
		t.Fatalf("WriteConsumed = %d, want %d", bwr.WriteConsumed, len(cmds))
	}
}

// TestWriteInterruptedTask checks that a task with a pending signal gets EINTR
// from a write of a 64 MiB buffer, and that it does so quickly.
func TestWriteInterruptedTask(t *testing.T) {
	f := newBDFixture(t)
	dev := NewDevice()
	w := f.a
	bfd := w.open(t, dev, 0)
	cmds := bytes.Repeat(wrCmd(linux.BC_ENTER_LOOPER, nil), 1024) // 4096 bytes

	var problems []string
	var err error
	var consumed uint64
	var elapsed time.Duration
	w.run(func(task *kernel.Task) {
		if _, serr := task.ThreadGroup().SetSigAction(linux.SIGUSR1, &linux.SigAction{
			Handler:  0x400000,
			Flags:    linux.SA_RESTORER,
			Restorer: 0x400000,
		}); serr != nil {
			problems = append(problems, "SetSigAction: "+serr.Error())
			return
		}
		addr, merr := task.MemoryManager().MMap(task, memmap.MMapOpts{
			Length:   64 << 20,
			Private:  true,
			Perms:    hostarch.ReadWrite,
			MaxPerms: hostarch.AnyAccess,
		})
		if merr != nil {
			problems = append(problems, "MMap: "+merr.Error())
			return
		}
		if _, cerr := task.CopyOutBytes(addr, cmds); cerr != nil {
			problems = append(problems, "CopyOutBytes: "+cerr.Error())
			return
		}
		// The signal is sent from the task itself, so it stays pending for the write.
		if serr := task.SendSignal(kernel.SignalInfoPriv(linux.SIGUSR1)); serr != nil {
			problems = append(problems, "SendSignal: "+serr.Error())
			return
		}
		proc := procOf(bfd)
		th := proc.Thread(w.tid())
		bwr := &linux.BinderWriteRead{WriteSize: 64 << 20, WriteBuffer: uint64(addr)}
		start := time.Now()
		err = writeCommands(task, taskFiles(task), bfd.Impl().(*fileDescription).closeFDs(task), proc, th, bwr)
		elapsed = time.Since(start)
		consumed = bwr.WriteConsumed
	})
	if len(problems) != 0 {
		t.Fatal(problems)
	}
	if !linuxerr.Equals(linuxerr.EINTR, err) {
		t.Fatalf("writeCommands = %v, want EINTR", err)
	}
	if consumed != 256*4 {
		t.Fatalf("WriteConsumed = %d, want %d", consumed, 256*4)
	}
	if elapsed > 2*time.Second {
		t.Fatalf("the interrupted write took %v", elapsed)
	}
}

func TestWriteTransaction(t *testing.T) {
	e := newWrEnv(t, wrAcceptFDs)
	pattern := []byte("gvx-txn!")
	data := append(wrFlat(linux.BINDER_TYPE_BINDER, 0x9000, 0x55), pattern...)
	buf, at := e.place(data, []uint64{0})
	td := wrTD{code: 0x1234, flags: linux.TF_ACCEPT_FDS, dataSize: 32, offsSize: 8, buf: buf, offs: at}
	if _, err := e.write(e.c, e.ct, wrTxn(linux.BC_TRANSACTION, td, 0)); err != nil {
		t.Fatalf("writeCommands: %v", err)
	}
	if e.ct.WriteStopped() {
		t.Fatal("the caller got a return error")
	}
	got, _ := wrRead(t, e.st)
	wrWantCodes(t, got, linux.BR_TRANSACTION)
	rd := wrTDOf(got[0])
	if rd.Code != 0x1234 || rd.Flags != linux.TF_ACCEPT_FDS || rd.Target != wrMgrPtr || rd.DataSize != 32 || rd.OffsetsSize != 8 {
		t.Fatalf("manager got code %#x flags %#x target %#x sizes %d/%d", rd.Code, rd.Flags, rd.Target, rd.DataSize, rd.OffsetsSize)
	}
	body := wrAt(e.sm, wrSBase, rd.Buffer, 32)
	le := binary.LittleEndian
	// The binder object is now a handle. The manager gets handle 1 for the client node.
	if le.Uint32(body[0:]) != linux.BINDER_TYPE_HANDLE || le.Uint64(body[8:]) != 1 || le.Uint64(body[16:]) != 0 {
		t.Fatalf("translated object = type %#x binder %d cookie %d", le.Uint32(body[0:]), le.Uint64(body[8:]), le.Uint64(body[16:]))
	}
	if !bytes.Equal(body[24:], pattern) {
		t.Fatalf("data after the object = %q, want %q", body[24:], pattern)
	}
	if le.Uint64(wrAt(e.sm, wrSBase, rd.Offsets, 8)) != 0 {
		t.Fatal("the offsets did not arrive")
	}
}

// wrWantHandleOne fails the test unless each reply in cmds, which the client read,
// starts with a handle object for handle 1.
func wrWantHandleOne(t *testing.T, e *wrEnv, cmds [][]byte) {
	t.Helper()
	for _, c := range cmds {
		if binary.LittleEndian.Uint32(c) == linux.BR_REPLY {
			body := wrAt(e.cm, wrCBase, wrTDOf(c).Buffer, 24)
			if binary.LittleEndian.Uint32(body) != linux.BINDER_TYPE_HANDLE || binary.LittleEndian.Uint64(body[8:]) != 1 {
				t.Fatalf("the client got object type %#x handle %d, want a handle 1", binary.LittleEndian.Uint32(body), binary.LittleEndian.Uint64(body[8:]))
			}
		}
	}
}

// TestWriteHandleOne checks that a call to handle 1 reaches the node of the
// process that the handle names, and not the manager. The client gets handle 1
// from a reply of the manager. That handle names the node of a third process.
func TestWriteHandleOne(t *testing.T) {
	e := newWrEnv(t, wrAcceptFDs)
	nm := &wrMem{b: make([]byte, wrSpace)}
	n := e.d.OpenProc(bcore.ProcOptions{PID: 3, KUID: 1000})
	if err := n.SetBuffer(wrSpace, nm); err != nil {
		t.Fatalf("SetBuffer(N): %v", err)
	}
	n.SetBase(wrNBase)
	n1 := n.Thread(3)

	// N sends a binder object for its node. The manager takes a reference to it.
	if _, err := e.write(n, n1, e.txn(linux.BC_TRANSACTION, wrFlat(linux.BINDER_TYPE_BINDER, 0x9000, 0x55), []uint64{0}, 0)); err != nil {
		t.Fatalf("writeCommands(N): %v", err)
	}
	if cmds := wrReadAll(t, e.st); !wrHasCode(cmds, linux.BR_TRANSACTION) {
		t.Fatalf("the manager got %#x, want BR_TRANSACTION", wrCodes(cmds))
	}
	if _, err := e.write(e.s, e.st, wrTxn(linux.BC_REPLY, wrTD{}, 0)); err != nil {
		t.Fatalf("writeCommands(reply to N): %v", err)
	}
	wrReadAll(t, n1)

	// The client calls the manager. The manager replies with its handle 1, which
	// names the node of N. The client gets handle 1 for that node.
	wrCall(t, e, e.ct)
	reply := e.txn(linux.BC_REPLY, wrFlat(linux.BINDER_TYPE_HANDLE, 1, 0), []uint64{0}, 0)
	if _, err := e.write(e.s, e.st, reply); err != nil {
		t.Fatalf("writeCommands(reply with handle): %v", err)
	}
	cmds := wrReadAll(t, e.ct)
	if !wrHasCode(cmds, linux.BR_REPLY) {
		t.Fatalf("the client got %#x, want BR_REPLY", wrCodes(cmds))
	}
	wrWantHandleOne(t, e, cmds)

	// The client calls handle 1. The call must reach N, with the cookie and the
	// pointer of N's node, and not the manager.
	buf, at := e.place([]byte("to-node!"), nil)
	td := wrTD{target: 1, code: 0x77, dataSize: 8, buf: buf, offs: at}
	if _, err := e.write(e.c, e.ct, wrTxn(linux.BC_TRANSACTION, td, 0)); err != nil {
		t.Fatalf("writeCommands(handle 1): %v", err)
	}
	got, _ := wrRead(t, n.Thread(4))
	wrWantCodes(t, got, linux.BR_TRANSACTION)
	rd := wrTDOf(got[0])
	if rd.Target != 0x9000 || rd.Cookie != 0x55 || rd.Code != 0x77 {
		t.Fatalf("N got target %#x cookie %#x code %#x, want 0x9000 0x55 0x77", rd.Target, rd.Cookie, rd.Code)
	}
	if !bytes.Equal(wrAt(nm, wrNBase, rd.Buffer, 8), []byte("to-node!")) {
		t.Fatal("the data did not arrive at N")
	}
	if cmds := wrReadAll(t, e.st); wrHasCode(cmds, linux.BR_TRANSACTION) {
		t.Fatal("the manager got the call for handle 1")
	}
}

func TestWriteSizes(t *testing.T) {
	cases := []struct {
		name  string
		bc    uint32
		td    wrTD
		extra uint64
		param int32
	}{
		{"data 5 MiB", uint32(linux.BC_TRANSACTION), wrTD{dataSize: 5 << 20, buf: 0x1000}, 0, -28},
		{"offsets 5 MiB", uint32(linux.BC_TRANSACTION), wrTD{offsSize: 5 << 20, offs: 0x1000}, 0, -28},
		{"extra 5 MiB", uint32(linux.BC_TRANSACTION_SG), wrTD{}, 5 << 20, -28},
		{"data, offsets, extra 2 MiB each", uint32(linux.BC_TRANSACTION_SG), wrTD{dataSize: 2 << 20, offsSize: 2 << 20, buf: 0x1000, offs: 0x1000}, 2 << 20, -28},
		{"data of 2^64-1", uint32(linux.BC_TRANSACTION), wrTD{dataSize: math.MaxUint64, buf: 0x1000}, 0, -28},
		{"offsets of 12", uint32(linux.BC_TRANSACTION), wrTD{offsSize: 12, offs: 0x1000}, 0, -22},
	}
	for i, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			e := newWrEnv(t, wrAcceptFDs)
			th := e.c.Thread(int32(10 + i))
			cmd := wrTxn(tc.bc, tc.td, tc.extra)
			before := e.g.copied
			bwr, err := e.write(e.c, th, cmd)
			if err != nil {
				t.Fatalf("writeCommands: %v", err)
			}
			if bwr.WriteConsumed != uint64(len(cmd)) {
				t.Fatalf("WriteConsumed = %d, want %d", bwr.WriteConsumed, len(cmd))
			}
			// Only the command itself is copied. No data is read.
			if copied := e.g.copied - before; copied != uint64(len(cmd)) {
				t.Fatalf("copied %d bytes, want only the %d command bytes", copied, len(cmd))
			}
			cmds, _ := wrRead(t, th)
			wrWantCodes(t, cmds, linux.BR_FAILED_REPLY)
			wrExtError(t, th, tc.param)
		})
	}
}

// TestWriteSizeLimit checks the limit of 4 MiB. Exactly 4 MiB is accepted and
// its data is read. 4 MiB + 1 is refused before any read.
func TestWriteSizeLimit(t *testing.T) {
	t.Run("4 MiB is accepted", func(t *testing.T) {
		e := newWrEnvSpace(t, wrAcceptFDs, 8<<20, 12<<20)
		data := make([]byte, 4<<20)
		data[0] = 0x5a
		cmd := e.txn(linux.BC_TRANSACTION, data, nil, 0)
		before := e.g.copied
		if _, err := e.write(e.c, e.ct, cmd); err != nil {
			t.Fatalf("writeCommands: %v", err)
		}
		if copied := e.g.copied - before; copied != uint64(len(cmd))+4<<20 {
			t.Fatalf("copied %d bytes, want the command and the 4 MiB of data", copied)
		}
		cmds, _ := wrRead(t, e.st)
		wrWantCodes(t, cmds, linux.BR_TRANSACTION)
		rd := wrTDOf(cmds[0])
		if rd.DataSize != 4<<20 || wrAt(e.sm, wrSBase, rd.Buffer, 1)[0] != 0x5a {
			t.Fatalf("the 4 MiB transaction did not arrive: size %d", rd.DataSize)
		}
	})
	t.Run("4 MiB + 1 is refused before a read", func(t *testing.T) {
		e := newWrEnv(t, wrAcceptFDs)
		th := e.c.Thread(50)
		cmd := wrTxn(linux.BC_TRANSACTION, wrTD{dataSize: 4<<20 + 1, buf: 0x1000}, 0)
		before := e.g.copied
		bwr, err := e.write(e.c, th, cmd)
		if err != nil {
			t.Fatalf("writeCommands: %v", err)
		}
		if bwr.WriteConsumed != uint64(len(cmd)) {
			t.Fatalf("WriteConsumed = %d, want %d", bwr.WriteConsumed, len(cmd))
		}
		if copied := e.g.copied - before; copied != uint64(len(cmd)) {
			t.Fatalf("copied %d bytes, want only the %d command bytes", copied, len(cmd))
		}
		cmds, _ := wrRead(t, th)
		wrWantCodes(t, cmds, linux.BR_FAILED_REPLY)
		wrExtError(t, th, -28)
	})
}

func TestWriteBadAddresses(t *testing.T) {
	cases := []struct {
		name  string
		build func(e *wrEnv) []byte
		param int32
	}{
		{"bad data address", func(e *wrEnv) []byte {
			return wrTxn(linux.BC_TRANSACTION, wrTD{dataSize: 16, buf: 0x10}, 0)
		}, -14},
		{"bad offsets address", func(e *wrEnv) []byte {
			return wrTxn(linux.BC_TRANSACTION, wrTD{offsSize: 8, offs: 0x10}, 0)
		}, -14},
		{"bad PTR buffer", func(e *wrEnv) []byte {
			buf, at := e.place(wrPTR(0x10, 16), []uint64{0})
			return wrTxn(linux.BC_TRANSACTION_SG, wrTD{dataSize: 40, offsSize: 8, buf: buf, offs: at}, 16)
		}, -14},
		{"FDA with a parent that is not before it", func(e *wrEnv) []byte {
			return e.txn(linux.BC_TRANSACTION, wrFDA(0, 0, 0), []uint64{0}, 0)
		}, -22},
	}
	for i, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			e := newWrEnv(t, wrAcceptFDs)
			th := e.c.Thread(int32(20 + i))
			if _, err := e.write(e.c, th, tc.build(e)); err != nil {
				t.Fatalf("writeCommands: %v", err)
			}
			cmds, _ := wrRead(t, th)
			wrWantCodes(t, cmds, linux.BR_FAILED_REPLY)
			wrExtError(t, th, tc.param)
		})
	}
}

// TestWriteBadObjects checks the errno that the glue reports when ScanObjects
// refuses the objects. An offset past the data, or below the end of the previous
// object, gives EFAULT (-14). A misaligned or malformed object gives EINVAL (-22).
func TestWriteBadObjects(t *testing.T) {
	binder := append(wrLE32(linux.BINDER_TYPE_BINDER, 0), wrLE64(0x7000, 0x8000)...)
	cases := []struct {
		name  string
		data  []byte
		offs  []uint64
		param int32
	}{
		{"offset past the data", binder, []uint64{28}, -14},
		{"misaligned and past the data", binder, []uint64{26}, -14},
		{"offset below the previous end", append(append([]byte{}, binder...), binder...), []uint64{0, 8}, -14},
		{"misaligned inside the data", append(make([]byte, 2), binder...), []uint64{2}, -22},
		{"offset equal to the length", binder, []uint64{24}, -22},
		{"unknown type", append(wrLE32(0x12345678), make([]byte, 20)...), []uint64{0}, -22},
	}
	for i, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			e := newWrEnv(t, wrAcceptFDs)
			th := e.c.Thread(int32(40 + i))
			if _, err := e.write(e.c, th, e.txn(linux.BC_TRANSACTION, tc.data, tc.offs, 0)); err != nil {
				t.Fatalf("writeCommands: %v", err)
			}
			cmds, _ := wrRead(t, th)
			wrWantCodes(t, cmds, linux.BR_FAILED_REPLY)
			wrExtError(t, th, tc.param)
		})
	}
}

// TestWriteReplyFailures checks that every failure of a transaction also fails a
// reply. The client gets BR_FAILED_REPLY as its reply, and the manager gets
// BR_TRANSACTION_COMPLETE.
func TestWriteReplyFailures(t *testing.T) {
	good := func(e *wrEnv) uint64 { return uint64(e.g.put(bytes.Repeat([]byte{1}, 16))) }
	cases := []struct {
		name  string
		bc    uint32
		build func(e *wrEnv) (wrTD, uint64)
		param int32
	}{
		{"data 5 MiB", uint32(linux.BC_REPLY), func(*wrEnv) (wrTD, uint64) {
			return wrTD{dataSize: 5 << 20, buf: 0x1000}, 0
		}, -28},
		{"offsets 5 MiB", uint32(linux.BC_REPLY), func(*wrEnv) (wrTD, uint64) {
			return wrTD{offsSize: 5 << 20, offs: 0x1000}, 0
		}, -28},
		{"extra 5 MiB", uint32(linux.BC_REPLY_SG), func(*wrEnv) (wrTD, uint64) {
			return wrTD{}, 5 << 20
		}, -28},
		{"data, offsets, extra 2 MiB each", uint32(linux.BC_REPLY_SG), func(*wrEnv) (wrTD, uint64) {
			return wrTD{dataSize: 2 << 20, offsSize: 2 << 20, buf: 0x1000, offs: 0x1000}, 2 << 20
		}, -28},
		{"data of 2^64-1", uint32(linux.BC_REPLY), func(*wrEnv) (wrTD, uint64) {
			return wrTD{dataSize: math.MaxUint64, buf: 0x1000}, 0
		}, -28},
		{"offsets of 12", uint32(linux.BC_REPLY), func(*wrEnv) (wrTD, uint64) {
			return wrTD{offsSize: 12, offs: 0x1000}, 0
		}, -22},
		{"bad data", uint32(linux.BC_REPLY), func(*wrEnv) (wrTD, uint64) {
			return wrTD{dataSize: 16, buf: 0x10}, 0
		}, -14},
		{"bad offsets", uint32(linux.BC_REPLY), func(*wrEnv) (wrTD, uint64) {
			return wrTD{offsSize: 8, offs: 0x10}, 0
		}, -14},
		{"bad object", uint32(linux.BC_REPLY), func(e *wrEnv) (wrTD, uint64) {
			// An object of an unknown type.
			return e.tdFor(append(wrLE32(0x12345678), make([]byte, 20)...), []uint64{0}), 0
		}, -22},
		{"sum of PTR lengths above extra", uint32(linux.BC_REPLY_SG), func(e *wrEnv) (wrTD, uint64) {
			data := append(wrPTR(good(e), 16), wrPTR(good(e), 16)...)
			return e.tdFor(data, []uint64{0, 40}), 24
		}, -22},
		{"bad PTR buffer", uint32(linux.BC_REPLY_SG), func(e *wrEnv) (wrTD, uint64) {
			return e.tdFor(wrPTR(0x10, 16), []uint64{0}), 16
		}, -14},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			e := newWrEnv(t, wrAcceptFDs)
			wrCall(t, e, e.ct)
			td, extra := tc.build(e)
			if _, err := e.write(e.s, e.st, wrTxn(tc.bc, td, extra)); err != nil {
				t.Fatalf("writeCommands: %v", err)
			}
			if cmds := wrReadAll(t, e.ct); !wrHasCode(cmds, linux.BR_FAILED_REPLY) {
				t.Fatalf("the client got %#x, want BR_FAILED_REPLY", wrCodes(cmds))
			}
			if cmds := wrReadAll(t, e.st); !wrHasCode(cmds, linux.BR_TRANSACTION_COMPLETE) {
				t.Fatalf("the manager got %#x, want BR_TRANSACTION_COMPLETE", wrCodes(cmds))
			}
			wrExtError(t, e.st, tc.param)
		})
	}
}

func TestWriteStops(t *testing.T) {
	e := newWrEnv(t, wrAcceptFDs)
	e.c.SetMaxThreads(1)
	bad := wrTxn(linux.BC_TRANSACTION, wrTD{dataSize: math.MaxUint64}, 0)
	enter := wrCmd(linux.BC_ENTER_LOOPER, nil)
	bwr, err := e.write(e.c, e.ct, append(bad, enter...))
	if err != nil {
		t.Fatalf("writeCommands: %v", err)
	}
	if bwr.WriteConsumed != uint64(len(bad)) {
		t.Fatalf("WriteConsumed = %d, want %d", bwr.WriteConsumed, len(bad))
	}
	if wrEntered(e.ct) {
		t.Fatal("BC_ENTER_LOOPER ran after a failed transaction")
	}
	// The return error is not read yet, so a second call runs nothing.
	bwr2, err := e.write(e.c, e.ct, enter)
	if err != nil {
		t.Fatalf("second writeCommands: %v", err)
	}
	if bwr2.WriteConsumed != 0 {
		t.Fatalf("second WriteConsumed = %d, want 0", bwr2.WriteConsumed)
	}
	if wrEntered(e.ct) {
		t.Fatal("BC_ENTER_LOOPER ran while the return error was pending")
	}
}

func TestWriteFiles(t *testing.T) {
	t.Run("descriptor arrives", func(t *testing.T) {
		e := newWrEnv(t, wrAcceptFDs)
		if _, err := e.write(e.c, e.ct, e.txn(linux.BC_TRANSACTION, wrFD(7), []uint64{0}, 0)); err != nil {
			t.Fatalf("writeCommands: %v", err)
		}
		if !slices.Equal(e.fds.calls, []int32{7}) {
			t.Fatalf("files calls = %v, want [7]", e.fds.calls)
		}
		cmds, dls := wrRead(t, e.st)
		wrWantCodes(t, cmds, linux.BR_TRANSACTION)
		if len(dls) != 1 || len(dls[0].Files) != 1 {
			t.Fatalf("deliveries = %d, want one with one file", len(dls))
		}
		if want := wrTDOf(cmds[0]).Buffer - wrSBase + 8; dls[0].Files[0].Off != want {
			t.Fatalf("file offset = %d, want %d", dls[0].Files[0].Off, want)
		}
		if dls[0].Files[0].File == nil {
			t.Fatal("the file did not arrive")
		}
		if e.fds.released != 1 {
			t.Fatalf("released = %d, want 1 after the delivery", e.fds.released)
		}
	})
	t.Run("nil descriptor", func(t *testing.T) {
		e := newWrEnv(t, wrAcceptFDs)
		e.fds.bad[9] = true
		if _, err := e.write(e.c, e.ct, e.txn(linux.BC_TRANSACTION, wrFD(9), []uint64{0}, 0)); err != nil {
			t.Fatalf("writeCommands: %v", err)
		}
		cmds, _ := wrRead(t, e.ct)
		if !wrHasCode(cmds, linux.BR_FAILED_REPLY) {
			t.Fatalf("the caller got %#x, want BR_FAILED_REPLY", wrCodes(cmds))
		}
		wrExtError(t, e.ct, -9)
	})
	t.Run("nil descriptor before a bad PTR", func(t *testing.T) {
		e := newWrEnv(t, wrAcceptFDs)
		e.fds.bad[9] = true
		data := append(wrFD(9), wrPTR(0x10, 16)...)
		if _, err := e.write(e.c, e.ct, e.txn(linux.BC_TRANSACTION_SG, data, []uint64{0, 24}, 16)); err != nil {
			t.Fatalf("writeCommands: %v", err)
		}
		wrExtError(t, e.ct, -14)
		if e.fds.released != 0 {
			t.Fatalf("released = %d, want 0 for a nil descriptor", e.fds.released)
		}
	})
	t.Run("failure after two files releases both once", func(t *testing.T) {
		e := newWrEnv(t, wrAcceptFDs)
		data := append(append(wrFD(5), wrFD(6)...), wrPTR(0x10, 16)...)
		if _, err := e.write(e.c, e.ct, e.txn(linux.BC_TRANSACTION_SG, data, []uint64{0, 24, 48}, 16)); err != nil {
			t.Fatalf("writeCommands: %v", err)
		}
		wrExtError(t, e.ct, -14)
		if e.fds.released != 2 {
			t.Fatalf("released = %d, want 2", e.fds.released)
		}
	})
	t.Run("files released when the PTR sum fails", func(t *testing.T) {
		e := newWrEnv(t, wrAcceptFDs)
		good := uint64(e.g.put(bytes.Repeat([]byte{1}, 16)))
		data := append(append(wrFD(5), wrPTR(good, 16)...), wrPTR(good, 16)...)
		if _, err := e.write(e.c, e.ct, e.txn(linux.BC_TRANSACTION_SG, data, []uint64{0, 24, 64}, 24)); err != nil {
			t.Fatalf("writeCommands: %v", err)
		}
		wrExtError(t, e.ct, -22)
		if e.fds.released != 1 {
			t.Fatalf("released = %d, want 1", e.fds.released)
		}
	})
	t.Run("refused descriptor is released once", func(t *testing.T) {
		e := newWrEnv(t, 0) // the manager does not accept descriptors
		if _, err := e.write(e.c, e.ct, e.txn(linux.BC_TRANSACTION, wrFD(3), []uint64{0}, 0)); err != nil {
			t.Fatalf("writeCommands: %v", err)
		}
		wrExtError(t, e.ct, -1) // EPERM
		if e.fds.released != 1 {
			t.Fatalf("released = %d, want 1", e.fds.released)
		}
	})
	t.Run("FDA numbers in order", func(t *testing.T) {
		e := newWrEnv(t, wrAcceptFDs)
		nums := e.g.put(wrLE32(5, 6))
		// The PTR is at offset 8. A PTR at offset 0 cannot be a parent (section 9.1).
		data := append(make([]byte, 8), wrPTR(uint64(nums), 8)...)
		data = append(data, wrFDA(2, 0, 0)...)
		if _, err := e.write(e.c, e.ct, e.txn(linux.BC_TRANSACTION_SG, data, []uint64{8, 48}, 8)); err != nil {
			t.Fatalf("writeCommands: %v", err)
		}
		if !slices.Equal(e.fds.calls, []int32{5, 6}) {
			t.Fatalf("files calls = %v, want [5 6]", e.fds.calls)
		}
		cmds, dls := wrRead(t, e.st)
		wrWantCodes(t, cmds, linux.BR_TRANSACTION)
		if len(dls) != 1 || len(dls[0].Files) != 2 {
			t.Fatalf("delivery has %d files, want 2", len(dls[0].Files))
		}
		if dls[0].Files[1].Off != dls[0].Files[0].Off+4 {
			t.Fatalf("file offsets %d and %d are not 4 bytes apart", dls[0].Files[0].Off, dls[0].Files[1].Off)
		}
	})
	// The parent PTR is 8 bytes. Each case breaks one bound of the array. The
	// extra size is chosen so that only that bound can refuse the array.
	for _, tc := range []struct {
		name     string
		num, off uint64
		extra    uint64
	}{
		{"count of 2^64-1", math.MaxUint64, 0, 8},
		{"count above the parent length", 3, 0, 32},
		{"offset past the parent", 1, 8, 8},
	} {
		t.Run("hostile "+tc.name, func(t *testing.T) {
			e := newWrEnv(t, wrAcceptFDs)
			nums := e.g.put(wrLE32(5, 6))
			// The PTR is at offset 8. A PTR at offset 0 cannot be a parent (section 9.1).
			data := append(make([]byte, 8), wrPTR(uint64(nums), 8)...)
			data = append(data, wrFDA(tc.num, 0, tc.off)...)
			if _, err := e.write(e.c, e.ct, e.txn(linux.BC_TRANSACTION_SG, data, []uint64{8, 48}, tc.extra)); err != nil {
				t.Fatalf("writeCommands: %v", err)
			}
			if len(e.fds.calls) != 0 {
				t.Fatalf("files was called %d times", len(e.fds.calls))
			}
			wrExtError(t, e.ct, -22)
		})
	}
}

// TestWriteFDAParents checks FDA objects whose parent is not a valid PTR before
// them. The glue calls files for no number of such an array. The core refuses
// the object with EINVAL (-22).
func TestWriteFDAParents(t *testing.T) {
	cases := []struct {
		name  string
		build func(e *wrEnv) []byte
		calls []int32 // the files calls of the transaction
	}{
		{"parent 2^64-1", func(e *wrEnv) []byte {
			return e.txn(linux.BC_TRANSACTION, wrFDA(1, math.MaxUint64, 0), []uint64{0}, 0)
		}, nil},
		{"parent is the array itself", func(e *wrEnv) []byte {
			return e.txn(linux.BC_TRANSACTION, wrFDA(1, 0, 0), []uint64{0}, 0)
		}, nil},
		{"parent is a later object", func(e *wrEnv) []byte {
			good := uint64(e.g.put(wrLE32(1, 2)))
			data := append(wrFDA(1, 1, 0), wrPTR(good, 8)...)
			return e.txn(linux.BC_TRANSACTION_SG, data, []uint64{0, 32}, 8)
		}, nil},
		// The descriptor object calls files for its own number. The array does not.
		{"parent is a descriptor object", func(e *wrEnv) []byte {
			data := append(wrFD(7), wrFDA(1, 0, 0)...)
			return e.txn(linux.BC_TRANSACTION, data, []uint64{0, 24}, 0)
		}, []int32{7}},
		{"parent is a binder object", func(e *wrEnv) []byte {
			data := append(wrFlat(linux.BINDER_TYPE_BINDER, 0x9000, 0x55), wrFDA(1, 0, 0)...)
			return e.txn(linux.BC_TRANSACTION, data, []uint64{0, 24}, 0)
		}, nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			e := newWrEnv(t, wrAcceptFDs)
			th := e.c.Thread(40)
			if _, err := e.write(e.c, th, tc.build(e)); err != nil {
				t.Fatalf("writeCommands: %v", err)
			}
			if !slices.Equal(e.fds.calls, tc.calls) {
				t.Fatalf("files calls = %v, want %v", e.fds.calls, tc.calls)
			}
			wrExtError(t, th, -22)
		})
	}
}

// TestWriteFDBudget checks the limits on the descriptors of one transaction.
func TestWriteFDBudget(t *testing.T) {
	t.Run("overlapping arrays", func(t *testing.T) {
		e := newWrEnv(t, wrAcceptFDs)
		nums := e.g.put(wrLE32(1, 2, 3, 4))
		// The PTR is at offset 8. A PTR at offset 0 cannot be a parent (section 9.1).
		data := append(make([]byte, 8), wrPTR(uint64(nums), 16)...)
		data = append(data, wrFDA(4, 0, 0)...)
		data = append(data, wrFDA(4, 0, 0)...)
		if _, err := e.write(e.c, e.ct, e.txn(linux.BC_TRANSACTION_SG, data, []uint64{8, 48, 80}, 16)); err != nil {
			t.Fatalf("writeCommands: %v", err)
		}
		// The second array overlaps the first, so the core refuses it. The files
		// calls stay within extra/4 = 4.
		if len(e.fds.calls) > 4 {
			t.Fatalf("files was called %d times, the limit is 4", len(e.fds.calls))
		}
		wrExtError(t, e.ct, -22)
		if e.fds.released != 4 {
			t.Fatalf("released = %d, want the 4 resolved files", e.fds.released)
		}
	})
	t.Run("more than 32768 descriptors", func(t *testing.T) {
		// The data needs about 1 MiB of space in the target.
		e := newWrEnvSpace(t, wrAcceptFDs, 4<<20, 8<<20)
		const n = 32769
		var data []byte
		offs := make([]uint64, n)
		for i := range n {
			offs[i] = uint64(len(data))
			data = append(data, wrFD(uint32(i+1))...)
		}
		if _, err := e.write(e.c, e.ct, e.txn(linux.BC_TRANSACTION, data, offs, 0)); err != nil {
			t.Fatalf("writeCommands: %v", err)
		}
		if len(e.fds.calls) != 32768 {
			t.Fatalf("files was called %d times, want 32768", len(e.fds.calls))
		}
		// The descriptor above the limit has a nil entry, so the core gives EBADF.
		wrExtError(t, e.ct, -9)
		if e.fds.released != 32768 {
			t.Fatalf("released = %d, want 32768", e.fds.released)
		}
	})
	t.Run("array above 32768 descriptors", func(t *testing.T) {
		e := newWrEnvSpace(t, wrAcceptFDs, 4<<20, 8<<20)
		// 40000 numbers fit in the parent, but not in the limit of one transaction.
		parent := uint64(e.g.put(make([]byte, 4*40000)))
		// The PTR is at offset 8. A PTR at offset 0 cannot be a parent (section 9.1).
		data := append(make([]byte, 8), wrPTR(parent, 4*40000)...)
		data = append(data, wrFDA(40000, 0, 0)...)
		if _, err := e.write(e.c, e.ct, e.txn(linux.BC_TRANSACTION_SG, data, []uint64{8, 48}, 4*40000)); err != nil {
			t.Fatalf("writeCommands: %v", err)
		}
		if len(e.fds.calls) != 0 {
			t.Fatalf("files was called %d times, want 0", len(e.fds.calls))
		}
		// The array has no entry, so the core gives EBADF because the count is not met.
		wrExtError(t, e.ct, -9)
	})
}

func TestWritePTR(t *testing.T) {
	t.Run("scatter-gather data arrives", func(t *testing.T) {
		e := newWrEnv(t, wrAcceptFDs)
		pattern := bytes.Repeat([]byte("sg"), 12)
		src := e.g.put(pattern)
		if _, err := e.write(e.c, e.ct, e.txn(linux.BC_TRANSACTION_SG, wrPTR(uint64(src), 24), []uint64{0}, 24)); err != nil {
			t.Fatalf("writeCommands: %v", err)
		}
		cmds, _ := wrRead(t, e.st)
		wrWantCodes(t, cmds, linux.BR_TRANSACTION)
		td := wrTDOf(cmds[0])
		ptrBuf := binary.LittleEndian.Uint64(wrAt(e.sm, wrSBase, td.Buffer+8, 8))
		if !bytes.Equal(wrAt(e.sm, wrSBase, ptrBuf, 24), pattern) {
			t.Fatal("the scatter-gather data did not arrive")
		}
	})
	t.Run("sum of lengths above extra", func(t *testing.T) {
		e := newWrEnv(t, wrAcceptFDs)
		good := e.g.put(bytes.Repeat([]byte{1}, 16))
		// The second buffer is bad. A copy of it would give EFAULT, not EINVAL.
		data := append(wrPTR(uint64(good), 16), wrPTR(0x10, 16)...)
		if _, err := e.write(e.c, e.ct, e.txn(linux.BC_TRANSACTION_SG, data, []uint64{0, 40}, 24)); err != nil {
			t.Fatalf("writeCommands: %v", err)
		}
		wrExtError(t, e.ct, -22)
	})
	t.Run("length of 2^64-1", func(t *testing.T) {
		e := newWrEnv(t, wrAcceptFDs)
		if _, err := e.write(e.c, e.ct, e.txn(linux.BC_TRANSACTION_SG, wrPTR(0x10, math.MaxUint64), []uint64{0}, 16)); err != nil {
			t.Fatalf("writeCommands: %v", err)
		}
		wrExtError(t, e.ct, -22)
	})
	t.Run("address that wraps", func(t *testing.T) {
		e := newWrEnv(t, wrAcceptFDs)
		th := e.c.Thread(41)
		if _, err := e.write(e.c, th, wrTxn(linux.BC_TRANSACTION, wrTD{dataSize: 4096, buf: 0xffffffffffffff00}, 0)); err != nil {
			t.Fatalf("writeCommands: %v", err)
		}
		if e.g.wrapped {
			t.Fatal("CopyInBytes was called with a wrapped address")
		}
		wrExtError(t, th, -14)
	})
}

// TestWriteExtraOnlyForSG checks that a plain transaction has no scatter-gather
// area. Its Extra field is ignored. The command comes from sendTransaction
// directly, because writeCommands always sets Extra to 0 for a plain code.
func TestWriteExtraOnlyForSG(t *testing.T) {
	e := newWrEnv(t, wrAcceptFDs)
	th := e.c.Thread(30)
	sendTransaction(e.g, e.fds.source, th, bcore.Command{Code: uint32(linux.BC_TRANSACTION), Extra: 5 << 20})
	if th.WriteStopped() {
		t.Fatal("a plain transaction used its Extra field")
	}
	cmds, _ := wrRead(t, e.st)
	wrWantCodes(t, cmds, linux.BR_TRANSACTION)
}

func TestWriteReply(t *testing.T) {
	e := newWrEnv(t, wrAcceptFDs)
	// BC_REPLY.
	wrCall(t, e, e.ct)
	if _, err := e.write(e.s, e.st, e.txn(linux.BC_REPLY, []byte("reply-1 data"), nil, 0)); err != nil {
		t.Fatalf("BC_REPLY: %v", err)
	}
	cmds, _ := wrRead(t, e.ct)
	if !wrHasCode(cmds, linux.BR_REPLY) {
		t.Fatalf("the caller got %#x, want BR_REPLY", wrCodes(cmds))
	}
	for _, c := range cmds {
		if binary.LittleEndian.Uint32(c) == linux.BR_REPLY {
			if !bytes.Equal(wrAt(e.cm, wrCBase, wrTDOf(c).Buffer, 12), []byte("reply-1 data")) {
				t.Fatal("BC_REPLY data did not arrive")
			}
		}
	}
	// BC_REPLY_SG.
	wrCall(t, e, e.ct)
	if _, err := e.write(e.s, e.st, e.txn(linux.BC_REPLY_SG, []byte("reply-2 data"), nil, 0)); err != nil {
		t.Fatalf("BC_REPLY_SG: %v", err)
	}
	cmds, _ = wrRead(t, e.ct)
	if !wrHasCode(cmds, linux.BR_REPLY) {
		t.Fatalf("the caller got %#x after BC_REPLY_SG, want BR_REPLY", wrCodes(cmds))
	}
}

func TestWriteFreeBuffer(t *testing.T) {
	e := newWrEnv(t, wrAcceptFDs)
	nums := e.g.put(wrLE32(5, 6))
	// The PTR is at offset 8. A PTR at offset 0 cannot be a parent (section 9.1).
	data := append(make([]byte, 8), wrPTR(uint64(nums), 8)...)
	data = append(data, wrFDA(2, 0, 0)...)
	if _, err := e.write(e.c, e.ct, e.txn(linux.BC_TRANSACTION_SG, data, []uint64{8, 48}, 8)); err != nil {
		t.Fatalf("writeCommands: %v", err)
	}
	cmds, _ := wrRead(t, e.st)
	wrWantCodes(t, cmds, linux.BR_TRANSACTION)
	td := wrTDOf(cmds[0])
	// The buffer address of the PTR object is at its offset 8, and the object is at 8.
	ptrBuf := binary.LittleEndian.Uint64(wrAt(e.sm, wrSBase, td.Buffer+16, 8))
	if got := wrAt(e.sm, wrSBase, ptrBuf, 8); binary.LittleEndian.Uint32(got) != 5 || binary.LittleEndian.Uint32(got[4:]) != 6 {
		t.Fatalf("descriptor numbers in the buffer = %v, want [5 6]", got)
	}
	// A wrong address frees nothing. The right address closes both numbers once.
	if _, err := e.write(e.s, e.st, wrCmd(linux.BC_FREE_BUFFER, wrLE64(td.Buffer+8))); err != nil {
		t.Fatalf("BC_FREE_BUFFER (wrong address): %v", err)
	}
	if len(e.closed) != 0 {
		t.Fatalf("a wrong address closed %v", e.closed)
	}
	if _, err := e.write(e.s, e.st, wrCmd(linux.BC_FREE_BUFFER, wrLE64(td.Buffer))); err != nil {
		t.Fatalf("BC_FREE_BUFFER: %v", err)
	}
	if !slices.Equal(e.closed, []int32{5, 6}) {
		t.Fatalf("closed = %v, want [5 6]", e.closed)
	}
}

func TestWriteTaskFiles(t *testing.T) {
	f := newBDFixture(t)
	w := f.a
	pop := &vfs.PathOperation{Root: f.root, Start: f.root, Path: fspath.Parse("/init")}
	regular, err := f.vfsObj.OpenAt(f.sctx, f.creds, pop, &vfs.OpenOptions{Flags: linux.O_RDONLY})
	if err != nil {
		t.Fatalf("OpenAt: %v", err)
	}
	f.track(regular)
	opath, err := f.vfsObj.OpenAt(f.sctx, f.creds, pop, &vfs.OpenOptions{Flags: linux.O_PATH})
	if err != nil {
		t.Fatalf("OpenAt(O_PATH): %v", err)
	}
	f.track(opath)

	var problems []string
	var regularRefs, opathRefs [3]int64
	w.run(func(task *kernel.Task) {
		// Installing a file takes a reference for the table.
		nums, err := task.NewFDs(0, []*vfs.FileDescription{regular}, kernel.FDFlags{})
		if err != nil {
			problems = append(problems, "NewFDs: "+err.Error())
			return
		}
		regularRefs[0] = regular.ReadRefs()
		files := taskFiles(task)
		got := files(nums[0])
		ref, ok := got.(*fileRef)
		if !ok {
			problems = append(problems, "a real descriptor did not give a fileRef")
			return
		}
		regularRefs[1] = regular.ReadRefs()
		ref.Release()
		regularRefs[2] = regular.ReadRefs()
		if files(1000) != nil {
			problems = append(problems, "a bad number did not give an untyped nil")
		}

		pnums, err := task.NewFDs(0, []*vfs.FileDescription{opath}, kernel.FDFlags{})
		if err != nil {
			problems = append(problems, "NewFDs(O_PATH): "+err.Error())
			return
		}
		opathRefs[0] = opath.ReadRefs()
		if files(pnums[0]) != nil {
			problems = append(problems, "an O_PATH descriptor did not give nil")
		}
		opathRefs[1] = opath.ReadRefs()
	})
	if len(problems) != 0 {
		t.Fatal(problems)
	}
	if regularRefs[0] != 2 || regularRefs[1] != regularRefs[0]+1 || regularRefs[2] != regularRefs[0] {
		t.Fatalf("references of a regular file = %v, want the table reference added and dropped", regularRefs)
	}
	if opathRefs[1] != opathRefs[0] {
		t.Fatalf("references of an O_PATH file = %v, want no change", opathRefs)
	}
}

// TestWriteBinderFileRefused checks that a binder file is a bad descriptor, for
// the same device and for another device. Its reference count does not change.
func TestWriteBinderFileRefused(t *testing.T) {
	f := newBDFixture(t)
	w := f.a
	dev := NewDevice()
	sameDev := w.open(t, dev, 0)
	otherDev := w.open(t, NewDevice(), 0)
	fds := []*vfs.FileDescription{sameDev, otherDev}
	var problems []string
	var before, after [2]int64
	w.run(func(task *kernel.Task) {
		files := taskFiles(task)
		for i, fd := range fds {
			nums, err := task.NewFDs(0, []*vfs.FileDescription{fd}, kernel.FDFlags{})
			if err != nil {
				problems = append(problems, "NewFDs: "+err.Error())
				return
			}
			before[i] = fd.ReadRefs()
			if files(nums[0]) != nil {
				problems = append(problems, "a binder file was not refused")
			}
			after[i] = fd.ReadRefs()
		}
	})
	if len(problems) != 0 {
		t.Fatal(problems)
	}
	for i := range fds {
		if after[i] != before[i] {
			t.Fatalf("binder file %d: references %d after the refusal, want %d", i, after[i], before[i])
		}
	}
}

func TestWriteCloseFDs(t *testing.T) {
	f := newBDFixture(t)
	dev := NewDevice()
	owner := f.a
	bfd := owner.open(t, dev, 0)
	impl := bfd.Impl().(*fileDescription)
	pop := &vfs.PathOperation{Root: f.root, Start: f.root, Path: fspath.Parse("/init")}
	xfd, err := f.vfsObj.OpenAt(f.sctx, f.creds, pop, &vfs.OpenOptions{Flags: linux.O_RDONLY})
	if err != nil {
		t.Fatalf("OpenAt: %v", err)
	}
	f.track(xfd)

	var problems []string
	var num int32
	var before, after int64
	owner.run(func(task *kernel.Task) {
		nums, err := task.NewFDs(0, []*vfs.FileDescription{xfd}, kernel.FDFlags{})
		if err != nil {
			problems = append(problems, "NewFDs: "+err.Error())
			return
		}
		num = nums[0]
		before = xfd.ReadRefs()
		closeFD := impl.closeFDs(task)
		closeFD(num)
		if task.GetFile(num) != nil {
			problems = append(problems, "the opener still has the descriptor")
		}
		closeFD(12345) // an unknown number is ignored
		after = xfd.ReadRefs()
	})
	if len(problems) != 0 {
		t.Fatal(problems)
	}
	if after != before-1 {
		t.Fatalf("references = %d, want %d after the close", after, before-1)
	}

	// A task of another thread group closes nothing.
	other := f.b
	var otherNum int32
	var kept bool
	other.run(func(task *kernel.Task) {
		nums, err := task.NewFDs(0, []*vfs.FileDescription{xfd}, kernel.FDFlags{})
		if err != nil {
			problems = append(problems, "NewFDs(other): "+err.Error())
			return
		}
		otherNum = nums[0]
		impl.closeFDs(task)(otherNum)
		if got := task.GetFile(otherNum); got != nil {
			kept = true
			got.DecRef(task)
		}
	})
	if len(problems) != 0 {
		t.Fatal(problems)
	}
	if !kept {
		t.Fatal("a task of another thread group closed the descriptor")
	}
}

// TestWriteCloseFDsOnClose checks that closing a descriptor of a binder file
// runs its OnClose. The OnClose of a binder file flushes its process, so the
// thread of that process gets a return request.
func TestWriteCloseFDsOnClose(t *testing.T) {
	f := newBDFixture(t)
	owner := f.a
	bfd := owner.open(t, NewDevice(), 0)
	other := owner.open(t, NewDevice(), 0)
	impl := bfd.Impl().(*fileDescription)

	var problems []string
	var waiting *bcore.Thread
	owner.run(func(task *kernel.Task) {
		nums, err := task.NewFDs(0, []*vfs.FileDescription{other}, kernel.FDFlags{})
		if err != nil {
			problems = append(problems, "NewFDs: "+err.Error())
			return
		}
		waiting = procOf(other).Thread(77)
		impl.closeFDs(task)(nums[0])
		if task.GetFile(nums[0]) != nil {
			problems = append(problems, "the descriptor was not closed")
		}
	})
	if len(problems) != 0 {
		t.Fatal(problems)
	}
	if !waiting.NeedReturn() {
		t.Fatal("closing a binder file did not flush its process")
	}
}

// TestWriteAddressWrap checks that a copy never uses a wrapped address. The
// check is in the fake memory.
func TestWriteAddressWrap(t *testing.T) {
	e := newWrEnv(t, wrAcceptFDs)
	th := e.c.Thread(60)
	cmd := wrTxn(linux.BC_TRANSACTION, wrTD{dataSize: 4096, buf: 0xffffffffffffff00}, 0)
	if _, err := e.write(e.c, th, cmd); err != nil {
		t.Fatalf("writeCommands: %v", err)
	}
	if e.g.wrapped {
		t.Fatal("CopyInBytes was called with a wrapped address")
	}
	cmds, _ := wrRead(t, th)
	wrWantCodes(t, cmds, linux.BR_FAILED_REPLY)
	wrExtError(t, th, -14)
}

// wrFuzz layout of the guest memory of the fuzz test.
const (
	wrFuzzMem     = 64 << 10  // the fuzz commands start at offset 0
	wrFuzzData    = 64 << 10  // the fuzz memory bytes start here
	wrFuzzProbe   = 128 << 10 // data of the final probe, one whole space
	wrFuzzScratch = 192 << 10 // one command at a time is copied here
	wrFuzzSize    = 256 << 10
)

// wrDrain reads each transaction of the manager and frees its buffer. Each read
// uses a new thread, so a thread with a pending call cannot hide the work of the
// process.
func wrDrain(t *testing.T, e *wrEnv) {
	t.Helper()
	for tid := int32(100); ; tid++ {
		th := e.s.Thread(tid)
		cmds, _ := wrRead(t, th)
		if len(cmds) == 0 {
			return
		}
		for _, c := range cmds {
			switch binary.LittleEndian.Uint32(c) {
			case linux.BR_TRANSACTION, linux.BR_TRANSACTION_SEC_CTX, linux.BR_REPLY:
				e.runAt(t, e.s, th, wrCmd(linux.BC_FREE_BUFFER, wrLE64(wrTDOf(c).Buffer)))
			}
		}
	}
}

// runAt runs the commands cmds of the thread th of the process p. It copies cmds
// to the scratch area of the guest memory.
func (e *wrEnv) runAt(t *testing.T, p *bcore.Proc, th *bcore.Thread, cmds []byte) {
	t.Helper()
	copy(e.g.mem[wrFuzzScratch:], cmds)
	bwr := &linux.BinderWriteRead{WriteSize: uint64(len(cmds)), WriteBuffer: uint64(e.g.base) + wrFuzzScratch}
	if err := writeCommands(e.g, e.fds.source, e.closeFD, p, th, bwr); err != nil {
		t.Fatalf("writeCommands: %v", err)
	}
}

// wrProbe sends one transaction with a data area of the whole space of the
// manager. It can succeed only when that space is free again.
func wrProbe(t *testing.T, e *wrEnv) {
	t.Helper()
	th := e.c.Thread(200)
	cmd := wrTxn(linux.BC_TRANSACTION, wrTD{dataSize: wrSpace, buf: uint64(e.g.base) + wrFuzzProbe}, 0)
	e.runAt(t, e.c, th, cmd)
	if th.WriteStopped() {
		t.Fatal("the space of the manager is not free again")
	}
}

func FuzzWriteCommands(f *testing.F) {
	buf := uint64(wrGuestAt + wrFuzzData)
	seeds := [][]byte{
		wrCmd(linux.BC_ENTER_LOOPER, nil),
		append(wrCmd(linux.BC_INCREFS, wrLE32(0)), wrCmd(linux.BC_ACQUIRE, wrLE32(0))...),
		wrCmd(linux.BC_FREE_BUFFER, wrLE64(wrGuestAt)),
		wrTxn(linux.BC_TRANSACTION, wrTD{code: 1, dataSize: 16, buf: buf}, 0),
		wrTxn(linux.BC_TRANSACTION_SG, wrTD{code: 1, dataSize: 40, offsSize: 8, buf: buf, offs: buf + 32}, 16),
	}
	mem := wrLE32(5, 6, 7, 8)
	for _, s := range seeds {
		f.Add(s, mem)
	}
	f.Fuzz(func(t *testing.T, cmds, data []byte) {
		if len(cmds) > wrFuzzMem || len(data) > wrFuzzSize-wrFuzzData-wrFuzzMem {
			t.Skip()
		}
		e := newWrEnvSize(t, wrAcceptFDs, wrFuzzSize)
		copy(e.g.mem, cmds)
		copy(e.g.mem[wrFuzzData:], data)
		bwr := &linux.BinderWriteRead{WriteSize: uint64(len(cmds)), WriteBuffer: uint64(e.g.base)}
		_ = writeCommands(e.g, e.fds.source, e.closeFD, e.c, e.ct, bwr)
		if bwr.WriteConsumed > bwr.WriteSize {
			t.Fatalf("WriteConsumed = %d above WriteSize = %d", bwr.WriteConsumed, bwr.WriteSize)
		}
		wrDrain(t, e)
		// Every file that the sender made is released once, after delivery or refusal.
		if e.fds.released != e.fds.made {
			t.Fatalf("released %d of %d files", e.fds.released, e.fds.made)
		}
		wrProbe(t, e)
	})
}
