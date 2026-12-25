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
	"encoding/binary"
	"maps"
	"slices"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/sentry/devices/binder/bcore"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
)

// maxTransaction is the largest size of the data, the offsets, and the
// scatter-gather area of one transaction.
const maxTransaction = 4 << 20

// writeChunk is the largest number of bytes that one copy reads from the write
// buffer.
const writeChunk = 4096

// interruptEvery is the number of commands between two checks for an interrupt.
const interruptEvery = 256

// maxFiles is the largest number of descriptors that one transaction resolves.
const maxFiles = 32768

// guestMemory is the part of kernel.Task that the write path uses.
type guestMemory interface {
	CopyInBytes(addr hostarch.Addr, dst []byte) (int, error)
	CopyOutBytes(addr hostarch.Addr, src []byte) (int, error)
	Interrupted() bool
}

// fileSource returns a referenced file for a descriptor, or nil. The nil is an
// untyped nil, so a bad descriptor is a nil interface and not a typed nil.
type fileSource func(fd int32) bcore.File

// writeCommands runs the commands of the write buffer of bwr for the thread th
// of the process p. It stops at the first error, at the end of the buffer, or
// when th has a return error. Each command that ran is added to
// bwr.WriteConsumed. A WriteConsumed above WriteSize runs nothing. After every
// interruptEvery commands it returns EINTR when m is interrupted.
func writeCommands(m guestMemory, files fileSource, closeFD func(int32), p *bcore.Proc, th *bcore.Thread, bwr *linux.BinderWriteRead) error {
	r := cmdReader{
		m:    m,
		base: hostarch.Addr(bwr.WriteBuffer),
		size: bwr.WriteSize,
		buf:  make([]byte, writeChunk),
	}
	var executed int
	for bwr.WriteConsumed < bwr.WriteSize && !th.WriteStopped() {
		c, n, err := r.next(bwr.WriteConsumed)
		if err != nil {
			return err
		}
		switch c.Code {
		case uint32(linux.BC_TRANSACTION), uint32(linux.BC_REPLY),
			uint32(linux.BC_TRANSACTION_SG), uint32(linux.BC_REPLY_SG):
			sendTransaction(m, files, th, c)
		case uint32(linux.BC_FREE_BUFFER):
			for _, fd := range p.FreeBuffer(c.Ptr) {
				closeFD(fd)
			}
		default:
			if err := th.Exec(c); err != nil {
				return err
			}
		}
		bwr.WriteConsumed += uint64(n)
		executed++
		// The caller calls again with the new WriteConsumed.
		if executed%interruptEvery == 0 && m.Interrupted() {
			return linuxerr.EINTR
		}
	}
	return nil
}

// cmdReader decodes commands from the write buffer. It copies the buffer in
// chunks, so that one copy serves many commands.
type cmdReader struct {
	m     guestMemory
	base  hostarch.Addr // user address of the write buffer
	size  uint64        // WriteSize
	buf   []byte        // space for one chunk
	chunk []byte        // the bytes that start at pos
	pos   uint64        // offset in the write buffer of chunk[0]
	short bool          // the copy stopped before the end that it asked for
}

// fill copies the next chunk, which starts at pos. A copy that fails keeps the
// bytes that arrived.
func (r *cmdReader) fill(pos uint64) {
	r.pos = pos
	r.chunk = nil
	r.short = true
	n := min(uint64(len(r.buf)), r.size-pos)
	start, ok := r.base.AddLength(pos)
	if !ok {
		return
	}
	if _, ok := start.AddLength(n); !ok {
		return
	}
	got, err := r.m.CopyInBytes(start, r.buf[:n])
	got = max(0, min(got, int(n)))
	r.chunk = r.buf[:got]
	r.short = err != nil || uint64(got) != n
}

// next decodes the command at the offset at of the write buffer. It returns
// the command and its size. It returns EFAULT when a copy stopped before the
// command ends, and EINVAL when the buffer ends inside the command.
func (r *cmdReader) next(at uint64) (bcore.Command, int, error) {
	if at < r.pos || at-r.pos >= uint64(len(r.chunk)) {
		r.fill(at)
	}
	c, n, err := bcore.DecodeCommand(r.chunk[at-r.pos:])
	if err == bcore.ErrShort && r.pos != at {
		// The command starts in the old chunk. Copy again from here.
		r.fill(at)
		c, n, err = bcore.DecodeCommand(r.chunk)
	}
	if err != bcore.ErrShort {
		return c, n, err
	}
	if r.short {
		return bcore.Command{}, 0, linuxerr.EFAULT
	}
	return bcore.Command{}, 0, linuxerr.EINVAL
}

// sendTransaction runs one transaction command for the thread th. It copies the
// guest data, resolves the descriptors, and sends the result to the core. An
// error becomes a return command of th, so the function returns nothing.
func sendTransaction(m guestMemory, files fileSource, th *bcore.Thread, c bcore.Command) {
	in, errno := readTransaction(m, files, c)
	if errno != 0 {
		th.FailTransact(isReply(c), linux.BR_FAILED_REPLY, errno)
		return
	}
	th.Transact(in)
}

// isReply reports whether the transaction command c is a reply.
func isReply(c bcore.Command) bool {
	return c.Code == uint32(linux.BC_REPLY) || c.Code == uint32(linux.BC_REPLY_SG)
}

// readTransaction copies the guest data of the transaction command c, and it
// resolves the descriptors. It returns an errno, or 0. After an error it holds no
// file.
func readTransaction(m guestMemory, files fileSource, c bcore.Command) (*bcore.TxnInput, int32) {
	var extra uint64
	if c.Code == uint32(linux.BC_TRANSACTION_SG) || c.Code == uint32(linux.BC_REPLY_SG) {
		extra = c.Extra
	}
	td := c.TD
	// Each size is tested before the sum, so the sum cannot wrap.
	if td.DataSize > maxTransaction || td.OffsetsSize > maxTransaction || extra > maxTransaction {
		return nil, bcore.ErrnoNOSPC
	}
	if td.DataSize+td.OffsetsSize+extra > maxTransaction {
		return nil, bcore.ErrnoNOSPC
	}
	if td.OffsetsSize%8 != 0 {
		return nil, bcore.ErrnoINVAL
	}
	data, ok := readGuest(m, td.Buffer, td.DataSize)
	if !ok {
		return nil, bcore.ErrnoFAULT
	}
	raw, ok := readGuest(m, td.Offsets, td.OffsetsSize)
	if !ok {
		return nil, bcore.ErrnoFAULT
	}
	offsets := make([]uint64, len(raw)/8)
	for i := range offsets {
		offsets[i] = binary.LittleEndian.Uint64(raw[8*i:])
	}
	objs, err := bcore.ScanObjects(data, offsets)
	if err != nil {
		// The core sends the same errno: EFAULT for an offset past the data, else EINVAL.
		if linuxerr.Equals(linuxerr.EFAULT, err) {
			return nil, bcore.ErrnoFAULT
		}
		return nil, bcore.ErrnoINVAL
	}
	src := newObjectSource(m, files, objs, extra)
	if errno := src.read(); errno != 0 {
		dropFiles(src.resolved)
		return nil, errno
	}
	return &bcore.TxnInput{
		Reply:   isReply(c),
		Handle:  uint32(td.Target),
		Code:    td.Code,
		Flags:   td.Flags,
		Data:    data,
		Offsets: offsets,
		Extra:   extra,
		SG:      src.sg,
		Files:   src.resolved,
	}, 0
}

// objectSource copies the scatter-gather data of one transaction, and it resolves
// the descriptors. Each sum stays within its limit, so no subtraction wraps.
type objectSource struct {
	m        guestMemory
	files    fileSource
	objs     []bcore.Object
	extra    uint64                  // size of the scatter-gather area
	sg       map[uint64][]byte       // TxnInput.SG
	resolved map[uint64][]bcore.File // TxnInput.Files
	ptrSum   uint64                  // bytes of the PTR objects
	fdSum    uint64                  // descriptors of the FDA objects only
	nFiles   uint64                  // every descriptor
}

// newObjectSource returns the source for the objects objs of a transaction with
// extra bytes of scatter-gather area.
func newObjectSource(m guestMemory, files fileSource, objs []bcore.Object, extra uint64) *objectSource {
	return &objectSource{
		m:        m,
		files:    files,
		objs:     objs,
		extra:    extra,
		sg:       make(map[uint64][]byte),
		resolved: make(map[uint64][]bcore.File),
	}
}

// read copies the data of each PTR object, and it resolves each FD and FDA
// object, in the order of the objects. It returns an errno, or 0. After an error,
// the caller releases the files of s.resolved.
func (s *objectSource) read() int32 {
	for _, o := range s.objs {
		switch o.Type {
		case linux.BINDER_TYPE_FD:
			s.fd(o)
		case linux.BINDER_TYPE_PTR:
			if errno := s.ptr(o); errno != 0 {
				return errno
			}
		case linux.BINDER_TYPE_FDA:
			s.fda(o)
		}
	}
	return 0
}

// fd resolves the descriptor of the FD object o.
func (s *objectSource) fd(o bcore.Object) {
	if s.nFiles >= maxFiles {
		// A bad descriptor. The core refuses the object.
		s.resolved[o.Off] = []bcore.File{nil}
		return
	}
	s.nFiles++
	s.resolved[o.Off] = []bcore.File{s.files(int32(o.FD))}
}

// ptr copies the data of the PTR object o. It returns an errno, or 0.
func (s *objectSource) ptr(o bcore.Object) int32 {
	if o.Len > s.extra-s.ptrSum {
		return bcore.ErrnoINVAL
	}
	buf, ok := readGuest(s.m, o.Buf, o.Len)
	if !ok {
		return bcore.ErrnoFAULT
	}
	s.sg[o.Off] = buf
	s.ptrSum += o.Len
	return 0
}

// fda resolves the descriptors of the FDA object o. The core refuses an object
// that has no entry in s.resolved.
func (s *objectSource) fda(o bcore.Object) {
	// The array must fit in both the rest of maxFiles and the rest of
	// extra/4. Valid fixups do not overlap, so a valid transaction
	// never reaches the extra/4 limit.
	budget := min(maxFiles-s.nFiles, s.extra/4-s.fdSum)
	if fs := fdArray(o, s.objs, s.sg, s.files, budget); fs != nil {
		s.resolved[o.Off] = fs
		s.nFiles += o.NumFDs
		s.fdSum += o.NumFDs
	}
}

// fdArray resolves the descriptors of the FDA object o from the copy of its
// parent PTR. It returns nil when the parent or the count is not valid, so that
// the core refuses the object. The count must fit in budget. It calls files once
// for each number, in order.
func fdArray(o bcore.Object, objs []bcore.Object, sg map[uint64][]byte, files fileSource, budget uint64) []bcore.File {
	if o.Parent >= uint64(o.Index) {
		return nil
	}
	parent := objs[o.Parent]
	if parent.Type != linux.BINDER_TYPE_PTR {
		return nil
	}
	// Check the count first, so that 4*NumFDs cannot wrap.
	if o.NumFDs > parent.Len/4 || o.NumFDs > budget || o.ParentOffset > parent.Len-4*o.NumFDs {
		return nil
	}
	raw := sg[parent.Off]
	fs := make([]bcore.File, o.NumFDs)
	for i := range fs {
		at := o.ParentOffset + 4*uint64(i)
		fs[i] = files(int32(binary.LittleEndian.Uint32(raw[at:])))
	}
	return fs
}

// readGuest copies size bytes of guest memory at addr. It returns false when
// the range wraps or the copy is short. The caller bounds size first.
func readGuest(m guestMemory, addr, size uint64) ([]byte, bool) {
	if size == 0 {
		return []byte{}, true
	}
	start := hostarch.Addr(addr)
	if _, ok := start.AddLength(size); !ok {
		return nil, false
	}
	buf := make([]byte, size)
	n, err := m.CopyInBytes(start, buf)
	return buf, err == nil && uint64(n) == size
}

// dropFiles releases each file of files once. It visits the keys in order.
func dropFiles(files map[uint64][]bcore.File) {
	for _, off := range slices.Sorted(maps.Keys(files)) {
		for _, f := range files[off] {
			if f != nil {
				f.Release()
			}
		}
	}
}

// taskFiles returns the descriptor source of the task t. Each file that it
// returns holds one reference.
func taskFiles(t *kernel.Task) fileSource {
	return func(fd int32) bcore.File {
		file := t.GetFile(fd)
		if file == nil {
			return nil
		}
		// A binder file could hold itself, and a chain of them would release
		// recursively. So a binder file is a bad descriptor.
		if _, ok := file.Impl().(*fileDescription); ok {
			file.DecRef(t)
			return nil
		}
		// An O_PATH descriptor cannot be sent, so it is a bad descriptor.
		if file.StatusFlags()&linux.O_PATH != 0 {
			file.DecRef(t)
			return nil
		}
		return &fileRef{fd: file, k: t.Kernel()}
	}
}

// closeFDs returns the function that closes a descriptor of the task t when a
// buffer is freed. Only the thread group that opened the file may close its
// descriptors. For any other task the function does nothing.
func (fd *fileDescription) closeFDs(t *kernel.Task) func(int32) {
	if t.ThreadGroup() != fd.owner {
		return func(int32) {}
	}
	return removeFD(t)
}

// removeFD returns the function that removes a descriptor of the task t. It
// drops the descriptor from the table of t, runs the close hook, and releases
// the reference of the table. It has no owner test, so the undo of an install
// always works.
func removeFD(t *kernel.Task) func(int32) {
	return func(n int32) {
		file := t.FDTable().Remove(t, n)
		if file == nil {
			return
		}
		_ = file.OnClose(t)
		file.DecRef(t)
	}
}
