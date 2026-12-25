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

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
)

// translateLocked translates the objects of one transaction. It changes in.Data
// and fills b.held and files. It returns an errno, or 0 on success. Each step
// adds its references to b.held as it takes them, so the caller frees them with
// the buffer after an error. It expects the lock.
func (t *Thread) translateLocked(in *TxnInput, objs []Object, b *buffer, tp *Proc, allowFDs bool, files *[]FileFix) int32 {
	var s *scatter
	if len(objs) > 0 {
		s = newScatter(objs, in, b)
	}
	for _, o := range objs {
		var errno int32
		switch o.Type {
		case linux.BINDER_TYPE_BINDER, linux.BINDER_TYPE_WEAK_BINDER:
			errno = t.translateBinderLocked(in, o, b, tp)
		case linux.BINDER_TYPE_HANDLE, linux.BINDER_TYPE_WEAK_HANDLE:
			errno = t.translateHandleLocked(in, o, b, tp)
		case linux.BINDER_TYPE_FD:
			errno = translateFDLocked(in, o, b, allowFDs, files)
		case linux.BINDER_TYPE_PTR:
			errno = s.ptr(in, o, tp.base)
		case linux.BINDER_TYPE_FDA:
			errno = s.fda(in, o, b, allowFDs, files)
		default:
			errno = errINVAL
		}
		if errno != 0 {
			return errno
		}
	}
	if s == nil {
		return 0
	}
	// Write the copies after the last object.
	return s.write(tp.mem)
}

// translateBinderLocked translates a BINDER or WEAK_BINDER object of the sender.
// The node of the object belongs to the sender. The target gets a reference to
// that node, and the object becomes a HANDLE or a WEAK_HANDLE. It returns an
// errno, or 0. It expects the lock.
func (t *Thread) translateBinderLocked(in *TxnInput, o Object, b *buffer, tp *Proc) int32 {
	p := t.p // the sender
	strong := o.Type == linux.BINDER_TYPE_BINDER
	n := p.nodes[o.Binder]
	if n == nil {
		if len(p.nodes) >= maxProcNodes {
			return errNOMEM
		}
		n = newNodeLocked(p, o.Binder, o.Cookie, o.Flags)
	} else if n.cookie != o.Cookie {
		return errINVAL
	}
	// The node work of a new count goes to this thread. It is deferred, so the
	// thread reads it together with its next work.
	r, err := tp.incRefForNodeLocked(n, strong, t.enqueueDeferred)
	if err != nil {
		if linuxerr.Equals(linuxerr.ENOMEM, err) {
			return errNOMEM
		}
		// A target is given, so the count cannot fail here.
		return errINVAL
	}
	b.held = append(b.held, held{kind: heldRef, handle: r.handle, strong: strong})
	typ := uint32(linux.BINDER_TYPE_HANDLE)
	if !strong {
		typ = linux.BINDER_TYPE_WEAK_HANDLE
	}
	putFlat(in.Data, o.Off, typ, uint64(r.handle), 0)
	return 0
}

// translateHandleLocked translates a HANDLE or WEAK_HANDLE object of the sender.
// The handle names a reference of the sender. The target gets a BINDER object
// when it owns the node. Otherwise the target gets its own handle to the node.
// It returns an errno, or 0. It expects the lock.
func (t *Thread) translateHandleLocked(in *TxnInput, o Object, b *buffer, tp *Proc) int32 {
	p := t.p // the sender
	strong := o.Type == linux.BINDER_TYPE_HANDLE
	// Only the low 32 bits hold the handle.
	r, ok := p.refs[uint32(o.Binder)]
	if !ok || (strong && r.strong == 0) {
		return errINVAL
	}
	n := r.n
	if n.p == tp {
		// The target owns the node, so the object becomes a binder of the target.
		if strong {
			if err := n.inc(true, false, nil); err != nil {
				return errINVAL
			}
		} else {
			// The reference of the sender proves that the owner knows the node, or that its node work is queued.
			n.localWeak++
		}
		b.held = append(b.held, held{kind: heldNode, n: n, strong: strong})
		typ := uint32(linux.BINDER_TYPE_BINDER)
		if !strong {
			typ = linux.BINDER_TYPE_WEAK_BINDER
		}
		putFlat(in.Data, o.Off, typ, n.ptr, n.cookie)
		return 0
	}
	// Another process owns the node. The target gets its own handle to it.
	nr, err := tp.incRefForNodeLocked(n, strong, nil)
	if err != nil {
		return errINVAL
	}
	b.held = append(b.held, held{kind: heldRef, handle: nr.handle, strong: strong})
	putFlat(in.Data, o.Off, o.Type, uint64(nr.handle), 0)
	return 0
}

// translateFDLocked translates an FD object of the sender. The receiver gets a
// new descriptor number at offset 8 of the object. The file moves from in.Files
// to files, so that the delivery or the failure releases it once. The sender
// number and its padding are zeroed, so the receiver never reads the number of
// the sender. It returns an errno, or 0. It expects the lock.
func translateFDLocked(in *TxnInput, o Object, b *buffer, allowFDs bool, files *[]FileFix) int32 {
	if !allowFDs {
		return errPERM
	}
	fs := in.Files[o.Off]
	if len(fs) != 1 || fs[0] == nil {
		return errBADF
	}
	f := fs[0]
	fs[0] = nil
	clear(in.Data[o.Off+8 : o.Off+16])
	*files = append(*files, FileFix{Off: b.off + o.Off + 8, File: f})
	return 0
}

// putFlat writes the type, the binder or handle, and the cookie of the flat
// object at off of data. It keeps the flags. ScanObjects has checked that the
// object lies inside data, so these writes stay in range.
func putFlat(data []byte, off uint64, typ uint32, binder, cookie uint64) {
	le := binary.LittleEndian
	le.PutUint32(data[off:], typ)
	le.PutUint64(data[off+8:], binder)
	le.PutUint64(data[off+16:], cookie)
}
