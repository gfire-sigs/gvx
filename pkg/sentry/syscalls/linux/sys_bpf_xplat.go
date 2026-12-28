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
	"math"
	"slices"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/sentry/arch"
	"z.gfire.dev/gvx/pkg/sentry/bpfmap"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
)

// Offsets of the fields of union bpf_attr for the map commands. They follow the
// uapi of Linux. Each field is little endian.
const (
	// bpfAttrMapType is the map type of MAP_CREATE, a uint32.
	bpfAttrMapType = 0
	// bpfAttrMapKeySize is the key size of MAP_CREATE, a uint32.
	bpfAttrMapKeySize = 4
	// bpfAttrMapValueSize is the value size of MAP_CREATE, a uint32.
	bpfAttrMapValueSize = 8
	// bpfAttrMapMaxEntries is the entry count of MAP_CREATE, a uint32.
	bpfAttrMapMaxEntries = 12
	// bpfAttrMapFlags holds the create flags of MAP_CREATE, a uint32.
	bpfAttrMapFlags = 16
	// bpfAttrMapName is the name of MAP_CREATE, BPF_OBJ_NAME_LEN bytes.
	bpfAttrMapName = 28

	// bpfAttrElemFD is the map descriptor of the element commands, a uint32.
	bpfAttrElemFD = 0
	// bpfAttrElemKey is the key pointer of the element commands, a uint64.
	bpfAttrElemKey = 8
	// bpfAttrElemValue is the value pointer, or the next key pointer, a uint64.
	bpfAttrElemValue = 16
	// bpfAttrElemFlags holds the flags of the element commands, a uint64.
	bpfAttrElemFlags = 24

	// bpfAttrFreezeFD is the map descriptor of BPF_MAP_FREEZE, a uint32.
	bpfAttrFreezeFD = 0

	// bpfAttrInfoFD is the descriptor of BPF_OBJ_GET_INFO_BY_FD, a uint32.
	bpfAttrInfoFD = 0
	// bpfAttrInfoLen is the buffer length of BPF_OBJ_GET_INFO_BY_FD, a uint32. The
	// kernel writes the copied length here.
	bpfAttrInfoLen = 4
	// bpfAttrInfoPtr is the buffer pointer of BPF_OBJ_GET_INFO_BY_FD, a uint64.
	bpfAttrInfoPtr = 8
)

// Sizes and offsets of the info structs of BPF_OBJ_GET_INFO_BY_FD.
const (
	// bpfMapInfoSize is the size of the map info struct.
	bpfMapInfoSize = 88
	// bpfMapInfoType is the map type, a uint32.
	bpfMapInfoType = 0
	// bpfMapInfoID is the object identifier, a uint32.
	bpfMapInfoID = 4
	// bpfMapInfoKeySize is the key size, a uint32.
	bpfMapInfoKeySize = 8
	// bpfMapInfoValueSize is the value size, a uint32.
	bpfMapInfoValueSize = 12
	// bpfMapInfoMaxEntries is the entry count, a uint32.
	bpfMapInfoMaxEntries = 16
	// bpfMapInfoFlags holds the map flags, a uint32.
	bpfMapInfoFlags = 20
	// bpfMapInfoName is the name, BPF_OBJ_NAME_LEN bytes.
	bpfMapInfoName = 24

	// bpfProgInfoSize is the size of the program info struct.
	bpfProgInfoSize = 232
	// bpfProgInfoType is the program type, a uint32.
	bpfProgInfoType = 0
	// bpfProgInfoID is the object identifier, a uint32.
	bpfProgInfoID = 4
	// bpfProgInfoTag is the tag of the program, bpfTagLen bytes.
	bpfProgInfoTag = 8
	// bpfProgInfoJitedLen is the jited length in bytes, a uint32.
	bpfProgInfoJitedLen = 16
	// bpfProgInfoXlatedLen is the translated length in bytes, a uint32.
	bpfProgInfoXlatedLen = 20
	// bpfProgInfoName is the name, BPF_OBJ_NAME_LEN bytes.
	bpfProgInfoName = 64
)

// bpfAddr returns the address n bytes after addr. It returns EFAULT when the sum wraps
// past the top of the address space. Every end and tail address comes from bpfAddr, so
// a wrapped address never reaches a copy.
func bpfAddr(addr hostarch.Addr, n uint64) (hostarch.Addr, error) {
	end, ok := addr.AddLength(n)
	if !ok {
		return 0, linuxerr.EFAULT
	}
	return end, nil
}

// bpfCopyInto fills b with the guest bytes at addr. It returns EFAULT for a range that
// wraps or that the task cannot read.
func bpfCopyInto(t *kernel.Task, addr hostarch.Addr, b []byte) error {
	if _, err := bpfAddr(addr, uint64(len(b))); err != nil {
		return err
	}
	_, err := t.CopyInBytes(addr, b)
	return err
}

// bpfCopyOut writes b to guest memory at addr. It returns EFAULT for a range that wraps
// or that the task cannot write.
func bpfCopyOut(t *kernel.Task, addr hostarch.Addr, b []byte) error {
	if _, err := bpfAddr(addr, uint64(len(b))); err != nil {
		return err
	}
	_, err := t.CopyOutBytes(addr, b)
	return err
}

// bpfCopyAttr copies the attribute of size bytes at addr. The result has
// BPF_ATTR_SIZE bytes, and each byte that the caller does not pass is zero. A size
// above one page gives E2BIG. A nonzero byte after BPF_ATTR_SIZE gives E2BIG.
func bpfCopyAttr(t *kernel.Task, addr hostarch.Addr, size uint64) ([]byte, error) {
	if size > uint64(hostarch.PageSize) {
		return nil, linuxerr.E2BIG
	}
	attr := make([]byte, linux.BPF_ATTR_SIZE)
	n := min(size, uint64(len(attr)))
	if err := bpfCopyInto(t, addr, attr[:n]); err != nil {
		return nil, err
	}
	if size > uint64(len(attr)) {
		// The tail starts at the end of the attribute. A wrapped tail gives EFAULT
		// before any read.
		tail, err := bpfAddr(addr, uint64(len(attr)))
		if err != nil {
			return nil, err
		}
		if err := bpfCheckZeroTail(t, tail, int(size-uint64(len(attr)))); err != nil {
			return nil, err
		}
	}
	return attr, nil
}

// bpfCheckZeroTail returns E2BIG when one of the n bytes at start is nonzero. It reads
// the bytes in chunks of at most 64 bytes, so a long tail uses a small buffer.
func bpfCheckZeroTail(t *kernel.Task, start hostarch.Addr, n int) error {
	if _, err := bpfAddr(start, uint64(n)); err != nil {
		return err
	}
	var chunk [64]byte
	for off := 0; off < n; {
		k := min(n-off, len(chunk))
		if err := bpfCopyInto(t, start+hostarch.Addr(off), chunk[:k]); err != nil {
			return err
		}
		for _, b := range chunk[:k] {
			if b != 0 {
				return linuxerr.E2BIG
			}
		}
		off += k
	}
	return nil
}

// bpfAttrU32 returns the uint32 at off of attr. The caller must give an attr with room
// for the field. BPF_ATTR_SIZE covers every field of the map commands.
func bpfAttrU32(attr []byte, off int) uint32 {
	return binary.LittleEndian.Uint32(attr[off:])
}

// bpfAttrU64 returns the uint64 at off of attr.
func bpfAttrU64(attr []byte, off int) uint64 {
	return binary.LittleEndian.Uint64(attr[off:])
}

// bpfAttrFD returns the descriptor at off of attr.
func bpfAttrFD(attr []byte, off int) int32 {
	return int32(bpfAttrU32(attr, off))
}

// bpfAttrAddr returns the guest pointer at off of attr.
func bpfAttrAddr(attr []byte, off int) hostarch.Addr {
	return hostarch.Addr(bpfAttrU64(attr, off))
}

// bpfCopyIn copies n bytes of guest memory at addr. A bad address gives EFAULT.
func bpfCopyIn(t *kernel.Task, addr hostarch.Addr, n int) ([]byte, error) {
	b := make([]byte, n)
	if err := bpfCopyInto(t, addr, b); err != nil {
		return nil, err
	}
	return b, nil
}

// bpfMapWrite runs op on the map of o while the map is not frozen. A freeze waits for
// the writes in flight. It returns EPERM for a frozen map.
func bpfMapWrite(o *bpfObject, op func(bpfmap.Map) error) error {
	o.freeze.RLock()
	defer o.freeze.RUnlock()
	if o.frozen {
		return linuxerr.EPERM
	}
	return op(o.m)
}

// bpfNameByte reports whether the name of a BPF object may hold b.
func bpfNameByte(b byte) bool {
	return ('a' <= b && b <= 'z') || ('A' <= b && b <= 'Z') || ('0' <= b && b <= '9') || b == '_' || b == '.'
}

// bpfParseName returns the name in field, which has BPF_OBJ_NAME_LEN bytes. The name
// holds allowed bytes up to the first zero byte, and only zero bytes may follow it. The
// field must contain a zero byte, so a name holds at most 15 bytes. Any other byte, or a
// field without a zero byte, gives EINVAL.
func bpfParseName(field []byte) (string, error) {
	n := 0
	for n < len(field) && field[n] != 0 {
		if !bpfNameByte(field[n]) {
			return "", linuxerr.EINVAL
		}
		n++
	}
	if n == len(field) {
		return "", linuxerr.EINVAL
	}
	for _, b := range field[n:] {
		if b != 0 {
			return "", linuxerr.EINVAL
		}
	}
	return string(field[:n]), nil
}

// bpfRootCapable reports whether t has one of caps in the root user namespace.
func bpfRootCapable(t *kernel.Task, caps ...linux.Capability) bool {
	return slices.ContainsFunc(caps, t.HasRootCapability)
}

// bpfInstallFD installs file in the lowest free descriptor of t. It drops the reference
// of the caller, and it returns the descriptor.
func bpfInstallFD(t *kernel.Task, file *vfs.FileDescription) (uintptr, error) {
	defer file.DecRef(t)
	fd, err := t.NewFDFrom(0, file, kernel.FDFlags{CloseOnExec: true})
	if err != nil {
		return 0, err
	}
	return uintptr(fd), nil
}

// bpfMapCreateXplat runs BPF_MAP_CREATE. The capability rule comes first. It returns the
// new descriptor.
func bpfMapCreateXplat(t *kernel.Task, attr []byte) (uintptr, error) {
	// CAP_NET_ADMIN also passes: the netd of Android 16 creates maps with CAP_NET_ADMIN
	// and no CAP_BPF, and it aborts when BPF_MAP_CREATE gives EPERM.
	if !bpfRootCapable(t, linux.CAP_SYS_ADMIN, linux.CAP_BPF, linux.CAP_NET_ADMIN) {
		return 0, linuxerr.EPERM
	}
	name, err := bpfParseName(attr[bpfAttrMapName : bpfAttrMapName+linux.BPF_OBJ_NAME_LEN])
	if err != nil {
		return 0, err
	}
	flags := bpfAttrU32(attr, bpfAttrMapFlags)
	s := bpfmap.Spec{
		Type:       bpfmap.Type(bpfAttrU32(attr, bpfAttrMapType)),
		KeySize:    bpfAttrU32(attr, bpfAttrMapKeySize),
		ValueSize:  bpfAttrU32(attr, bpfAttrMapValueSize),
		MaxEntries: bpfAttrU32(attr, bpfAttrMapMaxEntries),
		Flags:      flags,
		NumCPU:     int(t.Kernel().ApplicationCores()),
	}
	// The read-only and write-only flags set the access mode of the descriptor.
	mode := uint32(linux.O_RDWR)
	switch {
	case flags&bpfmap.FlagRDOnly != 0:
		mode = uint32(linux.O_RDONLY)
	case flags&bpfmap.FlagWROnly != 0:
		mode = uint32(linux.O_WRONLY)
	}
	file, err := bpfCreateNamedMap(t, s, name, mode)
	if err != nil {
		return 0, err
	}
	return bpfInstallFD(t, file)
}

// bpfMapLookupXplat runs BPF_MAP_LOOKUP_ELEM. The flags must be zero.
func bpfMapLookupXplat(t *kernel.Task, attr []byte) (uintptr, error) {
	o, err := getBPFObjectAccess(t, bpfAttrFD(attr, bpfAttrElemFD), bpfKindMap, true, false)
	if err != nil {
		return 0, err
	}
	defer o.put()
	if bpfAttrU64(attr, bpfAttrElemFlags) != 0 {
		return 0, linuxerr.EINVAL
	}
	key, err := bpfCopyIn(t, bpfAttrAddr(attr, bpfAttrElemKey), int(o.m.Spec().KeySize))
	if err != nil {
		return 0, err
	}
	value, err := o.m.Lookup(key)
	if err != nil {
		return 0, err
	}
	return 0, bpfCopyOut(t, bpfAttrAddr(attr, bpfAttrElemValue), value)
}

// bpfMapUpdateXplat runs BPF_MAP_UPDATE_ELEM.
func bpfMapUpdateXplat(t *kernel.Task, attr []byte) (uintptr, error) {
	o, err := getBPFObjectAccess(t, bpfAttrFD(attr, bpfAttrElemFD), bpfKindMap, false, true)
	if err != nil {
		return 0, err
	}
	defer o.put()
	key, err := bpfCopyIn(t, bpfAttrAddr(attr, bpfAttrElemKey), int(o.m.Spec().KeySize))
	if err != nil {
		return 0, err
	}
	value, err := bpfCopyIn(t, bpfAttrAddr(attr, bpfAttrElemValue), o.m.ValueBytes())
	if err != nil {
		return 0, err
	}
	flags := bpfAttrU64(attr, bpfAttrElemFlags)
	return 0, bpfMapWrite(o, func(m bpfmap.Map) error {
		return m.Update(key, value, flags)
	})
}

// bpfMapDeleteXplat runs BPF_MAP_DELETE_ELEM.
func bpfMapDeleteXplat(t *kernel.Task, attr []byte) (uintptr, error) {
	o, err := getBPFObjectAccess(t, bpfAttrFD(attr, bpfAttrElemFD), bpfKindMap, false, true)
	if err != nil {
		return 0, err
	}
	defer o.put()
	key, err := bpfCopyIn(t, bpfAttrAddr(attr, bpfAttrElemKey), int(o.m.Spec().KeySize))
	if err != nil {
		return 0, err
	}
	return 0, bpfMapWrite(o, func(m bpfmap.Map) error {
		return m.Delete(key)
	})
}

// bpfMapNextKeyXplat runs BPF_MAP_GET_NEXT_KEY. A key pointer of zero asks for the
// first key.
func bpfMapNextKeyXplat(t *kernel.Task, attr []byte) (uintptr, error) {
	o, err := getBPFObjectAccess(t, bpfAttrFD(attr, bpfAttrElemFD), bpfKindMap, true, false)
	if err != nil {
		return 0, err
	}
	defer o.put()
	var key []byte
	if addr := bpfAttrAddr(attr, bpfAttrElemKey); addr != 0 {
		key, err = bpfCopyIn(t, addr, int(o.m.Spec().KeySize))
		if err != nil {
			return 0, err
		}
	}
	next, err := o.m.NextKey(key)
	if err != nil {
		return 0, err
	}
	return 0, bpfCopyOut(t, bpfAttrAddr(attr, bpfAttrElemValue), next)
}

// bpfMapLookupAndDeleteXplat runs BPF_MAP_LOOKUP_AND_DELETE_ELEM. It needs read and
// write access, and it takes zero flags. The map removes the element before gvx copies
// the value. A bad value pointer therefore removes the element and gives EFAULT.
func bpfMapLookupAndDeleteXplat(t *kernel.Task, attr []byte) (uintptr, error) {
	o, err := getBPFObjectAccess(t, bpfAttrFD(attr, bpfAttrElemFD), bpfKindMap, true, true)
	if err != nil {
		return 0, err
	}
	defer o.put()
	if bpfAttrU64(attr, bpfAttrElemFlags) != 0 {
		return 0, linuxerr.EINVAL
	}
	key, err := bpfCopyIn(t, bpfAttrAddr(attr, bpfAttrElemKey), int(o.m.Spec().KeySize))
	if err != nil {
		return 0, err
	}
	var value []byte
	err = bpfMapWrite(o, func(m bpfmap.Map) (err error) {
		value, err = m.LookupAndDelete(key)
		return err
	})
	if err != nil {
		return 0, err
	}
	return 0, bpfCopyOut(t, bpfAttrAddr(attr, bpfAttrElemValue), value)
}

// bpfMapFreezeXplat runs BPF_MAP_FREEZE. It needs CAP_SYS_ADMIN or CAP_BPF in the root
// user namespace, and a descriptor with write access. A second freeze gives EBUSY.
func bpfMapFreezeXplat(t *kernel.Task, attr []byte) (uintptr, error) {
	if !bpfRootCapable(t, linux.CAP_SYS_ADMIN, linux.CAP_BPF) {
		return 0, linuxerr.EPERM
	}
	o, err := getBPFObjectAccess(t, bpfAttrFD(attr, bpfAttrFreezeFD), bpfKindMap, false, true)
	if err != nil {
		return 0, err
	}
	defer o.put()
	o.freeze.Lock()
	defer o.freeze.Unlock()
	if o.frozen {
		return 0, linuxerr.EBUSY
	}
	o.frozen = true
	return 0, nil
}

// bpfMapInfo returns the map info struct of o.
func bpfMapInfo(o *bpfObject) []byte {
	s := o.m.Spec()
	b := make([]byte, bpfMapInfoSize)
	binary.LittleEndian.PutUint32(b[bpfMapInfoType:], uint32(s.Type))
	binary.LittleEndian.PutUint32(b[bpfMapInfoID:], o.id)
	binary.LittleEndian.PutUint32(b[bpfMapInfoKeySize:], s.KeySize)
	binary.LittleEndian.PutUint32(b[bpfMapInfoValueSize:], s.ValueSize)
	binary.LittleEndian.PutUint32(b[bpfMapInfoMaxEntries:], s.MaxEntries)
	binary.LittleEndian.PutUint32(b[bpfMapInfoFlags:], s.Flags)
	copy(b[bpfMapInfoName:bpfMapInfoName+linux.BPF_OBJ_NAME_LEN], o.name)
	return b
}

// bpfProgInfo returns the program info struct of o. The tag is the tag of the object. A
// program from bpfCreateProg has the zero tag.
func bpfProgInfo(o *bpfObject) []byte {
	b := make([]byte, bpfProgInfoSize)
	binary.LittleEndian.PutUint32(b[bpfProgInfoType:], o.progType)
	binary.LittleEndian.PutUint32(b[bpfProgInfoID:], o.id)
	copy(b[bpfProgInfoTag:bpfProgInfoTag+bpfTagLen], o.tag[:])
	jited := uint32(min(uint64(o.insns)*bpfInsnBytes, math.MaxUint32))
	binary.LittleEndian.PutUint32(b[bpfProgInfoJitedLen:], jited)
	binary.LittleEndian.PutUint32(b[bpfProgInfoXlatedLen:], jited)
	copy(b[bpfProgInfoName:bpfProgInfoName+linux.BPF_OBJ_NAME_LEN], o.name)
	return b
}

// bpfObjInfoXplat runs BPF_OBJ_GET_INFO_BY_FD. The buffer may be longer than the info
// struct, but the bytes after the struct must be zero. The kernel writes only the copied
// bytes, and the copied length at bpfAttrInfoLen of attr, which is at attrAddr.
func bpfObjInfoXplat(t *kernel.Task, attr []byte, attrAddr hostarch.Addr, size uint64) (uintptr, error) {
	length := bpfAttrU32(attr, bpfAttrInfoLen)
	if uint64(length) > uint64(hostarch.PageSize) {
		return 0, linuxerr.E2BIG
	}
	o, err := getBPFObjectAccess(t, bpfAttrFD(attr, bpfAttrInfoFD), bpfAnyKind, false, false)
	if err != nil {
		return 0, err
	}
	defer o.put()

	var info []byte
	if o.kind == bpfKindMap {
		info = bpfMapInfo(o)
	} else {
		info = bpfProgInfo(o)
	}
	return 0, bpfCopyInfo(t, attr, attrAddr, size, info)
}

// bpfCopyInfo answers BPF_OBJ_GET_INFO_BY_FD with info.
func bpfCopyInfo(t *kernel.Task, attr []byte, attrAddr hostarch.Addr, size uint64, info []byte) error {
	length := bpfAttrU32(attr, bpfAttrInfoLen)
	buf := bpfAttrAddr(attr, bpfAttrInfoPtr)
	if int(length) > len(info) {
		// The tail starts after the info struct. A wrapped tail gives EFAULT before
		// any read.
		tail, err := bpfAddr(buf, uint64(len(info)))
		if err != nil {
			return err
		}
		if err := bpfCheckZeroTail(t, tail, int(length)-len(info)); err != nil {
			return err
		}
	}
	copied := min(int(length), len(info))
	if err := bpfCopyOut(t, buf, info[:copied]); err != nil {
		return err
	}
	return bpfCopyOutU32(t, attrAddr, size, bpfAttrInfoLen, uint32(copied))
}

// bpfXplat is the bpf(2) system call. An Android guest gets the map, info, and program
// commands of this file. Another guest gets the upstream Bpf with the
// commands of bpfDeviceCommand.
func bpfXplat(t *kernel.Task, sysno uintptr, args arch.SyscallArguments) (uintptr, *kernel.SyscallControl, error) {
	if !t.Kernel().AndroidGuest() {
		if ret, done, err := bpfDeviceCommand(t, args[0].Int(), args[1].Pointer(), uint64(args[2].Uint())); done {
			return ret, nil, err
		}
		return Bpf(t, sysno, args)
	}
	cmd := args[0].Int()
	attrAddr := args[1].Pointer()
	size := uint64(args[2].Uint())
	attr, err := bpfCopyAttr(t, attrAddr, size)
	if err != nil {
		return 0, nil, err
	}
	ret, err := bpfCommandXplat(t, cmd, attr, attrAddr, size)
	return ret, nil, err
}

// bpfCommandXplat runs the command cmd of bpf(2) with the attribute attr. The guest passed
// the attribute at attrAddr with size bytes. An unknown command gives EINVAL.
func bpfCommandXplat(t *kernel.Task, cmd int32, attr []byte, attrAddr hostarch.Addr, size uint64) (uintptr, error) {
	switch cmd {
	case linux.BPF_MAP_CREATE:
		return bpfMapCreateXplat(t, attr)
	case linux.BPF_MAP_LOOKUP_ELEM:
		return bpfMapLookupXplat(t, attr)
	case linux.BPF_MAP_UPDATE_ELEM:
		return bpfMapUpdateXplat(t, attr)
	case linux.BPF_MAP_DELETE_ELEM:
		return bpfMapDeleteXplat(t, attr)
	case linux.BPF_MAP_GET_NEXT_KEY:
		return bpfMapNextKeyXplat(t, attr)
	case linux.BPF_MAP_LOOKUP_AND_DELETE_ELEM:
		return bpfMapLookupAndDeleteXplat(t, attr)
	case linux.BPF_MAP_FREEZE:
		return bpfMapFreezeXplat(t, attr)
	case linux.BPF_OBJ_GET_INFO_BY_FD:
		return bpfObjInfoXplat(t, attr, attrAddr, size)
	case linux.BPF_PROG_LOAD:
		return bpfProgLoadXplat(t, attr)
	case linux.BPF_PROG_ATTACH:
		return bpfProgAttachXplat(t, attr)
	case linux.BPF_PROG_DETACH:
		return 0, bpfProgDetachXplat(t, attr)
	case linux.BPF_PROG_QUERY:
		return bpfProgQueryXplat(t, attr, attrAddr, size)
	case linux.BPF_OBJ_PIN:
		return bpfObjPinXplat(t, attr)
	case linux.BPF_OBJ_GET:
		return bpfObjGetXplat(t, attr)
	default:
		return 0, linuxerr.EINVAL
	}
}
