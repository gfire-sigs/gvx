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

// This file holds the program commands of bpf(2) for Android guests. gvx stores the
// programs and answers queries about them. No program runs: no packet or socket call
// reaches an attached program. Android therefore sees each program as attached, and no
// program changes the behavior of the guest.
//
// An attach or a detach of an inert program does not apply the ancestor rules of the
// cgroup hierarchy. The attachments of a removed cgroup end when the garbage collector
// frees the cgroup. The table then releases the references of its programs. PROG_LOAD
// ignores the expected attach type at offset 68.

package linux

import (
	"bytes"
	"crypto/sha1" //nolint:gosec // The bpf(2) ABI defines a program tag as a part of a SHA-1 hash.
	"encoding/binary"
	"runtime"
	"slices"

	"z.gfire.dev/gvx/internal/weakmap"
	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
)

// Offsets of the fields of union bpf_attr for the program commands. They follow the
// uapi of Linux. Each field is little endian.
const (
	// bpfAttrProgType is the program type of PROG_LOAD, a uint32.
	bpfAttrProgType = 0
	// bpfAttrProgInsnCount is the instruction count of PROG_LOAD, a uint32.
	bpfAttrProgInsnCount = 4
	// bpfAttrProgInsns is the instruction pointer of PROG_LOAD, a uint64.
	bpfAttrProgInsns = 8
	// bpfAttrProgLicense is the license pointer of PROG_LOAD, a uint64.
	bpfAttrProgLicense = 16
	// bpfAttrProgName is the name of PROG_LOAD, BPF_OBJ_NAME_LEN bytes.
	bpfAttrProgName = 48

	// bpfAttrAttachTarget is the cgroup descriptor of ATTACH, DETACH, and QUERY, a uint32.
	bpfAttrAttachTarget = 0
	// bpfAttrAttachProgFD is the program descriptor of ATTACH and DETACH, a uint32.
	bpfAttrAttachProgFD = 4
	// bpfAttrAttachType is the attach type of ATTACH and DETACH, a uint32.
	bpfAttrAttachType = 8
	// bpfAttrAttachFlags holds the attach flags of ATTACH. QUERY writes the flags of the
	// slot here, a uint32.
	bpfAttrAttachFlags = 12

	// bpfAttrQueryFlags holds the query flags of QUERY, a uint32.
	bpfAttrQueryFlags = 8
	// bpfAttrQueryAttachType is the attach type of QUERY, a uint32.
	bpfAttrQueryAttachType = 4
	// bpfAttrQueryIDs is the pointer to the identifier array of QUERY, a uint64.
	bpfAttrQueryIDs = 16
	// bpfAttrQueryCount is the count of QUERY. QUERY writes the total count here, a uint32.
	bpfAttrQueryCount = 24
)

// bpfQueryEffective is the query flag BPF_F_QUERY_EFFECTIVE. gvx applies no ancestor
// rules, so the effective programs of a cgroup are its attached programs.
const bpfQueryEffective = 1

// bpfLicenseMax is the number of bytes of a license string that the loader reads. A
// license with no zero byte in these bytes is cut there, and it loads.
const bpfLicenseMax = 127

// bpfHashChunk is the number of instruction bytes that the loader reads at once.
const bpfHashChunk = 4 << 10

// bpfAttachTypeLimit is one more than the largest attach type that gvx stores. The
// largest stored type is BPF_CGROUP_INET_SOCK_RELEASE, which has the value 34.
const bpfAttachTypeLimit = 35

// bpfAttachStored reports whether gvx stores the attach type at. The other types, and
// the upstream type BPF_CGROUP_DEVICE, give EINVAL here.
func bpfAttachStored(at uint32) bool {
	switch linux.BPFAttachType(at) {
	case linux.BPF_CGROUP_INET_INGRESS, linux.BPF_CGROUP_INET_EGRESS,
		linux.BPF_CGROUP_INET_SOCK_CREATE,
		linux.BPF_CGROUP_INET4_BIND, linux.BPF_CGROUP_INET6_BIND,
		linux.BPF_CGROUP_INET4_CONNECT, linux.BPF_CGROUP_INET6_CONNECT,
		linux.BPF_CGROUP_INET4_POST_BIND, linux.BPF_CGROUP_INET6_POST_BIND,
		linux.BPF_CGROUP_UDP4_SENDMSG, linux.BPF_CGROUP_UDP6_SENDMSG,
		linux.BPF_CGROUP_UDP4_RECVMSG, linux.BPF_CGROUP_UDP6_RECVMSG,
		linux.BPF_CGROUP_GETSOCKOPT, linux.BPF_CGROUP_SETSOCKOPT,
		linux.BPF_CGROUP_INET_SOCK_RELEASE:
		return true
	}
	return false
}

// bpfInertProgType reports whether PROG_LOAD makes an inert program of progType.
func bpfInertProgType(progType uint32) bool {
	switch linux.BPFProgramType(progType) {
	case linux.BPF_PROG_TYPE_SOCKET_FILTER, linux.BPF_PROG_TYPE_KPROBE,
		linux.BPF_PROG_TYPE_SCHED_CLS, linux.BPF_PROG_TYPE_SCHED_ACT,
		linux.BPF_PROG_TYPE_TRACEPOINT, linux.BPF_PROG_TYPE_CGROUP_SKB,
		linux.BPF_PROG_TYPE_CGROUP_SOCK, linux.BPF_PROG_TYPE_CGROUP_SOCK_ADDR,
		linux.BPF_PROG_TYPE_CGROUP_SOCKOPT:
		return true
	}
	return false
}

// bpfAttachFits reports whether a program of progType may attach to attachType. The
// switch below lists the pairs. A program of another type attaches to nothing.
func bpfAttachFits(progType, attachType uint32) bool {
	at := linux.BPFAttachType(attachType)
	switch linux.BPFProgramType(progType) {
	case linux.BPF_PROG_TYPE_CGROUP_SKB:
		return at == linux.BPF_CGROUP_INET_INGRESS || at == linux.BPF_CGROUP_INET_EGRESS
	case linux.BPF_PROG_TYPE_CGROUP_SOCK:
		return at == linux.BPF_CGROUP_INET_SOCK_CREATE ||
			at == linux.BPF_CGROUP_INET4_POST_BIND || at == linux.BPF_CGROUP_INET6_POST_BIND ||
			at == linux.BPF_CGROUP_INET_SOCK_RELEASE
	case linux.BPF_PROG_TYPE_CGROUP_SOCK_ADDR:
		switch at {
		case linux.BPF_CGROUP_INET4_BIND, linux.BPF_CGROUP_INET6_BIND,
			linux.BPF_CGROUP_INET4_CONNECT, linux.BPF_CGROUP_INET6_CONNECT,
			linux.BPF_CGROUP_UDP4_SENDMSG, linux.BPF_CGROUP_UDP6_SENDMSG,
			linux.BPF_CGROUP_UDP4_RECVMSG, linux.BPF_CGROUP_UDP6_RECVMSG:
			return true
		}
	case linux.BPF_PROG_TYPE_CGROUP_SOCKOPT:
		return at == linux.BPF_CGROUP_GETSOCKOPT || at == linux.BPF_CGROUP_SETSOCKOPT
	}
	return false
}

// bpfCopyLicense reads the license string at addr. The loader reads at most bpfLicenseMax
// bytes, and it stops at the first zero byte. Each read stays inside one page, so a
// string near the end of a page loads. The loader does not inspect the license. A bad
// address gives EFAULT.
func bpfCopyLicense(t *kernel.Task, addr hostarch.Addr) error {
	var buf [bpfLicenseMax]byte
	for n := 0; n < bpfLicenseMax; {
		at := addr + hostarch.Addr(n)
		k := min(bpfLicenseMax-n, int(uint64(hostarch.PageSize)-at.PageOffset()))
		chunk := buf[n : n+k]
		if err := bpfCopyInto(t, at, chunk); err != nil {
			return err
		}
		if bytes.IndexByte(chunk, 0) >= 0 {
			return nil
		}
		n += k
	}
	return nil
}

// bpfHashInsns returns the tag of the n instruction bytes at addr. The tag is the first
// bpfTagLen bytes of the SHA-1 hash of the bytes. The loader reads the bytes once, in
// chunks of bpfHashChunk bytes, and it hashes each chunk when it arrives. So a long
// program needs only one chunk of memory. The loader validates the whole range before the
// first read, and a bad address gives EFAULT.
func bpfHashInsns(t *kernel.Task, addr hostarch.Addr, n int) ([bpfTagLen]byte, error) {
	var tag [bpfTagLen]byte
	if _, err := bpfAddr(addr, uint64(n)); err != nil {
		return tag, err
	}
	h := sha1.New() //nolint:gosec // The tag names a program, and it protects no data.
	buf := make([]byte, min(n, bpfHashChunk))
	for off := 0; off < n; {
		k := min(n-off, len(buf))
		if err := bpfCopyInto(t, addr+hostarch.Addr(off), buf[:k]); err != nil {
			return tag, err
		}
		h.Write(buf[:k])
		off += k
	}
	copy(tag[:], h.Sum(nil))
	return tag, nil
}

// bpfProgLoadXplat runs BPF_PROG_LOAD. A program of type CGROUP_DEVICE goes to the
// upstream loader. An inert type makes an inert program. The other types give EINVAL.
// The loader ignores the program flags, the kernel version, the log fields, the interface
// index, the BTF fields, and the expected attach type at offset 68. A log buffer gets no
// byte.
func bpfProgLoadXplat(t *kernel.Task, attr []byte) (uintptr, error) {
	progType := bpfAttrU32(attr, bpfAttrProgType)
	if linux.BPFProgramType(progType) == linux.BPF_PROG_TYPE_CGROUP_DEVICE {
		var a linux.BPFAttrProgLoad
		a.UnmarshalBytes(attr)
		return bpfProgLoad(t, &a)
	}
	if !bpfInertProgType(progType) {
		return 0, linuxerr.EINVAL
	}
	// CAP_NET_ADMIN also passes, as for BPF_MAP_CREATE (see bpfMapCreateXplat).
	if !bpfRootCapable(t, linux.CAP_SYS_ADMIN, linux.CAP_BPF, linux.CAP_NET_ADMIN) {
		return 0, linuxerr.EPERM
	}
	count := bpfAttrU32(attr, bpfAttrProgInsnCount)
	if count == 0 || count > linux.BPF_COMPLEXITY_LIMIT_INSNS {
		return 0, linuxerr.E2BIG
	}
	tag, err := bpfHashInsns(t, bpfAttrAddr(attr, bpfAttrProgInsns), int(count)*bpfInsnBytes)
	if err != nil {
		return 0, err
	}
	if err := bpfCopyLicense(t, bpfAttrAddr(attr, bpfAttrProgLicense)); err != nil {
		return 0, err
	}
	name, err := bpfParseName(attr[bpfAttrProgName : bpfAttrProgName+linux.BPF_OBJ_NAME_LEN])
	if err != nil {
		return 0, err
	}
	file, err := bpfLoadProg(t, progType, count, tag, name, uint32(linux.O_RDWR))
	if err != nil {
		return 0, err
	}
	return bpfInstallFD(t, file)
}

// bpfCgroupTarget returns the cgroup v2 directory of descriptor fd. It returns EBADF for
// a bad descriptor, and EINVAL for a descriptor of another file.
func bpfCgroupTarget(t *kernel.Task, fd uint32) (kernel.Cgroup2, error) {
	file := t.GetFile(int32(fd))
	if file == nil {
		return nil, linuxerr.EBADF
	}
	file.DecRef(t)
	cg, err := t.GetCgroup2NodeFromFD(uint64(fd))
	if err == linuxerr.EBADF {
		return nil, linuxerr.EINVAL
	}
	return cg, err
}

// bpfCopyOutU32 writes v as a little endian uint32 at off bytes after attrAddr. It writes
// only when the four bytes lie inside the size bytes that the guest passed. So a short
// attribute never receives a write past its end.
func bpfCopyOutU32(t *kernel.Task, attrAddr hostarch.Addr, size uint64, off int, v uint32) error {
	if uint64(off)+4 > size {
		return nil
	}
	addr, err := bpfAddr(attrAddr, uint64(off))
	if err != nil {
		return err
	}
	var b [4]byte
	binary.LittleEndian.PutUint32(b[:], v)
	return bpfCopyOut(t, addr, b[:])
}

// attachSlot holds the programs of one attach type. Its flags are the attach flags of the
// programs. An empty slot has zero flags.
type attachSlot struct {
	// flags holds the attach flags of the slot.
	flags uint32
	// progs holds the attached programs in attach order. Each program holds one reference
	// of its object.
	progs []*bpfObject
}

// attachTable holds the attachments of one cgroup. The callbacks of WriteBPF update it
// under the treeMu of the cgroup, so it needs no lock of its own. Its cleanup releases the
// references after the garbage collector frees the cgroup.
type attachTable struct {
	slots [bpfAttachTypeLimit]attachSlot
	// cleanup releases the references after the garbage collector frees the cgroup.
	cleanup runtime.Cleanup
}

// attachTables holds the attachment table of each cgroup. The key is the Cgroup2BPF of
// the cgroup. The weak map drops the entry after the garbage collector frees the cgroup.
var attachTables weakmap.Map[kernel.Cgroup2BPF, *attachTable]

// slot returns a copy of the slot of attachType. A nil table has empty slots.
func (t *attachTable) slot(attachType uint32) attachSlot {
	if t == nil {
		return attachSlot{}
	}
	return t.slots[attachType]
}

// empty reports whether no slot of t holds a program.
func (t *attachTable) empty() bool {
	for i := range t.slots {
		if len(t.slots[i].progs) != 0 {
			return false
		}
	}
	return true
}

// release drops the reference of each program of t. The cleanup calls it after the
// garbage collector frees the cgroup, so no caller holds the cgroup then.
func (t *attachTable) release() {
	for i := range t.slots {
		releaseObjects(t.slots[i].progs)
		t.slots[i].progs = nil
	}
}

// releaseObjects drops one reference of each object in objs.
func releaseObjects(objs []*bpfObject) {
	for _, o := range objs {
		o.put()
	}
}

// attachTableOf returns the attachment table of bpf. On the first call it creates the
// table, stores it, and registers its cleanup. The caller holds treeMu for writing.
func attachTableOf(bpf *kernel.Cgroup2BPF) *attachTable {
	if tbl, ok := attachTables.Load(bpf); ok {
		return tbl
	}
	tbl := &attachTable{}
	tbl.cleanup = runtime.AddCleanup(bpf, (*attachTable).release, tbl)
	attachTables.Store(bpf, tbl)
	return tbl
}

// bpfAttachLocked attaches o to the slot of attachType of bpf with flags. The flags must
// equal the flags of the slot when the slot holds programs, and EPERM refuses them
// otherwise. Flag 0 or 1 replaces the program of the slot. Flag 2 adds the program, and
// EEXIST or E2BIG refuses it. The caller holds treeMu for writing. On success the table
// takes the reference of the caller.
func bpfAttachLocked(bpf *kernel.Cgroup2BPF, attachType, flags uint32, o *bpfObject) error {
	tbl, _ := attachTables.Load(bpf)
	s := tbl.slot(attachType)
	if len(s.progs) != 0 {
		if s.flags != flags {
			return linuxerr.EPERM
		}
		if flags&linux.BPF_F_ALLOW_MULTI != 0 {
			if slices.Contains(s.progs, o) {
				return linuxerr.EEXIST
			}
			if len(s.progs) >= linux.BPF_CGROUP_MAX_PROGS {
				return linuxerr.E2BIG
			}
		}
	}
	tbl = attachTableOf(bpf)
	slot := &tbl.slots[attachType]
	if flags&linux.BPF_F_ALLOW_MULTI == 0 {
		releaseObjects(slot.progs)
		slot.progs = []*bpfObject{o}
	} else {
		slot.progs = append(slot.progs, o)
	}
	slot.flags = flags
	return nil
}

// bpfProgAttachXplat runs BPF_PROG_ATTACH. Attach type CGROUP_DEVICE goes to the upstream
// attacher. The target must be a cgroup v2 directory. The flags must be 0, 1, or 2. The
// program descriptor is read before the callback, so the callback takes no descriptor
// table lock.
func bpfProgAttachXplat(t *kernel.Task, attr []byte) (uintptr, error) {
	attachType := bpfAttrU32(attr, bpfAttrAttachType)
	if linux.BPFAttachType(attachType) == linux.BPF_CGROUP_DEVICE {
		var a linux.BPFAttrProgAttach
		a.UnmarshalBytes(attr)
		return bpfProgAttach(t, &a)
	}
	if !bpfRootCapable(t, linux.CAP_NET_ADMIN, linux.CAP_SYS_ADMIN) {
		return 0, linuxerr.EPERM
	}
	if !bpfAttachStored(attachType) {
		return 0, linuxerr.EINVAL
	}
	flags := bpfAttrU32(attr, bpfAttrAttachFlags)
	if flags != 0 && flags != linux.BPF_F_ALLOW_OVERRIDE && flags != linux.BPF_F_ALLOW_MULTI {
		return 0, linuxerr.EINVAL
	}
	target, err := bpfCgroupTarget(t, bpfAttrU32(attr, bpfAttrAttachTarget))
	if err != nil {
		return 0, err
	}
	o, err := getBPFObject(t, bpfAttrFD(attr, bpfAttrAttachProgFD), bpfKindProg)
	if err != nil {
		return 0, err
	}
	if !bpfAttachFits(o.progType, attachType) {
		o.put()
		return 0, linuxerr.EINVAL
	}
	err = target.WriteBPF(func(bpf *kernel.Cgroup2BPF, _ []*kernel.Cgroup2BPF) error {
		return bpfAttachLocked(bpf, attachType, flags, o)
	})
	if err != nil {
		o.put()
		return 0, err
	}
	return 0, nil
}

// bpfDetachLocked removes a program from the slot of attachType of bpf. The caller holds
// treeMu for writing. A slot without flag 2 holds one program, and gvx removes that
// program. The program descriptor and the flags do not matter for such a slot. So a bad
// descriptor is no error there, and the attached program goes, as on Linux. A slot with
// flag 2 needs the program of descriptor o. The caller read o before the callback, and
// lookupErr holds the error of that read.
func bpfDetachLocked(bpf *kernel.Cgroup2BPF, attachType uint32, o *bpfObject, lookupErr error) error {
	tbl, _ := attachTables.Load(bpf)
	if len(tbl.slot(attachType).progs) == 0 {
		return linuxerr.ENOENT
	}
	s := &tbl.slots[attachType]
	if s.flags&linux.BPF_F_ALLOW_MULTI == 0 {
		releaseObjects(s.progs)
		s.progs = nil
	} else {
		if lookupErr != nil {
			return lookupErr
		}
		i := slices.Index(s.progs, o)
		if i < 0 {
			return linuxerr.ENOENT
		}
		s.progs[i].put()
		s.progs = slices.Delete(s.progs, i, i+1)
	}
	if len(s.progs) == 0 {
		s.flags = 0
	}
	if tbl.empty() {
		tbl.cleanup.Stop()
		attachTables.Delete(bpf)
	}
	return nil
}

// bpfProgDetachXplat runs BPF_PROG_DETACH. Attach type CGROUP_DEVICE always gives ENOENT,
// because the upstream code has no detach. The program descriptor is read before the
// callback, so the callback takes no descriptor table lock. Only a slot that holds several
// programs returns the error of a bad descriptor.
func bpfProgDetachXplat(t *kernel.Task, attr []byte) error {
	attachType := bpfAttrU32(attr, bpfAttrAttachType)
	if linux.BPFAttachType(attachType) == linux.BPF_CGROUP_DEVICE {
		return linuxerr.ENOENT
	}
	if !bpfRootCapable(t, linux.CAP_NET_ADMIN, linux.CAP_SYS_ADMIN) {
		return linuxerr.EPERM
	}
	target, err := bpfCgroupTarget(t, bpfAttrU32(attr, bpfAttrAttachTarget))
	if err != nil {
		return err
	}
	if !bpfAttachStored(attachType) {
		return linuxerr.EINVAL
	}
	o, lookupErr := getBPFObject(t, bpfAttrFD(attr, bpfAttrAttachProgFD), bpfKindProg)
	err = target.WriteBPF(func(bpf *kernel.Cgroup2BPF, _ []*kernel.Cgroup2BPF) error {
		return bpfDetachLocked(bpf, attachType, o, lookupErr)
	})
	if lookupErr == nil {
		o.put()
	}
	return err
}

// bpfProgQueryXplat runs BPF_PROG_QUERY. Attach type CGROUP_DEVICE goes to the upstream
// query. The query flags must be 0 or BPF_F_QUERY_EFFECTIVE. The identifiers go to the
// array of the attribute, up to the count. The attach flags of the slot and the total
// count go to the attribute, inside the size that the guest passed. ENOSPC reports that
// the count is below the total. It applies only when the count and the pointer are not
// zero.
func bpfProgQueryXplat(t *kernel.Task, attr []byte, attrAddr hostarch.Addr, size uint64) (uintptr, error) {
	attachType := bpfAttrU32(attr, bpfAttrQueryAttachType)
	if linux.BPFAttachType(attachType) == linux.BPF_CGROUP_DEVICE {
		var q linux.BPFAttrProgQuery
		q.UnmarshalBytes(attr)
		return bpfProgQuery(t, &q, attrAddr, int(min(size, uint64(q.SizeBytes()))))
	}
	if !bpfRootCapable(t, linux.CAP_NET_ADMIN, linux.CAP_SYS_ADMIN) {
		return 0, linuxerr.EPERM
	}
	qflags := bpfAttrU32(attr, bpfAttrQueryFlags)
	if qflags != 0 && qflags != bpfQueryEffective {
		return 0, linuxerr.EINVAL
	}
	if !bpfAttachStored(attachType) {
		return 0, linuxerr.EINVAL
	}
	target, err := bpfCgroupTarget(t, bpfAttrU32(attr, bpfAttrAttachTarget))
	if err != nil {
		return 0, err
	}

	var flags uint32
	var ids []uint32
	target.IfBPF(func(bpf *kernel.Cgroup2BPF) {
		tbl, _ := attachTables.Load(bpf)
		s := tbl.slot(attachType)
		flags = s.flags
		ids = make([]uint32, len(s.progs))
		for i, o := range s.progs {
			ids[i] = o.id
		}
	})

	total := uint32(len(ids))
	count := bpfAttrU32(attr, bpfAttrQueryCount)
	idsAddr := bpfAttrAddr(attr, bpfAttrQueryIDs)
	wantIDs := count != 0 && idsAddr != 0
	if wantIDs {
		n := min(count, total)
		b := make([]byte, 4*int(n))
		for i := range int(n) {
			binary.LittleEndian.PutUint32(b[4*i:], ids[i])
		}
		if err := bpfCopyOut(t, idsAddr, b); err != nil {
			return 0, err
		}
	}
	if err := bpfCopyOutU32(t, attrAddr, size, bpfAttrAttachFlags, flags); err != nil {
		return 0, err
	}
	if err := bpfCopyOutU32(t, attrAddr, size, bpfAttrQueryCount, total); err != nil {
		return 0, err
	}
	if wantIDs && count < total {
		return 0, linuxerr.ENOSPC
	}
	return 0, nil
}
