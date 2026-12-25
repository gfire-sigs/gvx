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

// Command bpfprobe runs the BPF steps of an Android guest. Each step prints one
// line: "<step> ok" when it passes, or "<step> FAILED: <error>" when it fails.
// The probe stops at the first failing step and exits with 1. It exits with 0
// only when every step passes.
//
// Usage:
//
//	bpfprobe [-case off]
//
// The default case runs the map, pin, lock, program, and freeze steps. It needs
// the Android devices. The case off verifies a guest without the Android
// devices: MAP_CREATE gives EINVAL.
package main

import (
	"bytes"
	"encoding/binary"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"unsafe"

	"golang.org/x/sys/unix"
)

const (
	// attrSize is the size of the attribute of each command. It holds every
	// field that the probe sends. The bytes after the fields stay zero.
	attrSize = 128
	// nameLen is BPF_OBJ_NAME_LEN, the size of an object name.
	nameLen = 16

	// Commands of bpf(2). See the uapi of Linux.
	cmdMapCreate     = 0
	cmdMapLookupElem = 1
	cmdMapUpdateElem = 2
	cmdMapDeleteElem = 3
	cmdMapGetNextKey = 4
	cmdProgLoad      = 5
	cmdObjPin        = 6
	cmdObjGet        = 7
	cmdProgAttach    = 8
	cmdProgDetach    = 9
	cmdObjInfoByFD   = 15
	cmdProgQuery     = 16
	cmdMapFreeze     = 22

	// Map types of BPF_MAP_CREATE.
	mapTypeHash        = 1
	mapTypeArray       = 2
	mapTypePerCPUHash  = 5
	mapTypePerCPUArray = 6
	mapTypeLRUHash     = 9
	mapTypeLRUPerCPU   = 10
	mapTypeLPMTrie     = 11
	mapTypeDevmapHash  = 25

	// bpfFNoPrealloc is BPF_F_NO_PREALLOC, a create flag.
	bpfFNoPrealloc = 1
	// bpfFRdonly is BPF_F_RDONLY, the flag of BPF_OBJ_GET for a read-only
	// descriptor.
	bpfFRdonly = 8

	// progTypeCgroupSKB is the program type that attaches to the ingress of a
	// cgroup.
	progTypeCgroupSKB = 8
	// attachIngress is the attach type of a program of type progTypeCgroupSKB.
	attachIngress = 0

	// infoMapLen and infoProgLen are the buffer sizes of the info commands.
	infoMapLen  = 88
	infoProgLen = 232

	// lockLen is the length of each byte range lock. Each lock starts at the
	// identifier of its map.
	lockLen = 1
	// guardLen is the number of bytes after the lookup buffer of a map value. The
	// kernel writes only the value bytes, so these bytes stay zero.
	guardLen = 64
)

// Lock types of F_OFD_SETLK.
const (
	lockRead  = int16(unix.F_RDLCK)
	lockWrite = int16(unix.F_WRLCK)
)

// progTypes lists the program types of the inert programs. The types are those of
// bpfInertProgType in pkg/sentry/syscalls/linux/sys_bpf_prog_xplat.go.
var progTypes = []uint32{1, 2, 3, 4, 5, 8, 9, 18, 25}

// mapCase describes one map type that the probe exercises.
type mapCase struct {
	step     string // the name of the step
	typ      uint32 // the map type
	key      []byte // the key of the test; its length is the key size
	valueLen int    // the value size of BPF_MAP_CREATE
	entries  uint32 // the maximum entry count
	flags    uint32 // the create flags
	perCPU   bool   // the value has one slot for each CPU
	array    bool   // BPF_MAP_DELETE_ELEM gives EINVAL
}

// mapCases lists the map types that the probe exercises. Each array type has one entry. The
// next key of its only key then gives ENOENT, as it does for a hash.
var mapCases = []mapCase{
	{step: "map hash", typ: mapTypeHash, key: u32Key(7), valueLen: 8, entries: 4},
	{step: "map array", typ: mapTypeArray, key: u32Key(0), valueLen: 8, entries: 1, array: true},
	{step: "map percpu hash", typ: mapTypePerCPUHash, key: u32Key(7), valueLen: 8, entries: 4, perCPU: true},
	{step: "map percpu array", typ: mapTypePerCPUArray, key: u32Key(0), valueLen: 8, entries: 1, perCPU: true, array: true},
	{step: "map lru hash", typ: mapTypeLRUHash, key: u32Key(7), valueLen: 8, entries: 4},
	{step: "map lru percpu hash", typ: mapTypeLRUPerCPU, key: u32Key(7), valueLen: 8, entries: 4, perCPU: true},
	{step: "map lpm trie", typ: mapTypeLPMTrie, key: lpmKey(), valueLen: 4, entries: 4, flags: bpfFNoPrealloc},
	{step: "map devmap hash", typ: mapTypeDevmapHash, key: u32Key(7), valueLen: 4, entries: 4},
}

// held keeps every buffer that the kernel reads or writes by address. Go can
// move a stack buffer when the stack grows, so each buffer lives on the heap.
var held [][]byte

// buf returns a zeroed heap buffer of n bytes.
func buf(n int) []byte {
	b := make([]byte, n)
	held = append(held, b)
	return b
}

// addr returns the address of the first byte of b. The buffer must not be empty.
func addr(b []byte) uint64 {
	return uint64(uintptr(unsafe.Pointer(&b[0])))
}

// putU32 stores v as a little endian uint32 at off of b.
func putU32(b []byte, off int, v uint32) {
	binary.LittleEndian.PutUint32(b[off:], v)
}

// putU64 stores v as a little endian uint64 at off of b.
func putU64(b []byte, off int, v uint64) {
	binary.LittleEndian.PutUint64(b[off:], v)
}

// getU32 returns the little endian uint32 at off of b.
func getU32(b []byte, off int) uint32 {
	return binary.LittleEndian.Uint32(b[off:])
}

// roundUp8 returns n rounded up to a multiple of 8.
func roundUp8(n int) int {
	return (n + 7) &^ 7
}

// fill sets the bytes of b to a pattern that repeats every slot bytes.
func fill(b []byte, slot int) {
	for i := range b {
		b[i] = byte(i%slot + 1)
	}
}

// u32Key returns a 4-byte key that holds v.
func u32Key(v uint32) []byte {
	k := buf(4)
	putU32(k, 0, v)
	return k
}

// lpmKey returns the key of an LPM trie. It holds a prefix length of 32 and the
// address 10.0.0.1.
func lpmKey() []byte {
	k := buf(8)
	putU32(k, 0, 32)
	copy(k[4:], []byte{10, 0, 0, 1})
	return k
}

// expectErrno returns an error when err is not want.
func expectErrno(what string, err error, want unix.Errno) error {
	if !errors.Is(err, want) {
		return wrongErrno(what, err, want.Error())
	}
	return nil
}

// wrongErrno returns the error of the call what, which gave err and not the
// errno with the name want. A nil err means that the call succeeded.
func wrongErrno(what string, err error, want string) error {
	if err == nil {
		return fmt.Errorf("%s: <nil>, want %s", what, want)
	}
	return fmt.Errorf("%s: %w, want %s", what, err, want)
}

// bpfSys runs bpf(2) with the command cmd and the attribute attr. It returns the
// result of the call.
func bpfSys(cmd uintptr, attr []byte) (uintptr, error) {
	r, _, errno := unix.Syscall(unix.SYS_BPF, cmd, uintptr(unsafe.Pointer(&attr[0])), uintptr(len(attr)))
	if errno != 0 {
		return 0, errno
	}
	return r, nil
}

// mapSpec holds the arguments of BPF_MAP_CREATE.
type mapSpec struct {
	typ        uint32
	keySize    uint32
	valueSize  uint32
	maxEntries uint32
	flags      uint32
	name       string
}

// mapCreate runs BPF_MAP_CREATE and returns the new descriptor.
func mapCreate(s mapSpec) (int, error) {
	attr := buf(attrSize)
	putU32(attr, 0, s.typ)
	putU32(attr, 4, s.keySize)
	putU32(attr, 8, s.valueSize)
	putU32(attr, 12, s.maxEntries)
	putU32(attr, 16, s.flags)
	copy(attr[28:28+nameLen], s.name)
	fd, err := bpfSys(cmdMapCreate, attr)
	return int(fd), err
}

// mapOp runs an element command on the map descriptor fd. A nil key or value
// leaves its pointer at zero. The kernel reads the key or the next key from
// key and writes the value or the next key to value. The flags stay zero.
func mapOp(cmd uintptr, fd int, key, value []byte) error {
	attr := buf(attrSize)
	putU32(attr, 0, uint32(fd))
	if key != nil {
		putU64(attr, 8, addr(key))
	}
	if value != nil {
		putU64(attr, 16, addr(value))
	}
	_, err := bpfSys(cmd, attr)
	return err
}

// setPath stores the address of the zero-ended path at offset 0 of attr.
func setPath(attr []byte, path string) {
	b := buf(len(path) + 1)
	copy(b, path)
	putU64(attr, 0, addr(b))
}

// objPin runs BPF_OBJ_PIN for the descriptor fd at path.
func objPin(fd int, path string) error {
	attr := buf(attrSize)
	setPath(attr, path)
	putU32(attr, 8, uint32(fd))
	_, err := bpfSys(cmdObjPin, attr)
	return err
}

// objGet runs BPF_OBJ_GET for the object at path with the flags. It returns the
// new descriptor.
func objGet(path string, flags uint32) (int, error) {
	attr := buf(attrSize)
	setPath(attr, path)
	putU32(attr, 12, flags)
	fd, err := bpfSys(cmdObjGet, attr)
	return int(fd), err
}

// objInfo runs BPF_OBJ_GET_INFO_BY_FD for the descriptor fd. It returns the n
// bytes of the info struct. The kernel must copy n bytes.
func objInfo(fd, n int) ([]byte, error) {
	out := buf(n)
	attr := buf(attrSize)
	putU32(attr, 0, uint32(fd))
	putU32(attr, 4, uint32(n))
	putU64(attr, 8, addr(out))
	if _, err := bpfSys(cmdObjInfoByFD, attr); err != nil {
		return nil, err
	}
	if got := getU32(attr, 4); got != uint32(n) {
		return nil, fmt.Errorf("the info holds %d bytes, want %d", got, n)
	}
	return out, nil
}

// mapID returns the identifier of the map descriptor fd.
func mapID(fd int) (uint32, error) {
	info, err := objInfo(fd, infoMapLen)
	if err != nil {
		return 0, err
	}
	return getU32(info, 4), nil
}

// setLock runs F_OFD_SETLK on fd. It takes a lock of type typ on the byte range
// that starts at start.
func setLock(fd int, typ int16, start int64) error {
	lk := &unix.Flock_t{Type: typ, Start: start, Len: lockLen}
	_, _, errno := unix.Syscall(unix.SYS_FCNTL, uintptr(fd), unix.F_OFD_SETLK, uintptr(unsafe.Pointer(lk)))
	if errno != 0 {
		return errno
	}
	return nil
}

// cpuCount returns the number of CPUs in the affinity mask of the probe.
func cpuCount() (int, error) {
	var set unix.CPUSet
	if err := unix.SchedGetaffinity(0, &set); err != nil {
		return 0, err
	}
	return set.Count(), nil
}

// openCgroup mounts cgroup2 on a new directory. It returns the descriptor of the
// root directory, which is the root cgroup.
func openCgroup() (int, error) {
	dir, err := os.MkdirTemp("", "bpfprobe-cgroup-")
	if err != nil {
		return 0, err
	}
	if err := unix.Mount("cgroup2", dir, "cgroup2", 0, ""); err != nil {
		return 0, err
	}
	return unix.Open(dir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
}

// progLoad runs BPF_PROG_LOAD for an inert program of type typ. The program
// sets r0 to zero and exits.
func progLoad(typ uint32) (int, error) {
	insns := buf(16)
	copy(insns, []byte{
		0xb7, 0, 0, 0, 0, 0, 0, 0, // mov r0, 0
		0x95, 0, 0, 0, 0, 0, 0, 0, // exit
	})
	license := buf(128)
	copy(license, "GPL")
	attr := buf(attrSize)
	putU32(attr, 0, typ)
	putU32(attr, 4, 2)
	putU64(attr, 8, addr(insns))
	putU64(attr, 16, addr(license))
	copy(attr[48:48+nameLen], "bpfprobe")
	fd, err := bpfSys(cmdProgLoad, attr)
	return int(fd), err
}

// queryCgroup runs BPF_PROG_QUERY on the cgroup descriptor cg for the ingress
// attach type. It returns the total count and the identifiers of up to four
// programs.
func queryCgroup(cg int) (uint32, []byte, error) {
	ids := buf(4 * 4)
	attr := buf(attrSize)
	putU32(attr, 0, uint32(cg))
	putU32(attr, 4, attachIngress)
	putU64(attr, 16, addr(ids))
	putU32(attr, 24, 4)
	if _, err := bpfSys(cmdProgQuery, attr); err != nil {
		return 0, nil, err
	}
	return getU32(attr, 24), ids, nil
}

// runMapCase runs the steps of one map: create, update, lookup, next key, and
// delete. The value of a per-CPU map has one slot for each of the cpus CPUs.
func runMapCase(c mapCase, cpus int) error {
	fd, err := mapCreate(mapSpec{
		typ:        c.typ,
		keySize:    uint32(len(c.key)),
		valueSize:  uint32(c.valueLen),
		maxEntries: c.entries,
		flags:      c.flags,
	})
	if err != nil {
		return fmt.Errorf("create: %w", err)
	}
	defer unix.Close(fd)

	slot, n := c.valueLen, c.valueLen
	if c.perCPU {
		slot = roundUp8(c.valueLen)
		n = slot * cpus
	}
	value := buf(n)
	fill(value, slot)
	key := buf(len(c.key))
	copy(key, c.key)

	if err := mapOp(cmdMapUpdateElem, fd, key, value); err != nil {
		return fmt.Errorf("update: %w", err)
	}
	got := buf(n + guardLen)
	if err := mapOp(cmdMapLookupElem, fd, key, got); err != nil {
		return fmt.Errorf("lookup: %w", err)
	}
	if !bytes.Equal(got[:n], value) {
		return fmt.Errorf("lookup returns %x, want %x", got[:n], value)
	}
	for _, b := range got[n:] {
		if b != 0 {
			return fmt.Errorf("lookup writes past the %d bytes of the value", n)
		}
	}
	next := buf(len(key))
	if err := mapOp(cmdMapGetNextKey, fd, nil, next); err != nil {
		return fmt.Errorf("next key of the first key: %w", err)
	}
	if !bytes.Equal(next, key) {
		return fmt.Errorf("the first key is %x, want %x", next, key)
	}
	if err := mapOp(cmdMapGetNextKey, fd, key, next); !errors.Is(err, unix.ENOENT) {
		return wrongErrno("next key after the last key", err, "ENOENT")
	}
	if c.array {
		return expectErrno("delete", mapOp(cmdMapDeleteElem, fd, key, nil), unix.EINVAL)
	}
	if err := mapOp(cmdMapDeleteElem, fd, key, nil); err != nil {
		return fmt.Errorf("delete: %w", err)
	}
	if err := mapOp(cmdMapLookupElem, fd, key, got); !errors.Is(err, unix.ENOENT) {
		return wrongErrno("lookup after delete", err, "ENOENT")
	}
	return nil
}

// probe holds the state that the steps share.
type probe struct {
	// dir is the directory where bpffs is mounted.
	dir string
	// cpus is the number of CPUs of the probe. It is zero until a map step needs it.
	cpus int
	// mapM is the descriptor of the map that is pinned at dir/m.
	mapM int
	// ro is the read-only descriptor of the pinned map.
	ro int
	// lockB is the writer descriptor of map B. It holds the write lock of B.
	lockB int
	// lockC is the read-write descriptor of map B. It takes no lock of its own.
	lockC int
	// lockD is the read-only descriptor of map B.
	lockD int
	// idB is the identifier of map B. It is the start of the lock of B.
	idB uint32
	// prog8 is the descriptor of the program of type progTypeCgroupSKB.
	prog8 int
	// cgroup is the descriptor of the root cgroup.
	cgroup int
}

// path returns the path of the name inside the bpffs directory.
func (p *probe) path(name string) string {
	return filepath.Join(p.dir, name)
}

// step is one part of the probe.
type step struct {
	name string
	run  func(*probe) error
}

// mapStep returns the step that runs the map case c.
func mapStep(c mapCase) step {
	return step{c.step, func(p *probe) error {
		if p.cpus == 0 {
			n, err := cpuCount()
			if err != nil {
				return err
			}
			p.cpus = n
		}
		return runMapCase(c, p.cpus)
	}}
}

func stepMountBPFFS(p *probe) error {
	dir, err := os.MkdirTemp("", "bpfprobe-")
	if err != nil {
		return err
	}
	p.dir = dir
	return unix.Mount("bpf", dir, "bpf", 0, "")
}

func stepInfoMap(p *probe) error {
	fd, err := mapCreate(mapSpec{typ: mapTypeHash, keySize: 4, valueSize: 8, maxEntries: 16, name: "bpfprobe_info"})
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	info, err := objInfo(fd, infoMapLen)
	if err != nil {
		return err
	}
	fields := []struct {
		what string
		off  int
		want uint32
	}{
		{"map type", 0, mapTypeHash},
		{"key size", 8, 4},
		{"value size", 12, 8},
		{"entries", 16, 16},
		{"flags", 20, 0},
	}
	for _, f := range fields {
		if got := getU32(info, f.off); got != f.want {
			return fmt.Errorf("%s is %d, want %d", f.what, got, f.want)
		}
	}
	if getU32(info, 4) == 0 {
		return errors.New("the identifier is 0")
	}
	want := make([]byte, nameLen)
	copy(want, "bpfprobe_info")
	if got := info[24 : 24+nameLen]; !bytes.Equal(got, want) {
		return fmt.Errorf("name is %q, want %q", got, want)
	}
	return nil
}

func stepPinMap(p *probe) error {
	fd, err := mapCreate(mapSpec{typ: mapTypeHash, keySize: 4, valueSize: 8, maxEntries: 4})
	if err != nil {
		return err
	}
	value := buf(8)
	fill(value, 8)
	if err := mapOp(cmdMapUpdateElem, fd, u32Key(7), value); err != nil {
		return err
	}
	p.mapM = fd
	return objPin(fd, p.path("m"))
}

func stepPinGetReadOnly(p *probe) error {
	fd, err := objGet(p.path("m"), bpfFRdonly)
	if err != nil {
		return err
	}
	p.ro = fd
	return nil
}

func stepPinLookupReadOnly(p *probe) error {
	want := buf(8)
	fill(want, 8)
	got := buf(8)
	if err := mapOp(cmdMapLookupElem, p.ro, u32Key(7), got); err != nil {
		return err
	}
	if !bytes.Equal(got, want) {
		return fmt.Errorf("lookup returns %x, want %x", got, want)
	}
	return nil
}

func stepPinUpdateReadOnly(p *probe) error {
	value := buf(8)
	fill(value, 8)
	return expectErrno("update through the read-only map", mapOp(cmdMapUpdateElem, p.ro, u32Key(7), value), unix.EPERM)
}

func stepLockMapA(p *probe) error {
	fd, err := mapCreate(mapSpec{typ: mapTypeHash, keySize: 4, valueSize: 8, maxEntries: 4})
	if err != nil {
		return err
	}
	id, err := mapID(fd)
	if err != nil {
		return err
	}
	return setLock(fd, lockWrite, int64(id))
}

func stepLockMapB(p *probe) error {
	fd, err := mapCreate(mapSpec{typ: mapTypeHash, keySize: 4, valueSize: 8, maxEntries: 4})
	if err != nil {
		return err
	}
	id, err := mapID(fd)
	if err != nil {
		return err
	}
	if err := objPin(fd, p.path("b")); err != nil {
		return err
	}
	p.lockB = fd
	p.idB = id
	return setLock(fd, lockWrite, int64(id))
}

// stepLockMapBAgain opens map B again with a read-write descriptor. A second
// write lock of B from that descriptor gives EAGAIN.
func stepLockMapBAgain(p *probe) error {
	fd, err := objGet(p.path("b"), 0)
	if err != nil {
		return err
	}
	p.lockC = fd
	return expectErrno("write lock of B", setLock(fd, lockWrite, int64(p.idB)), unix.EAGAIN)
}

func stepLockGetBReadOnly(p *probe) error {
	fd, err := objGet(p.path("b"), bpfFRdonly)
	if err != nil {
		return err
	}
	p.lockD = fd
	return nil
}

func stepLockReadBRefused(p *probe) error {
	return expectErrno("read lock of B", setLock(p.lockD, lockRead, int64(p.idB)), unix.EAGAIN)
}

func stepLockCloseBWriter(p *probe) error {
	return unix.Close(p.lockB)
}

func stepLockReadB(p *probe) error {
	return setLock(p.lockD, lockRead, int64(p.idB))
}

func stepLockGetBReadOnlyAgain(p *probe) error {
	fd, err := objGet(p.path("b"), bpfFRdonly)
	if err != nil {
		return err
	}
	return unix.Close(fd)
}

// stepLockWriteBRefused tries a write lock of B while the read lock of B is held.
func stepLockWriteBRefused(p *probe) error {
	return expectErrno("write lock of B under a read lock", setLock(p.lockC, lockWrite, int64(p.idB)), unix.EAGAIN)
}

// progStep returns the step that loads an inert program of type typ. The
// program of type progTypeCgroupSKB stays open for the attach step.
func progStep(typ uint32) step {
	return step{fmt.Sprintf("load prog %d", typ), func(p *probe) error {
		fd, err := progLoad(typ)
		if err != nil {
			return err
		}
		if typ != progTypeCgroupSKB {
			return unix.Close(fd)
		}
		p.prog8 = fd
		return nil
	}}
}

func stepAttachProg8(p *probe) error {
	cg, err := openCgroup()
	if err != nil {
		return err
	}
	p.cgroup = cg
	attr := buf(attrSize)
	putU32(attr, 0, uint32(cg))
	putU32(attr, 4, uint32(p.prog8))
	putU32(attr, 8, attachIngress)
	_, err = bpfSys(cmdProgAttach, attr)
	return err
}

func stepQueryProg8(p *probe) error {
	info, err := objInfo(p.prog8, infoProgLen)
	if err != nil {
		return err
	}
	id := getU32(info, 4)
	count, ids, err := queryCgroup(p.cgroup)
	if err != nil {
		return err
	}
	if count != 1 {
		return fmt.Errorf("query count is %d, want 1", count)
	}
	if got := getU32(ids, 0); got != id {
		return fmt.Errorf("query lists identifier %d, want %d", got, id)
	}
	return nil
}

func stepDetachProg8(p *probe) error {
	attr := buf(attrSize)
	putU32(attr, 0, uint32(p.cgroup))
	putU32(attr, 4, uint32(p.prog8))
	putU32(attr, 8, attachIngress)
	_, err := bpfSys(cmdProgDetach, attr)
	return err
}

func stepQueryEmpty(p *probe) error {
	count, _, err := queryCgroup(p.cgroup)
	if err != nil {
		return err
	}
	if count != 0 {
		return fmt.Errorf("query count is %d, want 0", count)
	}
	return nil
}

func stepFreezeMap(p *probe) error {
	attr := buf(attrSize)
	putU32(attr, 0, uint32(p.mapM))
	_, err := bpfSys(cmdMapFreeze, attr)
	return err
}

func stepUpdateFrozen(p *probe) error {
	value := buf(8)
	fill(value, 8)
	return expectErrno("update of a frozen map", mapOp(cmdMapUpdateElem, p.mapM, u32Key(7), value), unix.EPERM)
}

func stepMapCreateOff(*probe) error {
	_, err := mapCreate(mapSpec{typ: mapTypeHash, keySize: 4, valueSize: 8, maxEntries: 4})
	return expectErrno("map create", err, unix.EINVAL)
}

// defaultSteps returns the steps of the default case, in order.
func defaultSteps() []step {
	s := []step{{"mount bpffs", stepMountBPFFS}}
	for _, c := range mapCases {
		s = append(s, mapStep(c))
	}
	s = append(
		s,
		step{"info map", stepInfoMap},
		step{"pin map", stepPinMap},
		step{"pin get read-only", stepPinGetReadOnly},
		step{"pin lookup read-only", stepPinLookupReadOnly},
		step{"pin update read-only", stepPinUpdateReadOnly},
		step{"lock map A", stepLockMapA},
		step{"lock map B", stepLockMapB},
		step{"lock map B again", stepLockMapBAgain},
		step{"lock get B read-only", stepLockGetBReadOnly},
		step{"lock read B refused", stepLockReadBRefused},
		step{"lock close B writer", stepLockCloseBWriter},
		step{"lock read B", stepLockReadB},
		step{"lock get B read-only again", stepLockGetBReadOnlyAgain},
		step{"lock write B refused", stepLockWriteBRefused},
	)
	for _, typ := range progTypes {
		s = append(s, progStep(typ))
	}
	s = append(
		s,
		step{"attach prog 8", stepAttachProg8},
		step{"query prog 8", stepQueryProg8},
		step{"detach prog 8", stepDetachProg8},
		step{"query empty", stepQueryEmpty},
		step{"freeze map", stepFreezeMap},
		step{"update frozen", stepUpdateFrozen},
	)
	return s
}

// offSteps returns the steps of the case off.
func offSteps() []step {
	return []step{{"map create EINVAL", stepMapCreateOff}}
}

func main() {
	caseName := flag.String("case", "", `"" runs the BPF steps; "off" runs the case without the Android devices`)
	flag.Parse()
	var steps []step
	switch *caseName {
	case "":
		steps = defaultSteps()
	case "off":
		steps = offSteps()
	default:
		fmt.Fprintf(os.Stderr, "bpfprobe: unknown case %q\n", *caseName)
		os.Exit(2)
	}
	p := &probe{}
	for _, s := range steps {
		if err := s.run(p); err != nil {
			fmt.Printf("%s FAILED: %v\n", s.name, err)
			os.Exit(1)
		}
		fmt.Printf("%s ok\n", s.name)
	}
	os.Exit(0)
}
