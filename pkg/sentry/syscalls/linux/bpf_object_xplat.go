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
	"math"
	"sync"
	"sync/atomic"

	"z.gfire.dev/gvx/internal/weakmap"
	"z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/sentry/bpfmap"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
)

// bpfMaxBytes is the largest number of bytes that the BPF objects of one kernel
// can account for.
const bpfMaxBytes = 256 << 20

// bpfMaxObjects is the largest number of live BPF objects of one kernel.
const bpfMaxObjects = 4096

// bpfInsnBytes is the size of one BPF instruction in bytes.
const bpfInsnBytes = 8

// bpfObjNameLen is the size of the name field of a BPF object, zero byte included.
const bpfObjNameLen = 16

// bpfTagLen is the size of the tag of a BPF program, in bytes.
const bpfTagLen = 8

// bpfObjName returns the name that a program keeps. The name follows the rule of a map
// name: at most 15 allowed bytes, then zero bytes, within the bpfObjNameLen-byte field.
// A name of 16 bytes, or a name that breaks the rule, gives EINVAL.
func bpfObjName(name string) (string, error) {
	if len(name) > bpfObjNameLen {
		return "", linuxerr.EINVAL
	}
	field := make([]byte, bpfObjNameLen)
	copy(field, name)
	return bpfParseName(field)
}

// bpfTables holds the object table of each kernel. The garbage collector frees a
// table with its kernel. No table refers to its kernel.
var bpfTables weakmap.Map[kernel.Kernel, *bpfTable]

// bpfTableOf returns the object table of k. It creates the table on the first
// call.
func bpfTableOf(k *kernel.Kernel) *bpfTable {
	tbl, _ := bpfTables.LoadOrStore(k, func() *bpfTable {
		return &bpfTable{objects: make(map[uint32]*bpfObject)}
	})
	return tbl
}

// bpfTable is the object table of one kernel. Its lock comes before the lock of
// each map in the table. The byte counter has no lock. A map changes it while the
// map holds its own lock.
type bpfTable struct {
	// mu guards nextID, pending, and objects.
	mu sync.Mutex
	// nextID is the last identifier that the table gave. Maps and programs share
	// one counter.
	nextID uint32
	// pending counts the slots that creates have reserved and not yet registered.
	pending int
	// objects holds the registered objects by identifier.
	objects map[uint32]*bpfObject
	// bytes is the sum of the bytes that the objects account for. Each change uses
	// a compare-and-swap loop.
	bytes atomic.Int64
	// locks holds the record locks of every descriptor of the kernel. The
	// descriptors of one sandbox share these locks.
	locks vfs.FileLocks
}

// charge adds delta bytes to the byte counter. A positive delta gives ENOMEM when
// the sum would pass bpfMaxBytes. A negative delta always succeeds. charge takes no
// lock, so a map can call it while the map holds its own lock.
func (t *bpfTable) charge(delta int64) error {
	for {
		cur := t.bytes.Load()
		next := cur + delta
		if delta > 0 && next > bpfMaxBytes {
			return linuxerr.ENOMEM
		}
		if t.bytes.CompareAndSwap(cur, next) {
			return nil
		}
	}
}

// reserve takes one slot for a new object. It returns ENOMEM when the table holds
// bpfMaxObjects objects and reserved slots together. It returns ENOSPC when no
// identifier is left. After a successful reserve, the caller calls register or
// unreserve.
func (t *bpfTable) reserve() error {
	t.mu.Lock()
	defer t.mu.Unlock()
	if len(t.objects)+t.pending >= bpfMaxObjects {
		return linuxerr.ENOMEM
	}
	// The reserved slots take the identifiers after nextID. So nextID plus the
	// reserved slots must stay at most MaxUint32, and no identifier wraps.
	if uint64(t.nextID)+uint64(t.pending) >= math.MaxUint32 {
		return linuxerr.ENOSPC
	}
	t.pending++
	return nil
}

// unreserve gives back a slot of reserve. The object of the slot was not created.
func (t *bpfTable) unreserve() {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.pending--
}

// register gives o the next identifier and adds o to the table with one reference.
// It uses a slot of reserve.
func (t *bpfTable) register(o *bpfObject) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.pending--
	t.nextID++
	o.id = t.nextID
	o.refs.Store(1)
	t.objects[o.id] = o
}

// newMapObject creates a map of spec and adds it to the table. The object has one
// reference. It returns ENOMEM when the table has no room. It returns EINVAL for a
// bad spec. The table lock is not held during the create, so a large array does not
// block other creates. The caller validates the name.
func (t *bpfTable) newMapObject(s bpfmap.Spec, name string) (*bpfObject, error) {
	if err := t.reserve(); err != nil {
		return nil, err
	}
	// New validates s. For an array, New charges the array before it allocates it.
	m, err := bpfmap.New(s, bpfmap.WithCharge(t.charge))
	if err != nil {
		t.unreserve()
		return nil, err
	}
	o := &bpfObject{kind: bpfKindMap, table: t, m: m, name: name}
	t.register(o)
	return o, nil
}

// newProgObject adds an inert program to the table. The object has one reference. It
// returns ENOMEM when the table has no room, or when the program does not fit the
// byte limit. Nothing runs the program.
func (t *bpfTable) newProgObject(progType, insns uint32, tag [bpfTagLen]byte, name string) (*bpfObject, error) {
	objName, err := bpfObjName(name)
	if err != nil {
		return nil, err
	}
	if err := t.reserve(); err != nil {
		return nil, err
	}
	o := &bpfObject{
		kind:     bpfKindProg,
		table:    t,
		progType: progType,
		insns:    insns,
		tag:      tag,
		name:     objName,
	}
	if err := t.charge(o.bytes()); err != nil {
		t.unreserve()
		return nil, err
	}
	t.register(o)
	return o, nil
}

// remove deletes o from the table and returns its bytes. The caller drops the last
// reference of o, and it holds no lock of the table. remove takes the table lock, and
// then the lock of the map through bytes.
func (t *bpfTable) remove(o *bpfObject) {
	t.mu.Lock()
	defer t.mu.Unlock()
	delete(t.objects, o.id)
	// A negative delta always succeeds. The caller ignores the result.
	_ = t.charge(-o.bytes())
}

// bpfObjectKind says whether a bpfObject is a map or a program.
type bpfObjectKind uint8

const (
	// bpfKindMap is a map object.
	bpfKindMap bpfObjectKind = iota + 1
	// bpfKindProg is a program object.
	bpfKindProg
)

// bpfObject is a map or an inert program in an object table. Each descriptor of the
// object holds one reference. The last reference removes the object from its table.
type bpfObject struct {
	table *bpfTable
	id    uint32
	kind  bpfObjectKind
	// m is the map of a map object. It is nil for a program.
	m bpfmap.Map
	// progType, insns, tag, and name describe a program object. They are zero for a map.
	progType uint32
	insns    uint32
	// tag is the first 8 bytes of the SHA-1 hash of the instructions. The loader
	// computes it. A program made by bpfCreateProg keeps the zero tag.
	tag  [bpfTagLen]byte
	name string
	// refs counts the references. It is at least one while the object is in the
	// table.
	refs atomic.Int64

	// freeze guards frozen. An element write holds it for reading, and BPF_MAP_FREEZE
	// holds it for writing. So a freeze waits for the writes in flight, and no write
	// passes after the freeze. It comes before the lock of the map.
	freeze sync.RWMutex
	// BPF_MAP_FREEZE sets frozen. A frozen map refuses writes.
	frozen bool
}

// bytes returns the bytes that the table accounts for o. A map accounts for the bytes
// of its Bytes method. A program accounts for its instructions. It also accounts for
// its name and the zero byte that ends the name.
func (o *bpfObject) bytes() int64 {
	if o.kind == bpfKindMap {
		return o.m.Bytes()
	}
	return int64(o.insns)*bpfInsnBytes + int64(len(o.name)) + 1
}

// get adds one reference to o. The caller already holds a reference.
func (o *bpfObject) get() {
	o.refs.Add(1)
}

// put drops one reference to o. The last reference removes o from its table.
func (o *bpfObject) put() {
	if o.refs.Add(-1) == 0 {
		o.table.remove(o)
	}
}

// bpfFD is the file description of a BPF object. Reads, writes, and mmap are not
// supported. The default methods return EINVAL for read and write, and ENODEV for
// mmap.
//
// Each descriptor holds one reference to its object.
type bpfFD struct {
	vfsfd vfs.FileDescription
	vfs.FileDescriptionDefaultImpl
	vfs.DentryMetadataFileDescriptionImpl
	vfs.LockFD

	// obj is the object of the descriptor.
	obj *bpfObject
}

// newBPFFD returns a file description of o with the access mode of flags. The file
// description takes the reference of o. On error, newBPFFD drops that reference.
func newBPFFD(t *kernel.Task, o *bpfObject, flags uint32) (*vfs.FileDescription, error) {
	name := "[bpf-prog]"
	if o.kind == bpfKindMap {
		name = "[bpf-map]"
	}
	vd := t.Kernel().VFS().NewAnonVirtualDentry(name)
	defer vd.DecRef(t)

	fd := &bpfFD{obj: o}
	fd.LockFD.Init(&o.table.locks)
	err := fd.vfsfd.Init(fd, flags, t.Credentials(), vd.Mount(), vd.Dentry(), &vfs.FileDescriptionOptions{
		UseDentryMetadata: true,
	})
	if err != nil {
		o.put()
		return nil, err
	}
	return &fd.vfsfd, nil
}

// Release implements vfs.FileDescriptionImpl.Release. It drops the reference of the
// descriptor to its object.
func (fd *bpfFD) Release(ctx context.Context) {
	fd.obj.put()
}

// bpfCreateMap creates a map of spec in the object table of the kernel of t. It
// returns a file description with the access mode of flags. The map has no name.
func bpfCreateMap(t *kernel.Task, s bpfmap.Spec, flags uint32) (*vfs.FileDescription, error) {
	return bpfCreateNamedMap(t, s, "", flags)
}

// bpfCreateNamedMap is bpfCreateMap with the name of the map. The caller validates
// the name.
func bpfCreateNamedMap(t *kernel.Task, s bpfmap.Spec, name string, flags uint32) (*vfs.FileDescription, error) {
	o, err := bpfTableOf(t.Kernel()).newMapObject(s, name)
	if err != nil {
		return nil, err
	}
	return newBPFFD(t, o, flags)
}

// bpfLoadProg adds an inert program with insns instructions, the tag, and the name name
// to the object table of the kernel of t. It returns a file description with the access
// mode of flags. Nothing runs the program.
func bpfLoadProg(t *kernel.Task, progType, insns uint32, tag [bpfTagLen]byte, name string, flags uint32) (*vfs.FileDescription, error) {
	o, err := bpfTableOf(t.Kernel()).newProgObject(progType, insns, tag, name)
	if err != nil {
		return nil, err
	}
	return newBPFFD(t, o, flags)
}

// bpfCreateProg is bpfLoadProg with the zero tag. The loader of BPF_PROG_LOAD calls
// bpfLoadProg with the tag of the instructions.
func bpfCreateProg(t *kernel.Task, progType, insns uint32, name string, flags uint32) (*vfs.FileDescription, error) {
	return bpfLoadProg(t, progType, insns, [bpfTagLen]byte{}, name, flags)
}

// bpfAnyKind asks getBPFObjectAccess for a descriptor of either kind.
const bpfAnyKind bpfObjectKind = 0

// getBPFObject returns the object of the descriptor fd with one more reference. The
// caller drops that reference with put. It returns EBADF when fd is not a descriptor.
// It returns EINVAL when fd is not a descriptor of kind.
func getBPFObject(t *kernel.Task, fd int32, kind bpfObjectKind) (*bpfObject, error) {
	return getBPFObjectAccess(t, fd, kind, false, false)
}

// getBPFObjectAccess is getBPFObject with an access rule. It returns EPERM when read
// is set and the descriptor is not readable, or when write is set and the descriptor
// is not writable. The access test uses the same file as the lookup, so the access belongs
// to the object that the call returns.
func getBPFObjectAccess(t *kernel.Task, fd int32, kind bpfObjectKind, read, write bool) (*bpfObject, error) {
	file := t.GetFile(fd)
	if file == nil {
		return nil, linuxerr.EBADF
	}
	defer file.DecRef(t)
	bfd, ok := file.Impl().(*bpfFD)
	if !ok || (kind != bpfAnyKind && bfd.obj.kind != kind) {
		return nil, linuxerr.EINVAL
	}
	if (read && !file.IsReadable()) || (write && !file.IsWritable()) {
		return nil, linuxerr.EPERM
	}
	// The file holds its descriptor alive, and the descriptor holds a reference.
	// So the count is at least one here, and it cannot reach zero during the get.
	bfd.obj.get()
	return bfd.obj, nil
}
