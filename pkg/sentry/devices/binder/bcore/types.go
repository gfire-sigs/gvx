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

// Package bcore implements the binder protocol without a Sentry dependency.
//
// One mutex protects all state of one Domain. A Domain is one binder device
// of one mount. The rules of the lock are these.
//
// L1: Each exported core function locks the domain first and unlocks it last.
//
// L2: A function with the suffix Locked expects the lock. It never takes the lock.
//
// L3: The core never calls a function of the glue while it holds the lock.
// The only exceptions are Memory.WriteAt and Memory.ReadAt.
//
// L4: The unlock step releases the mutex first. Then it runs the collected
// notifications and file releases.
//
// L5: The glue copies guest memory only when it does not hold the lock.
//
// L6: A sender on Thread.wake never blocks. The channel has a capacity of 1,
// and the send uses select with default.
//
// L7: Close runs only when no other call uses the process, and ExitThread only
// from the thread itself. So no delivery is in flight then.
package bcore

import (
	"container/list"

	"z.gfire.dev/gvx/pkg/sync"
)

// Memory is the buffer of one process. Offsets start at 0.
type Memory interface {
	WriteAt(off uint64, p []byte) error
	ReadAt(off uint64, p []byte) error
}

// File is a referenced file of the sender. Release drops the reference.
type File interface{ Release() }

// Domain is one binder device of one mount. Its mutex protects all of its state.
type Domain struct {
	mu        sync.Mutex
	mgr       *node
	mgrUID    uint32
	mgrUIDSet bool
	procs     map[*Proc]struct{}
	nextID    int32
	notify    []*Proc // processes whose Notify runs in unlock
	release   []File  // files whose Release runs in unlock
}

// ProcOptions holds the values that the glue passes when it opens a process.
type ProcOptions struct {
	PID    int32  // thread-group ID in the root PID namespace
	KUID   uint32 // effective UID of the opener process at the open; SetKUID changes it
	Owner  any    // opaque value of the glue for the opener process, returned in Delivery
	Notify func() // runs without the lock when PollReady can change
}

// Proc is one open of the binder device, held by one process.
const (
	// Per-process object caps bound host Go-heap growth outside MemoryFile.
	maxProcNodes      = 65536
	maxProcRefs       = 65536
	maxProcThreads    = 4096
	maxProcDeathWorks = 32768
)

type Proc struct {
	d                *Domain
	opt              ProcOptions
	dead             bool
	maxThreads       uint32
	requested        uint32
	requestedStarted uint32
	threads          map[int32]*Thread
	waiting          []*Thread // first in, first out
	todo             queue
	nodes            map[uint64]*node // key: ptr
	refs             map[uint32]*ref  // key: handle
	handles          handleSet        // free handles above 0
	refByNode        map[*node]*ref
	delivered        []*death
	mem              Memory
	space            *Space
	base             uint64 // user address of offset 0
	baseSet          bool
	buffers          map[uint64]*buffer   // key: offset
	asyncBy          map[int32]asyncTally // async buffers of each sender PID, for the spam rule
	frozen           bool
	syncRecv         bool
	asyncRecv        bool
	outstanding      int
	spamOn           bool
	spamSeen         bool
}

type looperFlags uint32

const (
	looperRegistered looperFlags = 1 << iota
	looperEntered
)

// Thread is one thread of a Proc that reads or writes the binder device.
type Thread struct {
	p           *Proc
	tid         int32
	looper      looperFlags
	todo        queue
	processTodo bool
	needReturn  bool
	procWork    bool // set by BeginRead
	stack       *txn
	returnErr   uint32 // 0 means none
	replyErr    uint32 // 0 means none
	extErr      ExtendedError
	wake        chan struct{} // capacity 1
	blocked     bool
	procWake    bool   // selected to read shared work; survives EndWait until the read ends or waits again
	spawnReq    bool   // the last FinishRead requested a spawn that CancelSpawn can undo
	spawnMark   uint32 // requestedStarted when that spawn was requested
}

// ExtendedError is the error that BINDER_GET_EXTENDED_ERROR reports.
type ExtendedError struct {
	ID      uint32
	Command uint32
	Param   int32 // negative errno
}

type node struct {
	d              *Domain
	p              *Proc // nil after the owner died
	ptr, cookie    uint64
	internalStrong int
	localStrong    int
	localWeak      int
	hasStrong      bool
	pendingStrong  bool
	hasWeak        bool
	pendingWeak    bool
	acceptFDs      bool
	txnSecCtx      bool
	refs           map[*ref]struct{}
	hasAsync       bool
	asyncTodo      []work
	q              *queue        // list that holds the node work, or nil
	e              *list.Element // element of q, or nil
}

type ref struct {
	p      *Proc
	n      *node
	handle uint32
	strong int
	weak   int
	death  *death
}

type deathKind uint8

const (
	deathNotify deathKind = iota + 1
	deathNotifyAndClear
	deathCleared
)

type death struct {
	cookie uint64
	kind   deathKind
	q      *queue
	e      *list.Element // element of q, or nil
}

type txn struct {
	d          *Domain
	id         int32
	from       *Thread // nil for one-way, for a reply, and after the caller died
	fromParent *txn
	toProc     *Proc
	toThread   *Thread
	toParent   *txn
	buf        *buffer
	code       uint32
	flags      uint32
	kuid       uint32
	isReply    bool
	files      []FileFix
}

// FileFix says where the receiver writes a new descriptor number.
type FileFix struct {
	Off  uint64 // offset in the process buffer, 4 bytes
	File File
}

type heldKind uint8

const (
	heldNode heldKind = iota + 1
	heldRef
	heldFDArray
)

// held is one reference that a buffer keeps for its receiver.
type held struct {
	kind   heldKind
	n      *node
	handle uint32
	strong bool
	off    uint64 // heldFDArray: offset of the first number in the process buffer
	num    uint64 // heldFDArray: count of the numbers
}

// asyncTally counts the async buffers of one sender and their bytes.
type asyncTally struct {
	count int
	bytes uint64
}

type buffer struct {
	off       uint64
	size      uint64
	dataSize  uint64
	offsSize  uint64
	secOff    uint64
	hasSec    bool
	t         *txn
	target    *node // nil for a reply
	async     bool
	pid       int32 // process ID of the sender
	allowFree bool
	submitted bool // submitLocked has seen the transaction
	held      []held
}

// Delivery is a transaction that the glue finishes outside the lock.
type Delivery struct {
	Files []FileFix
	Owner any // Owner of the sender process; nil for one-way, for a reply, and after the sender thread died
	x     *txn
}
