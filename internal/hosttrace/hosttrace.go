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

// Package hosttrace records the calls that change the host file of a volume,
// and builds the contents that a loss of power can leave in the file.
//
// A test starts a log, runs a sandbox with real volumes, and stops the log.
// The log then holds every write, barrier, and flush of each volume file in
// one order, together with the content of each file before the run. The test
// reads the position of the log when it sees an output of the sandbox.
// PowerLoss returns the file contents for a loss of power at such a position.
// The test mounts these contents again and makes sure that the state that
// the output reported is there.
//
// No production code starts a log. Without one, a volume pays one atomic load
// when it opens.
//
// The model of a loss of power follows the manual page of fcntl on macOS and
// docs/moonshot-external-synchrony.md, Section 5.5:
//
//   - A flush (F_FULLFSYNC) of a file gives the writes of that file to the
//     device and then empties the queue of the whole device.
//   - A barrier (F_BARRIERFSYNC) of a file gives the writes of that file to
//     the device and then puts a barrier into the queue. Every write that the
//     device got before the barrier persists before any write after it.
//   - The host can give a write to the device at any time after the call
//     started, also without a flush or a barrier.
//
// The third rule is an assumption of the model, not a statement of the
// manual page. A change of the file size follows the rules of a write. A
// hole punch has no order against a barrier: only a flush of its file makes
// it durable, and without one it can survive or not, on its own.
//
// All files of one log are on one device, and the device keeps the order of
// a barrier. The manual page promises that for the solid-state drives of
// Apple. The model does not come from a test that cuts the power of real
// hardware. PowerLoss returns one of the contents that the model allows, so
// a test with it is a sample of them.
package hosttrace

import (
	"errors"
	"math"
	"math/rand"
	"sort"
	"sync"
	"sync/atomic"
)

// Kind is the kind of a recorded call.
type Kind uint8

const (
	// Write is a write of data at an offset.
	Write Kind = iota + 1
	// PunchHole releases a range. The range reads as zeros afterwards.
	PunchHole
	// Truncate sets the size of the file.
	Truncate
	// EnsureSize grows the file to a size. It never shrinks the file.
	EnsureSize
	// Sync is a flush to stable storage.
	Sync
	// Barrier orders the writes around it. The call reports whether the host
	// did it with a flush.
	Barrier
)

// sector is the unit that a torn write keeps or loses.
const sector = 512

type call struct {
	file int
	kind Kind
	// off is the offset of a Write or a PunchHole, and the size of a Truncate
	// or an EnsureSize.
	off    int64
	length int64
	data   []byte
	// start and end are positions of the log clock. end is 0 while the call
	// runs.
	start, end uint64
	flushed    bool
	failed     bool
}

// Log is the record of one run. Every method is safe for concurrent use.
type Log struct {
	mu     sync.Mutex
	clock  uint64
	files  []*File
	byName map[string]*File
	calls  []*call
	// running holds the writes that did not end. overlaps counts the writes
	// that started while a write to some of the same bytes ran.
	running  map[*call]struct{}
	overlaps int
	// match selects the host files that Open records.
	match func(path string) bool
}

// File is the record of one host file.
type File struct {
	log  *Log
	idx  int
	name string
	base []byte
}

// Call is a recorded call that runs.
type Call struct {
	log *Log
	c   *call
}

var active atomic.Pointer[Log]

// Start makes a new log the record of each volume host file that opens from
// now on and whose path match accepts. A sandbox also has volumes that hold
// no state of a test, such as its root file system, and match leaves them
// out. Only one log can be active in a process.
func Start(match func(path string) bool) (*Log, error) {
	l := &Log{byName: make(map[string]*File), match: match}
	if !active.CompareAndSwap(nil, l) {
		return nil, errors.New("hosttrace: a log is active")
	}
	return l, nil
}

// Stop ends the record of new files. Files that are open keep their record
// until they close.
func (l *Log) Stop() {
	active.CompareAndSwap(l, nil)
}

// Open returns the record for the host file at path, or nil when no active
// log records the path. The first call for a path takes the content of the
// file from base. That content counts as durable. The caller reads it
// through its own handle, because it can hold a lock on the file.
func Open(path string, base func() ([]byte, error)) (*File, error) {
	l := active.Load()
	if l == nil || !l.match(path) {
		return nil, nil
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if f := l.byName[path]; f != nil {
		return f, nil
	}
	content, err := base()
	if err != nil {
		return nil, err
	}
	return l.addLocked(path, content), nil
}

// NewFile adds a file with the content base, without a host file. Tests of
// the model use it.
func (l *Log) NewFile(name string, base []byte) *File {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.addLocked(name, append([]byte(nil), base...))
}

func (l *Log) addLocked(name string, base []byte) *File {
	if l.byName == nil {
		l.byName = make(map[string]*File)
	}
	f := &File{log: l, idx: len(l.files), name: name, base: base}
	l.files = append(l.files, f)
	l.byName[name] = f
	return f
}

// Now returns the position of the log. A call that starts later has a later
// position. An observer reads it when it sees an output of the sandbox.
func (l *Log) Now() uint64 {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.clock++
	return l.clock
}

// Begin records the start of a call. The caller runs the call on the host
// file and then calls End. data is the data of a Write, and Begin copies it.
// off is the offset of a Write or a PunchHole, and the size of a Truncate or
// an EnsureSize. length is the length of a PunchHole.
func (f *File) Begin(kind Kind, off, length int64, data []byte) Call {
	c := &call{file: f.idx, kind: kind, off: off, length: length}
	if kind == Write {
		c.data = append([]byte(nil), data...)
		c.length = int64(len(data))
	}
	l := f.log
	l.mu.Lock()
	l.clock++
	c.start = l.clock
	l.calls = append(l.calls, c)
	if kind == Write {
		// The host gives no order to two writes of the same bytes that run
		// at the same time. The model applies them in the order of their
		// starts, so the log counts the case.
		for w := range l.running {
			if w.file == c.file && w.off < c.off+c.length && c.off < w.off+w.length {
				l.overlaps++
				break
			}
		}
		if l.running == nil {
			l.running = make(map[*call]struct{})
		}
		l.running[c] = struct{}{}
	}
	l.mu.Unlock()
	return Call{log: l, c: c}
}

// SetSize replaces the size of a Truncate or an EnsureSize that runs. The
// host can grow a file by more than the caller requested.
func (c Call) SetSize(size int64) {
	c.log.mu.Lock()
	c.c.off = size
	c.log.mu.Unlock()
}

// End records the end of the call. flushed is the report of a Barrier that
// the host did with a flush. A call with an error gives no guarantee.
func (c Call) End(flushed bool, err error) {
	c.log.mu.Lock()
	c.log.clock++
	c.c.end = c.log.clock
	c.c.flushed = flushed
	c.c.failed = err != nil
	delete(c.log.running, c.c)
	c.log.mu.Unlock()
}

// Counts is the number of calls of each kind in a log.
type Counts struct {
	Writes, Syncs, Barriers, FlushedBarriers int
	// Punches is the number of hole punches. SizeChanges is the number of
	// Truncate and EnsureSize calls.
	Punches, SizeChanges int
	// WriteBytes is the number of bytes of all writes.
	WriteBytes int64
	// Overlaps is the number of writes that started while a write to some of
	// the same bytes of the same file ran. Only Counts of the whole log
	// reports it.
	Overlaps int
}

// Counts returns the number of calls that the log holds.
func (l *Log) Counts() Counts {
	n := l.counts(-1)
	l.mu.Lock()
	n.Overlaps = l.overlaps
	l.mu.Unlock()
	return n
}

// Counts returns the number of calls of the file that the log holds.
func (f *File) Counts() Counts {
	return f.log.counts(f.idx)
}

// Name returns the path of the file.
func (f *File) Name() string { return f.name }

// Files returns the files of the log, in the order in which they opened.
func (l *Log) Files() []*File {
	l.mu.Lock()
	defer l.mu.Unlock()
	return append([]*File(nil), l.files...)
}

func (l *Log) counts(file int) Counts {
	l.mu.Lock()
	defer l.mu.Unlock()
	var n Counts
	for _, c := range l.calls {
		if file >= 0 && c.file != file {
			continue
		}
		switch c.kind {
		case Write:
			n.Writes++
			n.WriteBytes += c.length
		case PunchHole:
			n.Punches++
		case Truncate, EnsureSize:
			n.SizeChanges++
		case Sync:
			n.Syncs++
		case Barrier:
			n.Barriers++
			if c.flushed {
				n.FlushedBarriers++
			}
		}
	}
	return n
}

// Loss describes one loss of power.
type Loss struct {
	// At is the position of the loss, from Log.Now. A call that started at a
	// later position did not happen.
	At uint64
	// Rand selects the writes that survive in addition to the writes that
	// must survive. A nil Rand keeps none of them: the result holds only
	// what a flush made durable.
	Rand *rand.Rand
	// Keep is the probability that a write that can survive does survive.
	Keep float64
	// Sectors makes each 512-byte sector of such a write survive on its own.
	// The sectors start at the offset of the write. A device with larger
	// blocks loses a write in larger parts.
	Sectors bool
	// LoseOne and KeepOne replace the selection by Keep. With LoseOne, every
	// change that can survive does survive, except one change that Rand
	// selects and the changes that need it. With KeepOne, no change that can
	// survive does survive, except one change that Rand selects and the
	// changes that it needs.
	LoseOne, KeepOne bool
}

// PowerLoss returns one content of each file of the log, by path, that the
// loss of power that loss describes can leave.
//
// Three rules select the changes. A finished flush makes durable every change
// that the device got before it. A change that the device got after a
// finished barrier survives only together with every change that the device
// got before that barrier. Every other change that started can survive or
// not, on its own. A change is a write or a change of the file size. A hole
// punch survives for sure after a finished flush of its file, and it can
// survive or not without one.
func (l *Log) PowerLoss(loss Loss) map[string][]byte {
	l.mu.Lock()
	defer l.mu.Unlock()

	// orders holds the finished flushes and barriers, by file. changes holds
	// every call that started and that changes the content.
	orders := make([][]*call, len(l.files))
	var allOrders, changes []*call
	for _, c := range l.calls {
		if c.start >= loss.At {
			break
		}
		finished := c.end != 0 && c.end < loss.At && !c.failed
		switch c.kind {
		case Sync, Barrier:
			if finished {
				orders[c.file] = append(orders[c.file], c)
				allOrders = append(allOrders, c)
			}
		default:
			changes = append(changes, c)
		}
	}
	// suffixMinEnd returns, for each i, the earliest end of list[i:]. The
	// calls of a list are in the order of their starts.
	suffixMinEnd := func(list []*call) []uint64 {
		m := make([]uint64, len(list)+1)
		m[len(list)] = math.MaxUint64
		for i := len(list) - 1; i >= 0; i-- {
			m[i] = min(m[i+1], list[i].end)
		}
		return m
	}
	// The device got a change for sure when one flush or barrier of its file,
	// which started after the change returned, ended.
	minEnd := make([][]uint64, len(l.files))
	lastSync := make([]uint64, len(l.files))
	lastSyncAny := uint64(0)
	for f, list := range orders {
		minEnd[f] = suffixMinEnd(list)
		for _, o := range list {
			if o.kind == Sync || o.flushed {
				lastSync[f] = max(lastSync[f], o.start)
				lastSyncAny = max(lastSyncAny, o.start)
			}
		}
	}
	minEndAll := suffixMinEnd(allOrders)
	finished := func(w *call) bool {
		return w.end != 0 && w.end < loss.At && !w.failed
	}
	// given returns the position at which the device has the change w for
	// sure, or the largest position when no flush or barrier covers w.
	given := func(w *call) uint64 {
		if !finished(w) {
			return math.MaxUint64
		}
		list := orders[w.file]
		i := sort.Search(len(list), func(i int) bool { return list[i].start > w.end })
		return minEnd[w.file][i]
	}
	durable := func(w *call) bool {
		if !finished(w) {
			return false
		}
		if w.kind == PunchHole {
			return lastSync[w.file] > w.end
		}
		return lastSync[w.file] > w.end || given(w) < lastSyncAny
	}
	// forced reports whether the device got w for sure before a barrier or a
	// flush that ended before the position prefix. With such a prefix, a
	// change after one of these barriers can survive.
	forced := func(w *call, prefix uint64) bool {
		if prefix == 0 || !finished(w) || w.kind == PunchHole {
			return false
		}
		g := given(w)
		if g < prefix {
			return true
		}
		i := sort.Search(len(allOrders), func(i int) bool { return allOrders[i].start > g })
		return minEndAll[i] < prefix
	}
	// limitFor returns the first position at which a change would need one
	// of the changes in missing, which do not survive.
	limitFor := func(missing []*call) uint64 {
		missAny := uint64(math.MaxUint64)
		missFile := make([]uint64, len(l.files))
		for f := range missFile {
			missFile[f] = math.MaxUint64
		}
		for _, w := range missing {
			if w.kind == PunchHole || !finished(w) {
				continue
			}
			missAny = min(missAny, given(w))
			missFile[w.file] = min(missFile[w.file], w.end)
		}
		limit := uint64(math.MaxUint64)
		for _, o := range allOrders {
			if o.start > missAny || o.start > missFile[o.file] {
				limit = min(limit, o.end)
			}
		}
		return limit
	}

	keep := make([]uint8, len(changes))
	var open []int
	for i, c := range changes {
		if durable(c) {
			keep[i] = whole
		} else {
			open = append(open, i)
		}
	}
	switch {
	case loss.Rand == nil || len(open) == 0:
	case loss.KeepOne:
		k := open[loss.Rand.Intn(len(open))]
		// A change needs the changes before each barrier that ended before
		// it started. A punch has no order, so it needs nothing.
		prefix := changes[k].start
		if changes[k].kind == PunchHole {
			prefix = 0
		}
		for _, i := range open {
			if i == k || forced(changes[i], prefix) {
				keep[i] = whole
			}
		}
	case loss.LoseOne:
		v := open[loss.Rand.Intn(len(open))]
		limit := limitFor([]*call{changes[v]})
		for _, i := range open {
			c := changes[i]
			if i != v && (c.kind == PunchHole || c.start <= limit) {
				keep[i] = whole
			}
		}
	default:
		// prefix is the end of a barrier whose earlier changes all survive,
		// together with those of each barrier that ended before it. Without
		// one, only the durable changes survive for sure.
		var later []*call
		for _, o := range allOrders {
			if o.end > lastSyncAny {
				later = append(later, o)
			}
		}
		prefix := uint64(0)
		if n := loss.Rand.Intn(len(later) + 1); n < len(later) {
			prefix = later[n].end + 1
		}
		var missing []*call
		for _, i := range open {
			if forced(changes[i], prefix) {
				keep[i] = whole
			} else {
				missing = append(missing, changes[i])
			}
		}
		limit := limitFor(missing)
		for _, i := range open {
			c := changes[i]
			if keep[i] == whole || (c.kind != PunchHole && c.start > limit) {
				continue
			}
			switch {
			case loss.Sectors && c.kind == Write:
				keep[i] = torn
			case loss.Rand.Float64() < loss.Keep:
				keep[i] = whole
			}
		}
	}

	return l.applyLocked(changes, keep, loss)
}

// The decision for one change: none of it, all of it, or its sectors on
// their own.
const (
	none = iota
	whole
	torn
)

// Content returns the content of each file of the log, by path, when every
// recorded call took effect. A test compares it with the host files after a
// run without a loss of power. A difference shows a call that the log does
// not hold, or two calls that the host did in another order.
func (l *Log) Content() map[string][]byte {
	l.mu.Lock()
	defer l.mu.Unlock()
	var changes []*call
	for _, c := range l.calls {
		if c.kind != Sync && c.kind != Barrier && !c.failed {
			changes = append(changes, c)
		}
	}
	keep := make([]uint8, len(changes))
	for i := range keep {
		keep[i] = whole
	}
	return l.applyLocked(changes, keep, Loss{})
}

// applyLocked builds the files from their first content and the changes
// that keep selects. The caller holds l.mu.
func (l *Log) applyLocked(changes []*call, keep []uint8, loss Loss) map[string][]byte {
	images := make([][]byte, len(l.files))
	for i, f := range l.files {
		images[i] = append([]byte(nil), f.base...)
	}
	grow := func(f int, size int64) {
		if int64(len(images[f])) < size {
			images[f] = append(images[f], make([]byte, size-int64(len(images[f])))...)
		}
	}
	for i, c := range changes {
		if keep[i] == none {
			continue
		}
		switch c.kind {
		case Truncate:
			grow(c.file, c.off)
			images[c.file] = images[c.file][:c.off]
		case EnsureSize:
			grow(c.file, c.off)
		case PunchHole:
			end := min(c.off+c.length, int64(len(images[c.file])))
			if c.off < end {
				clear(images[c.file][c.off:end])
			}
		case Write:
			if keep[i] == whole {
				grow(c.file, c.off+int64(len(c.data)))
				copy(images[c.file][c.off:], c.data)
				continue
			}
			for s := 0; s < len(c.data); s += sector {
				if loss.Rand.Float64() < loss.Keep {
					e := min(s+sector, len(c.data))
					grow(c.file, c.off+int64(e))
					copy(images[c.file][c.off+int64(s):], c.data[s:e])
				}
			}
		}
	}
	out := make(map[string][]byte, len(l.files))
	for i, f := range l.files {
		out[f.name] = images[i]
	}
	return out
}
