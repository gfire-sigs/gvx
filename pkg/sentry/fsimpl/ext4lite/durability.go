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

package ext4lite

// A volume with a DurabilityObserver defers the host flush of a guest sync
// call. The call commits its transaction to the log and puts a barrier behind
// it. A call that finds only file data puts a barrier behind the data. The
// barrier gives the order that the host flush gives without the option:
// everything that the call covers reaches stable storage before every write
// that follows the call. A transaction therefore precedes its home blocks and
// new data in a block that it freed, and the log record of a database
// precedes the change that the record describes. The barrier orders the
// writes of one host device, so the rule also holds between two volumes whose
// image files are on one device. The call then makes a promise and returns. A
// flusher goroutine flushes the host file, and one flush covers every promise
// that exists when the flush starts.
//
// Two numbers describe the state. promised counts the promises. durable is
// the last promise that a finished host flush covers. A power failure can
// remove the changes of the promises above durable, and it leaves a
// consistent volume. The owner of the volume must therefore hold every output
// of the guest until durable reaches the value that promised had when the
// guest produced the output.
//
// A hole punch has no order against a barrier, so the volume punches freed
// blocks only while durable equals promised.

import (
	"fmt"
	"sync"
	"sync/atomic"
	"time"

	"z.gfire.dev/gvx/pkg/errors/linuxerr"
)

// DurabilityObserver receives the durability events of a volume that defers
// the host flush of a sync call. The volume calls the methods from several
// goroutines, and it can hold its flush lock during a call. A method must not
// block and must not call the volume.
type DurabilityObserver interface {
	// Promised runs before a sync call returns without a host flush of its
	// changes. epoch is the new number of promises.
	Promised(epoch uint64)

	// Durable runs when a host flush covers every promise up to epoch. The
	// values of the calls rise. A call can arrive before the Promised call
	// of the same epoch, because a flush can start between the commit of a
	// sync call and its Promised call.
	Durable(epoch uint64)

	// Failed runs once, when a promise waits and a host flush failed. The
	// changes of the promises above the last Durable value can be lost. No
	// Durable call follows. A failed host flush is final for the volume, also
	// when no promise waits: every later sync call and every later flush
	// fails, the unmount included, so the image stays marked as not clean.
	Failed(err error)
}

// DemandObserver is a DurabilityObserver that knows when an output waits for
// a promise. The volume of such an observer delays the host flush of a
// promise until an output waits for it, or until the lag ends. The lag is
// durabilityMaxLag. It starts with the first promise after a host flush, or
// with the end of that flush for a promise that arrived during it.
//
// On macOS a barrier that starts while a flush of the device runs takes the
// time of that flush. A volume that flushes for each promise at once
// therefore gives its sync calls the cost of a flush again. A guest that
// makes many sync calls between two outputs needs one flush for them.
type DemandObserver interface {
	DurabilityObserver

	// SetDemand gives the observer the function that it calls when an output
	// waits for the promise epoch. The volume calls SetDemand once, before
	// its first promise. demand does not block, and it calls no method of
	// the observer.
	SetDemand(demand func(epoch uint64))
}

// durabilityMaxLag is the lag of a promise that no output waits for: the
// time between the moment when the flusher sees the promise and the start of
// its host flush. A promise that arrives during a host flush also waits for
// the end of that flush. A loss of power can remove the changes of that
// time, and no observer saw an output that depends on them. A longer lag
// leaves the device free for the barriers of the guest for a larger part of
// the time.
const durabilityMaxLag = 100 * time.Millisecond

// durabilityLag holds durabilityMaxLag in nanoseconds. Only the tests change
// it, to tell a flush for an output from a flush for an old promise.
var durabilityLag atomic.Int64

func init() { durabilityLag.Store(int64(durabilityMaxLag)) }

// holdDeferredFlush stops the flusher of every deferred volume. Only the
// tests set it, to place each host flush themselves. The flusher drops its
// wake token while the flag is set, and nothing sends the token again. A
// promise that waits then needs another flush of the test.
var holdDeferredFlush atomic.Bool

// durability is the state of a volume that defers the host flush.
type durability struct {
	obs DurabilityObserver

	// promised changes only under volume.flushMu.
	promised atomic.Uint64

	// mu makes each result of a host flush one step, so that the observer
	// sees rising durable values and no durable value after a failure. It
	// protects reported and the writes of durable and failure. Reads of
	// durable and failure need no lock.
	mu      sync.Mutex
	durable atomic.Uint64
	// onDemand is true when the observer reports the outputs that wait. The
	// flusher then delays the flush of a promise that no output waits for.
	onDemand bool
	// demanded is the highest promise that an output waits for.
	demanded atomic.Uint64
	// failure holds the error of the first host flush that failed.
	failure atomic.Pointer[error]
	// reported is true after the Failed call of the observer.
	reported bool

	// The flusher starts with the first promise.
	startOnce sync.Once
	stopOnce  sync.Once

	// wake holds one token while a promise waits for the flusher.
	wake chan struct{}
	stop chan struct{}
	done chan struct{}

	// reclaim holds one token while the reclaim of the freed blocks waits
	// for flushMu after a host flush. reclaimed is closed when the goroutine
	// of the reclaim ended.
	reclaim   chan struct{}
	reclaimed chan struct{}
}

func newDurability(obs DurabilityObserver) *durability {
	d := &durability{
		obs:       obs,
		wake:      make(chan struct{}, 1),
		stop:      make(chan struct{}),
		done:      make(chan struct{}),
		reclaim:   make(chan struct{}, 1),
		reclaimed: make(chan struct{}),
	}
	if demand, ok := obs.(DemandObserver); ok {
		d.onDemand = true
		demand.SetDemand(d.demand)
	}
	return d
}

// demand records that an output waits for the promise epoch, and it wakes
// the flusher. It does not block. The observer calls it.
func (d *durability) demand(epoch uint64) {
	for {
		old := d.demanded.Load()
		if epoch <= old {
			return
		}
		if d.demanded.CompareAndSwap(old, epoch) {
			break
		}
	}
	select {
	case d.wake <- struct{}{}:
	default:
	}
}

// err returns the error of the failed host flush, or nil.
func (d *durability) err() error {
	if p := d.failure.Load(); p != nil {
		return *p
	}
	return nil
}

// settled reports whether a host flush covers every promise. The result is
// stable while the caller holds volume.flushMu.
func (d *durability) settled() bool {
	return d.durable.Load() == d.promised.Load()
}

// settled reports whether a host flush covers every promise of the volume. A
// volume that does not defer the host flush is always settled. The result is
// stable while the caller holds flushMu.
func (v *volume) settled() bool {
	return v.dur == nil || v.dur.settled()
}

// promiseLocked records that a sync call returns before the host flush of its
// changes, and it wakes the flusher. The caller holds flushMu.
func (v *volume) promiseLocked() {
	d := v.dur
	d.startOnce.Do(v.startDurabilityFlusher)
	// The flush of this promise starts later, so it covers every write that
	// returned before this point.
	if t, ok := v.hf.(*trackedFile); ok {
		t.dataDirty.Store(false)
	}
	d.obs.Promised(d.promised.Add(1))
	// A host flush can fail between the test of the caller and this promise.
	// The promise then never becomes durable, and the observer must hear it.
	d.mu.Lock()
	d.reportFailureLocked()
	d.mu.Unlock()
	select {
	case d.wake <- struct{}{}:
	default:
	}
}

// reclaimSettledLocked punches the freed blocks when no promise waits for a
// host flush. A punch has no order against a barrier, so a punch before the
// flush could remove the data of a file whose unlink a power failure removes.
// The caller holds flushMu.
func (v *volume) reclaimSettledLocked() {
	if v.settled() {
		v.reclaimAfterFlushLocked()
	}
}

// afterFlush records the result of a host flush. epoch is the value of
// promised before the flush started, so the flush covers every promise up to
// epoch.
//
// A failure is final, also when no promise waits. After a failed flush, the
// host can report a later flush as a success although it dropped the pages of
// the failed one. A flush after the failure therefore makes no promise
// durable.
func (d *durability) afterFlush(epoch uint64, err error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.failure.Load() == nil && err != nil {
		lost := fmt.Errorf("ext4lite: a host flush of a volume that defers the flush failed: %w: %w", err, linuxerr.EIO)
		d.failure.Store(&lost)
	}
	if d.failure.Load() != nil {
		d.reportFailureLocked()
		return
	}
	if epoch > d.durable.Load() {
		d.durable.Store(epoch)
		d.obs.Durable(epoch)
	}
}

// reportFailureLocked tells the observer once that a promise cannot become
// durable. The caller holds d.mu. Both the flush that fails and the sync call
// that makes a promise call it, so the report does not depend on their order.
func (d *durability) reportFailureLocked() {
	lost := d.failure.Load()
	if lost == nil || d.reported || d.promised.Load() <= d.durable.Load() {
		return
	}
	d.reported = true
	d.obs.Failed(*lost)
}

// startDurabilityFlusher starts the goroutine that flushes the host file for
// the promises of a deferred volume. One flush covers every promise that
// exists when the flush starts, so the promises of a busy guest share flushes.
//
// With a DemandObserver the flush of a promise starts when an output waits
// for the promise, or when the lag of the oldest promise without a flush
// ends. A guest that makes sync calls without an output therefore gets one
// flush in each lag, and its barriers wait for a flush only during that one.
// Without such an observer the flush starts with the promise.
//
// Invariant: between a promise and its durable event, the flusher waits only
// for an output or the end of the lag, and then for the host flush. Neither
// wait depends on a guest thread. It takes d.mu and the mutex of the observer, and no
// holder of these waits for anything. It takes no lock that a guest thread
// holds across a wait. An output that waits for the durable event can
// therefore hold locks of the guest: hostfs writes mapped pages under the
// locks of a memory manager. flushMu is not such a lock: a sync call holds
// it while it waits for the guest calls in the operation gate, and such a
// call can wait in a page fault for the locks of that output. The reclaim of
// the freed blocks needs flushMu, so a second goroutine does it. The
// observer must keep its Durable and Failed calls free of waits.
func (v *volume) startDurabilityFlusher() {
	d := v.dur
	go func() {
		defer close(d.done)
		// lag fires when the oldest promise without a flush is too old.
		maxLag := time.Duration(durabilityLag.Load())
		lag := time.NewTimer(maxLag)
		lag.Stop()
		defer lag.Stop()
		armed, old := false, false
		for {
			select {
			case <-d.stop:
				return
			case <-d.wake:
			case <-lag.C:
				armed, old = false, true
			}
			if holdDeferredFlush.Load() || d.settled() || d.err() != nil {
				lag.Stop()
				armed, old = false, false
				continue
			}
			if d.onDemand && !old && d.demanded.Load() <= d.durable.Load() {
				// No output waits for a promise. The flush waits too.
				if !armed {
					lag.Reset(maxLag)
					armed = true
				}
				continue
			}
			lag.Stop()
			armed, old = false, false
			// The flush runs without flushMu, so a sync call does not wait for
			// it. flushHost records the result.
			if v.hf.(*trackedFile).flushHost() != nil {
				continue
			}
			select {
			case d.reclaim <- struct{}{}:
			default:
			}
			// A promise or a demand that arrived after this turn took its
			// token put a new token into wake, so the next turn sees it.
		}
	}()
	go func() {
		defer close(d.reclaimed)
		reclaim := func() {
			v.flushMu.Lock()
			if !v.isClosed() {
				v.reclaimSettledLocked()
			}
			v.flushMu.Unlock()
		}
		for {
			select {
			case <-d.stop:
				// The last host flush can leave a token.
				select {
				case <-d.reclaim:
					reclaim()
				default:
				}
				return
			case <-d.reclaim:
				reclaim()
			}
		}
	}()
}

// stopDurabilityFlusher stops the flusher and waits for a running host flush
// to end. A later promise starts no flusher. The caller does not hold flushMu.
func (v *volume) stopDurabilityFlusher() {
	d := v.dur
	if d == nil {
		return
	}
	d.startOnce.Do(func() {
		close(d.done)
		close(d.reclaimed)
	})
	d.stopOnce.Do(func() { close(d.stop) })
	<-d.done
	<-d.reclaimed
}

// orderData puts a barrier behind the file data that the guest wrote. The
// caller holds flushMu.
func (v *volume) orderData() error {
	t, _ := v.hf.(*trackedFile)
	unordered := t != nil && t.dataUnordered.Swap(false)
	if _, err := barrierHost(v.hf); err != nil {
		if unordered {
			t.dataUnordered.Store(true)
		}
		return hostError(err)
	}
	return nil
}

// syncGuest is the sync of a guest call: fsync, fdatasync, sync, a write on
// an O_SYNC descriptor, and a flush that only releases held space. On a
// deferred volume it returns after the commit and before the host flush.
func (v *volume) syncGuest() error {
	if v.dur == nil {
		return v.sync()
	}
	v.flushMu.Lock()
	defer v.flushMu.Unlock()
	// The unmount stopped the flusher, so no flush would follow a promise.
	if v.isClosed() {
		return errVolumeClosed
	}
	return v.flushLockedMode(true)
}
