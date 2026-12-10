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

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"math/rand/v2"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
)

// durabilityLog is a DurabilityObserver that records the events of a volume.
type durabilityLog struct {
	mu       sync.Mutex
	cond     *sync.Cond
	promised uint64
	durable  uint64
	failures []error
}

func newDurabilityLog() *durabilityLog {
	l := &durabilityLog{}
	l.cond = sync.NewCond(&l.mu)
	return l
}

// Promised implements DurabilityObserver.
func (l *durabilityLog) Promised(epoch uint64) {
	l.mu.Lock()
	l.promised = max(l.promised, epoch)
	l.mu.Unlock()
	l.cond.Broadcast()
}

// Durable implements DurabilityObserver.
func (l *durabilityLog) Durable(epoch uint64) {
	l.mu.Lock()
	l.durable = max(l.durable, epoch)
	l.mu.Unlock()
	l.cond.Broadcast()
}

// Failed implements DurabilityObserver.
func (l *durabilityLog) Failed(err error) {
	l.mu.Lock()
	l.failures = append(l.failures, err)
	l.mu.Unlock()
	l.cond.Broadcast()
}

func (l *durabilityLog) state() (promised, durable uint64, failures int) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.promised, l.durable, len(l.failures)
}

// wait blocks until ok holds for the recorded state. It fails the test after
// 30 seconds.
func (l *durabilityLog) wait(t *testing.T, what string, ok func(promised, durable uint64, failures int) bool) {
	t.Helper()
	timer := time.AfterFunc(30*time.Second, func() {
		l.mu.Lock()
		l.failures = append(l.failures, errors.New("test timeout"))
		l.mu.Unlock()
		l.cond.Broadcast()
	})
	defer timer.Stop()
	l.mu.Lock()
	defer l.mu.Unlock()
	for !ok(l.promised, l.durable, len(l.failures)) {
		if n := len(l.failures); n > 0 && l.failures[n-1].Error() == "test timeout" {
			t.Fatalf("no event in 30 s: %s (promised %d, durable %d)", what, l.promised, l.durable)
		}
		l.cond.Wait()
	}
}

// waitEntered waits until a held host call started. It fails the test after
// 30 seconds.
func waitEntered(t *testing.T, entered <-chan struct{}) {
	t.Helper()
	select {
	case <-entered:
	case <-time.After(30 * time.Second):
		t.Fatalf("the flusher started no host flush in 30 s")
	}
}

func (l *durabilityLog) waitDurable(t *testing.T, epoch uint64) {
	t.Helper()
	l.wait(t, fmt.Sprintf("durable epoch %d", epoch), func(_, durable uint64, _ int) bool { return durable >= epoch })
}

// mountDeferred mounts hf as a volume that defers the host flush of a guest
// sync call.
func mountDeferred(t *testing.T, hf hostFile) (*volume, *durabilityLog) {
	t.Helper()
	l := newDurabilityLog()
	v, err := mountHostFile(hf, VolumeOptions{Durability: l})
	if err != nil {
		t.Fatalf("mount: %v", err)
	}
	if v.dur == nil {
		t.Fatalf("the volume does not defer the host flush")
	}
	t.Cleanup(v.stopDurabilityFlusher)
	return v, l
}

// holdFlusher stops the flusher of every deferred volume for the test, so
// that the test places each host flush.
func holdFlusher(t testing.TB) {
	t.Helper()
	holdDeferredFlush.Store(true)
	t.Cleanup(func() { holdDeferredFlush.Store(false) })
}

// auImageAtLastSync returns the image that a power failure leaves after the
// last host flush of f.
func auImageAtLastSync(f *auFile) *auPages {
	f.mu.Lock()
	defer f.mu.Unlock()
	img := newAuPages()
	last := -1
	for i, op := range f.log {
		if op.kind == auSync {
			last = i
		}
	}
	for i := 0; i <= last; i++ {
		f.log[i].apply(img)
	}
	return img
}

func auMark(f *auFile) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.log)
}

// TestFlusherNeedsNoLockOfAGuestCall makes sure that a promise becomes
// durable while a call holds flushMu. A sync call holds flushMu while it
// waits for the guest calls in the operation gate, and such a guest call can
// wait for a lock of the memory manager. A wait at the output gate can hold
// that lock, so a flusher that needs flushMu closes a cycle.
func TestFlusherNeedsNoLockOfAGuestCall(t *testing.T) {
	f := newAuFile(newAuPages())
	v, l := mountDeferred(t, f)
	root := mustRoot(t, v)
	writeAll(t, createChild(t, v, root, "file", modeRegular|0o644), 0, pattern(3, blockSize))
	if err := v.syncGuest(); err != nil {
		t.Fatalf("syncGuest: %v", err)
	}
	first, _, _ := l.state()
	l.waitDurable(t, first)

	// The test holds flushMu as a sync call that waits for a guest call.
	// Each promise in that time must still get its host flush.
	v.flushMu.Lock()
	locked := true
	defer func() {
		if locked {
			v.flushMu.Unlock()
		}
	}()
	for range 3 {
		v.promiseLocked()
		promised, _, _ := l.state()
		l.waitDurable(t, promised)
	}
	v.flushMu.Unlock()
	locked = false
}

// demandLog is a durabilityLog that also takes the demand function of the
// volume, as the output gate of a sandbox does.
type demandLog struct {
	*durabilityLog
	demand func(epoch uint64)
}

// SetDemand implements DemandObserver.
func (l *demandLog) SetDemand(demand func(epoch uint64)) { l.demand = demand }

// mountOnDemand mounts hf as a deferred volume whose observer reports the
// outputs that wait. lag replaces durabilityMaxLag for the test.
func mountOnDemand(t *testing.T, hf hostFile, lag time.Duration) (*volume, *demandLog) {
	t.Helper()
	durabilityLag.Store(int64(lag))
	t.Cleanup(func() { durabilityLag.Store(int64(durabilityMaxLag)) })
	l := &demandLog{durabilityLog: newDurabilityLog()}
	v, err := mountHostFile(hf, VolumeOptions{Durability: l})
	if err != nil {
		t.Fatalf("mount: %v", err)
	}
	if v.dur == nil || l.demand == nil {
		t.Fatalf("the volume did not take the observer as one that reports outputs")
	}
	t.Cleanup(v.stopDurabilityFlusher)
	return v, l
}

// quiet is the time for which a test looks for a host flush that must not
// start.
const quiet = 60 * time.Millisecond

// TestDeferredFlushWaitsForAnOutput makes sure that the promises of a volume
// get no host flush while no output waits for them, and that one flush then
// covers all of them. A flush that runs makes each barrier of the device
// wait, so a flush for each promise takes the gain of the deferred flush.
func TestDeferredFlushWaitsForAnOutput(t *testing.T) {
	f := newAuFile(newAuPages())
	v, l := mountOnDemand(t, f, time.Hour)
	root := mustRoot(t, v)
	mark := auMark(f)
	promise := func(name string) {
		t.Helper()
		writeAll(t, createChild(t, v, root, name, modeRegular|0o644), 0, pattern(3, blockSize))
		if err := v.syncGuest(); err != nil {
			t.Fatalf("syncGuest: %v", err)
		}
	}
	for _, name := range []string{"a", "b", "c"} {
		promise(name)
	}
	time.Sleep(quiet)
	if promised, durable, _ := l.state(); promised != 3 || durable != 0 {
		t.Fatalf("without an output: promised %d, durable %d, want 3 and 0", promised, durable)
	}
	if n := f.syncsSince(mark); n != 0 {
		t.Fatalf("the volume flushed the host file %d times while no output waited", n)
	}

	// An output waits for the first promise. One flush covers the three.
	l.demand(1)
	l.waitDurable(t, 3)
	if n := f.syncsSince(mark); n != 1 {
		t.Fatalf("the three promises needed %d host flushes, want 1", n)
	}

	// An output that waits for a durable promise starts no flush.
	promise("d")
	l.demand(3)
	time.Sleep(quiet)
	if n := f.syncsSince(mark); n != 1 {
		t.Fatalf("an output of a durable promise started a host flush (%d flushes)", n)
	}
	l.demand(4)
	l.waitDurable(t, 4)
	if n := f.syncsSince(mark); n != 2 {
		t.Fatalf("the fourth promise needed %d host flushes in all, want 2", n)
	}
}

// firstFlushTime makes f record the time of its next host flush. The
// result is 0 until that flush starts.
func firstFlushTime(f *auFile) *atomic.Int64 {
	var at atomic.Int64
	f.mu.Lock()
	f.fail = func(kind auOpKind, _ int) error {
		if kind == auSync {
			at.CompareAndSwap(0, time.Now().UnixNano())
		}
		return nil
	}
	f.mu.Unlock()
	return &at
}

// TestDeferredFlushStartsWhenAPromiseIsOld makes sure that a promise gets
// its host flush when the lag ends, and not before, also when no output
// waits for it.
func TestDeferredFlushStartsWhenAPromiseIsOld(t *testing.T) {
	const lag = 80 * time.Millisecond
	f := newAuFile(newAuPages())
	v, l := mountOnDemand(t, f, lag)
	root := mustRoot(t, v)
	for i, name := range []string{"a", "b"} {
		// The second promise comes after the flush of the first, so the lag
		// starts again.
		flushed := firstFlushTime(f)
		writeAll(t, createChild(t, v, root, name, modeRegular|0o644), 0, pattern(3, blockSize))
		promised := time.Now()
		if err := v.syncGuest(); err != nil {
			t.Fatalf("syncGuest: %v", err)
		}
		l.waitDurable(t, uint64(i+1))
		// A timer does not end early, so this limit holds on a slow host.
		if waited := time.Unix(0, flushed.Load()).Sub(promised); waited < lag {
			t.Fatalf("the flush of promise %d started %v after the sync call, before the lag of %v ended", i+1, waited, lag)
		}
	}
}

// TestSteadyPromisesDoNotMoveTheLagFlush makes sure that the lag counts from
// the oldest promise without a flush. A guest that makes a promise every few
// milliseconds must not push the flush away, and it gets no flush before the
// lag ends.
func TestSteadyPromisesDoNotMoveTheLagFlush(t *testing.T) {
	const lag = 50 * time.Millisecond
	f := newAuFile(newAuPages())
	v, l := mountOnDemand(t, f, lag)
	root := mustRoot(t, v)
	node := createChild(t, v, root, "file", modeRegular|0o644)
	flushed := firstFlushTime(f)
	start := time.Now()
	for i := 0; time.Since(start) < 500*time.Millisecond; i++ {
		writeAll(t, node, 0, pattern(byte(i), blockSize))
		if err := v.syncGuest(); err != nil {
			t.Fatalf("syncGuest: %v", err)
		}
		time.Sleep(5 * time.Millisecond)
	}
	if _, durable, _ := l.state(); durable == 0 {
		t.Fatalf("no promise got a host flush in 500 ms of steady promises with a lag of %v", lag)
	}
	if waited := time.Unix(0, flushed.Load()).Sub(start); waited < lag {
		t.Fatalf("the first flush started %v after the first sync call, before the lag of %v ended", waited, lag)
	}
}

// TestOutputDuringAFlushGetsTheNextFlush covers a promise and its output
// that arrive while a host flush runs. That flush does not cover the
// promise, so the flusher must start a second flush when the first ends.
func TestOutputDuringAFlushGetsTheNextFlush(t *testing.T) {
	f := newHeldSyncFile()
	l := &demandLog{durabilityLog: newDurabilityLog()}
	durabilityLag.Store(int64(time.Hour))
	t.Cleanup(func() { durabilityLag.Store(int64(durabilityMaxLag)) })
	v, err := mountHostFile(f, VolumeOptions{Durability: l})
	if err != nil {
		t.Fatalf("mount: %v", err)
	}
	t.Cleanup(v.stopDurabilityFlusher)
	// A test that fails must not leave the flusher in the held flush: the
	// cleanup above waits for the flusher. This cleanup runs first.
	var releaseOnce sync.Once
	release := func() { releaseOnce.Do(func() { close(f.release) }) }
	t.Cleanup(release)
	root := mustRoot(t, v)
	promise := func(name string) {
		t.Helper()
		writeAll(t, createChild(t, v, root, name, modeRegular|0o644), 0, pattern(3, blockSize))
		if err := v.syncGuest(); err != nil {
			t.Fatalf("syncGuest: %v", err)
		}
	}
	promise("a")
	mark := auMark(f.auFile)
	f.armed.Store(true)
	l.demand(1)
	waitEntered(t, f.entered)
	// The flush of promise 1 runs. Promise 2 and its output arrive now.
	promise("b")
	l.demand(2)
	// An output with an older promise arrives later. It must not hide the
	// output of promise 2.
	l.demand(1)
	release()
	l.waitDurable(t, 2)
	if n := f.syncsSince(mark); n != 2 {
		t.Fatalf("the two promises needed %d host flushes, want 2", n)
	}
}

// TestDeferredSyncReturnsBeforeTheHostFlush checks the sync call of a guest
// on a deferred volume. The call commits with two barriers, one behind the
// file data and one behind the transaction, and returns a promise while the
// host flush has not ended. The flush of the flusher then makes the promise
// durable, and the image after a power failure holds the file.
func TestDeferredSyncReturnsBeforeTheHostFlush(t *testing.T) {
	f := newHeldSyncFile()
	v, l := mountDeferred(t, f)
	root := mustRoot(t, v)
	want := pattern(7, 3*blockSize)
	writeAll(t, createChild(t, v, root, "file", modeRegular|0o644), 0, want)
	mark := auMark(f.auFile)

	f.armed.Store(true)
	if err := v.syncGuest(); err != nil {
		t.Fatalf("sync: %v", err)
	}
	// The flusher is inside its host flush now, or it has not started it.
	if promised, durable, _ := l.state(); promised != 1 || durable != 0 {
		t.Fatalf("after the sync call: promised %d, durable %d, want 1 and 0", promised, durable)
	}
	if n := f.syncsSince(mark); n != 0 {
		t.Errorf("the sync call flushed the host file %d times, want 0", n)
	}
	if n := f.barriersSince(mark); n != 2 {
		t.Errorf("the sync call used %d barriers, want 2", n)
	}
	waitEntered(t, f.entered)
	close(f.release)
	l.waitDurable(t, 1)
	if n := f.syncsSince(mark); n != 1 {
		t.Errorf("the promise needed %d host flushes, want 1", n)
	}

	after, err := mountHostFile(newAuFile(auImageAtLastSync(f.auFile)), VolumeOptions{})
	if err != nil {
		t.Fatalf("mount after the power failure: %v", err)
	}
	wantBytes(t, "file after the power failure", readAll(t, lookupNode(t, after, mustRoot(t, after), "file")), want)
}

// TestPromisesShareHostFlushes checks the group commit of a deferred volume.
// The flusher is inside the host flush of the first promise while 5 more sync
// calls return. One more host flush covers all of them.
func TestPromisesShareHostFlushes(t *testing.T) {
	f := newHeldSyncFile()
	v, l := mountDeferred(t, f)
	root := mustRoot(t, v)
	create := func(i int) {
		writeAll(t, createChild(t, v, root, fmt.Sprintf("f%d", i), modeRegular|0o644), 0, pattern(byte(i+1), blockSize))
		if err := v.syncGuest(); err != nil {
			t.Fatalf("sync %d: %v", i, err)
		}
	}
	mark := auMark(f.auFile)
	f.armed.Store(true)
	create(0)
	waitEntered(t, f.entered)
	for i := 1; i <= 5; i++ {
		create(i)
	}
	if promised, durable, _ := l.state(); promised != 6 || durable != 0 {
		t.Fatalf("during the first host flush: promised %d, durable %d, want 6 and 0", promised, durable)
	}
	close(f.release)
	l.waitDurable(t, 6)
	if n := f.syncsSince(mark); n != 2 {
		t.Errorf("6 promises needed %d host flushes, want 2", n)
	}
}

// overwriteFirstBlock writes file data to a block that n already owns. The
// write changes no metadata.
func overwriteFirstBlock(t *testing.T, v *volume, n *node, seed byte) {
	t.Helper()
	n.mu.RLock()
	off := int64(n.exts[0].pblk) * blockSize
	n.mu.RUnlock()
	if _, err := v.hf.WriteAt(pattern(seed, blockSize), off); err != nil {
		t.Fatalf("write of file data: %v", err)
	}
}

// TestDeferredSyncOfFileDataPutsABarrierBehindTheData checks the sync call
// that finds only new file data in blocks that the file already owns. The
// call makes a promise with one barrier and no host flush. A second call
// without new data makes no second promise and no host call. A later commit
// without new file data needs only the barrier behind its transaction. A sync
// that must be durable then flushes the host file for the promises.
func TestDeferredSyncOfFileDataPutsABarrierBehindTheData(t *testing.T) {
	holdFlusher(t)
	f := newAuFile(nil)
	v, l := mountDeferred(t, f)
	root := mustRoot(t, v)
	n := createChild(t, v, root, "data", modeRegular|0o644)
	writeAll(t, n, 0, pattern(1, blockSize))
	if err := v.sync(); err != nil {
		t.Fatalf("sync of the new file: %v", err)
	}
	overwriteFirstBlock(t, v, n, 2)
	mark := auMark(f)
	for range 2 {
		if err := v.syncGuest(); err != nil {
			t.Fatalf("sync: %v", err)
		}
	}
	if promised, durable, _ := l.state(); promised != 1 || durable != 0 {
		t.Errorf("after two sync calls: promised %d, durable %d, want 1 and 0", promised, durable)
	}
	if s, b := f.syncsSince(mark), f.barriersSince(mark); s != 0 || b != 1 {
		t.Errorf("the sync calls made %d host flushes and %d barriers, want 0 and 1", s, b)
	}
	// The new directory gets a block, and it writes no file data.
	createChild(t, v, root, "dir", modeDir|0o755)
	commit := auMark(f)
	if err := v.syncGuest(); err != nil {
		t.Fatalf("sync of the new directory: %v", err)
	}
	if b := f.barriersSince(commit); b != 1 {
		t.Errorf("the commit used %d barriers, want 1: the file data already has its barrier", b)
	}
	// New file data and a commit that makes new blocks reachable: the data
	// needs its own barrier, before the transaction.
	overwriteFirstBlock(t, v, n, 3)
	createChild(t, v, root, "dir2", modeDir|0o755)
	commit = auMark(f)
	if err := v.syncGuest(); err != nil {
		t.Fatalf("sync of the file data and the second directory: %v", err)
	}
	if b := f.barriersSince(commit); b != 2 {
		t.Errorf("the commit used %d barriers, want 2: one behind the file data and one behind the transaction", b)
	}
	if err := v.sync(); err != nil {
		t.Fatalf("durable sync: %v", err)
	}
	if _, durable, _ := l.state(); durable != 3 {
		t.Errorf("after the durable sync: durable %d, want 3", durable)
	}
	if s := f.syncsSince(mark); s != 1 {
		t.Errorf("the durable sync flushed the host file %d times, want 1", s)
	}
}

// TestWriteBetweenTheBarrierAndThePromiseGetsItsBarrier checks a write of file
// data that ends between the barrier and the promise of a sync call. The
// promise clears dataDirty, so the flush of that promise makes the write
// durable. The write has no barrier behind it, so the next sync call must put
// one there, although it makes no new promise.
func TestWriteBetweenTheBarrierAndThePromiseGetsItsBarrier(t *testing.T) {
	holdFlusher(t)
	f := newAuFile(nil)
	v, l := mountDeferred(t, f)
	n := createChild(t, v, mustRoot(t, v), "data", modeRegular|0o644)
	writeAll(t, n, 0, pattern(1, blockSize))
	if err := v.sync(); err != nil {
		t.Fatalf("sync of the new file: %v", err)
	}
	overwriteFirstBlock(t, v, n, 2)
	v.flushMu.Lock()
	if err := v.orderData(); err != nil {
		v.flushMu.Unlock()
		t.Fatalf("barrier: %v", err)
	}
	overwriteFirstBlock(t, v, n, 3)
	v.promiseLocked()
	v.flushMu.Unlock()

	mark := auMark(f)
	if err := v.syncGuest(); err != nil {
		t.Fatalf("second sync: %v", err)
	}
	if b := f.barriersSince(mark); b != 1 {
		t.Errorf("the second sync call used %d barriers, want 1 behind the late write", b)
	}
	if promised, _, _ := l.state(); promised != 1 {
		t.Errorf("promised %d, want 1: the first promise covers the late write", promised)
	}
}

// TestDeferredSyncOfFileDataReachesStorageBeforeLaterWrites checks the order
// that a database needs between its log and its data, on the power loss
// model. The guest writes a log record, a sync call returns for it, and the
// guest then writes the data change that the record describes. No image
// after a power failure can hold the data change without the log record.
func TestDeferredSyncOfFileDataReachesStorageBeforeLaterWrites(t *testing.T) {
	holdFlusher(t)
	f := newAuFile(nil)
	v, _ := mountDeferred(t, f)
	root := mustRoot(t, v)
	wal := createChild(t, v, root, "wal", modeRegular|0o644)
	data := createChild(t, v, root, "data", modeRegular|0o644)
	writeAll(t, wal, 0, pattern(1, blockSize))
	writeAll(t, data, 0, pattern(1, blockSize))
	if err := v.sync(); err != nil {
		t.Fatalf("sync of the new files: %v", err)
	}
	offsetOf := func(n *node) int64 {
		n.mu.RLock()
		defer n.mu.RUnlock()
		return int64(n.exts[0].pblk) * blockSize
	}
	walOff, dataOff := offsetOf(wal), offsetOf(data)

	_, end := f.beginWindow()
	const rounds = 4
	for i := range rounds {
		overwriteFirstBlock(t, v, wal, byte(10+i))
		if err := v.syncGuest(); err != nil {
			t.Fatalf("sync of the log record %d: %v", i, err)
		}
		overwriteFirstBlock(t, v, data, byte(10+i))
	}
	w := end()

	round := func(img *auPages, off int64) int {
		got := make([]byte, blockSize)
		img.readAt(got, off)
		if bytes.Equal(got, pattern(1, blockSize)) {
			return -1
		}
		for i := range rounds {
			if bytes.Equal(got, pattern(byte(10+i), blockSize)) {
				return i
			}
		}
		t.Fatalf("the block at %d holds no pattern of the test", off)
		return 0
	}
	rng := rand.New(rand.NewPCG(1, 2))
	images := 0
	for _, e := range w.epochs() {
		for range 64 {
			img := w.powerLoss(e[0], e[1], rng, 0.5, false)
			images++
			if logged, changed := round(img, walOff), round(img, dataOff); changed > logged {
				t.Fatalf("an image after a power failure holds the data change %d and the log record %d", changed, logged)
			}
		}
	}
	if images < 64*rounds {
		t.Fatalf("the window gave %d images, want a barrier behind each of the %d log records", images, rounds)
	}
}

// TestDeferredFlushFailureFailsLaterSyncCalls checks the host flush that
// fails after a sync call returned. The observer gets one failure, and every
// later sync call of the guest fails with EIO. The failure is final: the host
// can report the next flush as a success although it dropped the pages of the
// failed one. A flush that must be durable, and the unmount, therefore fail
// too, and no promise becomes durable.
func TestDeferredFlushFailureFailsLaterSyncCalls(t *testing.T) {
	f := newAuFile(nil)
	v, l := mountDeferred(t, f)
	root := mustRoot(t, v)
	writeAll(t, createChild(t, v, root, "a", modeRegular|0o644), 0, pattern(1, blockSize))
	f.mu.Lock()
	f.fail = func(kind auOpKind, _ int) error {
		if kind == auSync {
			return errAuInjected
		}
		return nil
	}
	f.mu.Unlock()
	if err := v.syncGuest(); err != nil {
		t.Fatalf("sync: %v", err)
	}
	l.wait(t, "the failure of the host flush", func(_, _ uint64, failures int) bool { return failures > 0 })
	l.mu.Lock()
	failure := l.failures[0]
	l.mu.Unlock()
	if !errors.Is(failure, errAuInjected) {
		t.Errorf("the observer got %v, want the injected failure", failure)
	}

	f.mu.Lock()
	f.fail = nil
	f.mu.Unlock()
	writeAll(t, createChild(t, v, root, "b", modeRegular|0o644), 0, pattern(2, blockSize))
	for range 2 {
		if err := v.syncGuest(); !linuxerr.Equals(linuxerr.EIO, toLinuxErr(err)) {
			t.Errorf("sync after a lost promise = %v, want EIO", err)
		}
	}
	mark := auMark(f)
	if err := v.sync(); !errors.Is(err, errAuInjected) {
		t.Errorf("durable sync after a lost promise = %v, want the failure of the flush", err)
	}
	if err := v.close(); !errors.Is(err, errAuInjected) {
		t.Errorf("unmount after a lost promise = %v, want the failure of the flush", err)
	}
	if n := f.syncsSince(mark); n != 0 {
		t.Errorf("%d host flushes ran after the lost promise", n)
	}
	if _, durable, failures := l.state(); durable != 0 || failures != 1 {
		t.Errorf("after the failure: durable %d with %d failures, want 0 and 1", durable, failures)
	}
}

// TestDeferredSyncReturnsTheErrorOfABarrier checks a barrier of the host that
// fails for a reason other than a missing barrier call. The sync call of the
// guest gets the error and makes no promise, so no output waits for a change
// that has no order on the host. The error does not turn into a host flush.
func TestDeferredSyncReturnsTheErrorOfABarrier(t *testing.T) {
	f := newAuFile(nil)
	v, l := mountDeferred(t, f)
	root := mustRoot(t, v)
	writeAll(t, createChild(t, v, root, "a", modeRegular|0o644), 0, pattern(1, blockSize))
	before, _, _ := l.state()
	mark := auMark(f)
	f.mu.Lock()
	f.fail = func(kind auOpKind, _ int) error {
		if kind == auBarrier {
			return errAuInjected
		}
		return nil
	}
	f.mu.Unlock()
	if err := v.syncGuest(); !errors.Is(err, errAuInjected) && !linuxerr.Equals(linuxerr.EIO, toLinuxErr(err)) {
		t.Fatalf("sync with a failed barrier = %v, want the failure of the barrier", err)
	}
	if promised, _, failures := l.state(); promised != before || failures != 0 {
		t.Errorf("after the failed barrier: promise %d with %d failures, want %d and 0", promised, failures, before)
	}
	if n := f.syncsSince(mark); n != 0 {
		t.Errorf("%d host flushes ran for the failed barrier, want 0", n)
	}

	f.mu.Lock()
	f.fail = nil
	f.mu.Unlock()
	if err := v.syncGuest(); err != nil {
		t.Fatalf("sync after the barrier works again: %v", err)
	}
	promised, _, _ := l.state()
	if promised <= before {
		t.Fatalf("the sync call after the failure made no promise")
	}
	l.waitDurable(t, promised)
}

// TestFailedDurableFlushIsFinal checks a host flush that fails while no
// promise waits. The caller of that flush gets the error, and the observer
// gets no report, because no promise is lost. The failure is final all the
// same: the next sync call of the guest fails and makes no promise.
func TestFailedDurableFlushIsFinal(t *testing.T) {
	f := newAuFile(nil)
	v, l := mountDeferred(t, f)
	n := createChild(t, v, mustRoot(t, v), "a", modeRegular|0o644)
	writeAll(t, n, 0, pattern(1, blockSize))
	armed := true
	f.mu.Lock()
	f.fail = func(kind auOpKind, _ int) error {
		if kind == auSync && armed {
			armed = false
			return errAuInjected
		}
		return nil
	}
	f.mu.Unlock()
	if err := v.sync(); !errors.Is(err, errAuInjected) {
		t.Fatalf("durable sync = %v, want the injected failure", err)
	}
	overwriteFirstBlock(t, v, n, 2)
	if err := v.syncGuest(); !linuxerr.Equals(linuxerr.EIO, toLinuxErr(err)) {
		t.Errorf("sync after a failed flush = %v, want EIO", err)
	}
	if promised, durable, failures := l.state(); promised != 0 || durable != 0 || failures != 0 {
		t.Errorf("promised %d, durable %d, %d failures, want no event", promised, durable, failures)
	}
}

// TestFlushThatEndsAfterAFailureReportsIt checks a durable flush that runs
// while another flush fails. A checkpoint is such a caller. Its own host call
// has success, but it must not take the volume for durable and mark the image
// as clean.
func TestFlushThatEndsAfterAFailureReportsIt(t *testing.T) {
	holdFlusher(t)
	f := newAuFile(nil)
	v, l := mountDeferred(t, f)
	writeAll(t, createChild(t, v, mustRoot(t, v), "a", modeRegular|0o644), 0, pattern(1, blockSize))
	if err := v.syncGuest(); err != nil {
		t.Fatalf("sync: %v", err)
	}
	armed := true
	f.mu.Lock()
	f.fail = func(kind auOpKind, _ int) error {
		if kind == auSync && armed {
			armed = false
			// Another flush fails while this host call runs.
			v.dur.afterFlush(1, errAuInjected)
		}
		return nil
	}
	f.mu.Unlock()
	if _, err := v.checkpointForSave(); !errors.Is(err, errAuInjected) {
		t.Errorf("checkpoint = %v, want the failure of the other flush", err)
	}
	state := make([]byte, 2)
	f.snapshot().readAt(state, superOffset+sbState)
	if binary.LittleEndian.Uint16(state)&stateValid != 0 {
		t.Errorf("the checkpoint marked the image as clean after a lost promise")
	}
	if _, durable, failures := l.state(); durable != 0 || failures != 1 {
		t.Errorf("durable %d with %d failures, want 0 and 1", durable, failures)
	}
}

// TestPromiseAfterAFailureReportsIt checks the order in which a flush fails
// first and a sync call makes its promise afterwards. The flush found no
// promise, so it made no report. The promise must make it.
func TestPromiseAfterAFailureReportsIt(t *testing.T) {
	holdFlusher(t)
	f := newAuFile(nil)
	v, l := mountDeferred(t, f)
	v.dur.afterFlush(0, errAuInjected)
	if _, _, failures := l.state(); failures != 0 {
		t.Fatalf("%d failures while no promise waits, want 0", failures)
	}
	v.flushMu.Lock()
	v.promiseLocked()
	v.flushMu.Unlock()
	if promised, durable, failures := l.state(); promised != 1 || durable != 0 || failures != 1 {
		t.Errorf("promised %d, durable %d, %d failures, want 1, 0, and 1", promised, durable, failures)
	}
	// A second report never follows.
	v.dur.afterFlush(1, errAuInjected)
	if _, _, failures := l.state(); failures != 1 {
		t.Errorf("%d failures, want 1", failures)
	}
}

// TestSyncAfterTheUnmountOfADeferredVolumeFails checks a sync call that
// arrives after the unmount stopped the flusher. A promise there would never
// become durable, so the call fails.
func TestSyncAfterTheUnmountOfADeferredVolumeFails(t *testing.T) {
	f := newAuFile(nil)
	v, l := mountDeferred(t, f)
	if err := v.close(); err != nil {
		t.Fatalf("close: %v", err)
	}
	// Without the test of the closed state, this flag makes a promise.
	v.hf.(*trackedFile).dataDirty.Store(true)
	if err := v.syncGuest(); !errors.Is(err, errVolumeClosed) {
		t.Errorf("sync after the unmount = %v, want the closed error", err)
	}
	if promised, _, _ := l.state(); promised != 0 {
		t.Errorf("the closed volume made %d promises", promised)
	}
}

// TestDeferredVolumePunchesFreedBlocksAfterTheFlush checks the hole punch of
// freed blocks. A punch has no order against a barrier. A punch before the
// host flush could remove the data of a file whose unlink a power failure
// removes, so the punch waits until the promise of the unlink is durable.
func TestDeferredVolumePunchesFreedBlocksAfterTheFlush(t *testing.T) {
	f := newHeldSyncFile()
	v, l := mountDeferred(t, f)
	root := mustRoot(t, v)
	n := createChild(t, v, root, "big", modeRegular|0o644)
	writeAll(t, n, 0, pattern(3, 64*blockSize))
	if err := v.sync(); err != nil {
		t.Fatalf("sync of the new file: %v", err)
	}
	mark := auMark(f.auFile)
	punches := func() int { return f.callsSince(mark, auPunch) }

	f.armed.Store(true)
	unlink(t, v, root, "big", n)
	if err := v.syncGuest(); err != nil {
		t.Fatalf("sync of the unlink: %v", err)
	}
	waitEntered(t, f.entered)
	if got := punches(); got != 0 {
		t.Errorf("%d hole punches ran before the host flush of the unlink", got)
	}
	close(f.release)
	l.waitDurable(t, 1)
	deadline := time.Now().Add(30 * time.Second)
	for punches() == 0 {
		if time.Now().After(deadline) {
			t.Fatalf("no hole punch ran after the host flush of the unlink")
		}
		time.Sleep(time.Millisecond)
	}
}

// noBarrierFile is a host file without a barrier call.
type noBarrierFile struct{ hostFile }

// TestDeferredOptionKeepsTheFlushOnAHostWithoutABarrier checks a host that
// cannot order writes without a flush. The volume then keeps the host flush
// inside each sync call, and the observer gets no event.
func TestDeferredOptionKeepsTheFlushOnAHostWithoutABarrier(t *testing.T) {
	f := newAuFile(nil)
	l := newDurabilityLog()
	v, err := mountHostFile(noBarrierFile{f}, VolumeOptions{Durability: l})
	if err != nil {
		t.Fatalf("mount: %v", err)
	}
	if v.dur != nil {
		t.Fatalf("the volume defers the host flush on a host without a barrier")
	}
	writeAll(t, createChild(t, v, mustRoot(t, v), "a", modeRegular|0o644), 0, pattern(1, blockSize))
	mark := auMark(f)
	if err := v.syncGuest(); err != nil {
		t.Fatalf("sync: %v", err)
	}
	if n := f.syncsSince(mark); n == 0 {
		t.Errorf("the sync call returned without a host flush")
	}
	if promised, durable, failures := l.state(); promised != 0 || durable != 0 || failures != 0 {
		t.Errorf("the observer got events: promised %d, durable %d, %d failures", promised, durable, failures)
	}
}

// TestCloseMakesThePromisesDurable checks the unmount of a deferred volume
// while a promise waits. The unmount flushes the host file, and the observer
// gets the durable epoch.
func TestCloseMakesThePromisesDurable(t *testing.T) {
	holdFlusher(t)
	f := newAuFile(nil)
	v, l := mountDeferred(t, f)
	writeAll(t, createChild(t, v, mustRoot(t, v), "a", modeRegular|0o644), 0, pattern(1, blockSize))
	if err := v.syncGuest(); err != nil {
		t.Fatalf("sync: %v", err)
	}
	if promised, durable, _ := l.state(); promised != 1 || durable != 0 {
		t.Fatalf("before the unmount: promised %d, durable %d, want 1 and 0", promised, durable)
	}
	if err := v.close(); err != nil {
		t.Fatalf("close: %v", err)
	}
	if _, durable, _ := l.state(); durable != 1 {
		t.Errorf("after the unmount: durable %d, want 1", durable)
	}
}

// TestFsyncOnADeferredVolumeReturnsBeforeTheHostFlush checks that the fsync
// of a guest file takes the deferred path through the VFS layer.
func TestFsyncOnADeferredVolumeReturnsBeforeTheHostFlush(t *testing.T) {
	auNoFlusher(t)
	holdFlusher(t)
	f := newAuFile(nil)
	v, l := mountDeferred(t, f)
	e := mountVolume(t, &Volume{v: v}, "deferred.ext4", vfs.MountOptions{})
	fd := e.mustOpen("file", linux.O_CREAT|linux.O_WRONLY)
	defer fd.DecRef(e.ctx)
	e.write(fd, pattern(9, 5000))
	mark := auMark(f)
	if err := fd.Sync(e.ctx); err != nil {
		t.Fatalf("fsync: %v", err)
	}
	if promised, durable, _ := l.state(); promised != 1 || durable != 0 {
		t.Errorf("after fsync: promised %d, durable %d, want 1 and 0", promised, durable)
	}
	if n := f.syncsSince(mark); n != 0 {
		t.Errorf("fsync flushed the host file %d times, want 0", n)
	}
}

// auDeferredDrv returns a mounted volume that defers the host flush. The
// flusher is off, so the crash window holds barriers and no host flush before
// the unmount. That is the longest span that a power failure can remove.
func auDeferredDrv(t *testing.T) *auDrv {
	t.Helper()
	auNoFlusher(t)
	holdFlusher(t)
	f := newAuFile(nil)
	v, _ := mountDeferred(t, f)
	v.now = fakeClock()
	e := mountVolume(t, &Volume{v: v}, "audit.ext4", vfs.MountOptions{})
	d := &auDrv{t: t, e: e, f: f, m: newAuModel()}
	d.settle = func() { d.must("durable sync", v.sync()) }
	return d
}

// TestAuditCrashProcessDeferred crashes a deferred volume after every call
// that reaches the host file.
func TestAuditCrashProcessDeferred(t *testing.T) {
	auCrashProcess(t, auDeferredDrv, false)
}

// TestAuditCrashPowerLossDeferred cuts the power of a deferred volume inside
// every span between two barriers. Every image must mount, pass the oracle,
// keep the files that were durable before the window, and show no byte of
// another file.
func TestAuditCrashPowerLossDeferred(t *testing.T) {
	auCrashPowerLoss(t, auDeferredDrv, false)
}
