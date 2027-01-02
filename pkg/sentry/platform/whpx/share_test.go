// Copyright 2027 The gVisor Authors.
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

package whpx

import (
	"errors"
	"math/rand/v2"
	"runtime"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"z.gfire.dev/gvx/pkg/sentry/platform"
)

// sharePlatform returns a platform with n processors. The busy threads can use limit of them.
func sharePlatform(t *testing.T, n, limit int) (*Platform, *fakeBackend) {
	t.Helper()
	fb := newFakeBackend()
	p := newTestPlatform(t, fb, Options{processors: n})
	p.busyLimit = limit
	return p, fb
}

func busyContext(p *Platform) *Context {
	c := newContext(p)
	c.use.Store(useBusy)
	return c
}

type acquired struct {
	v   *vcpu
	err error
}

// take acquires a processor for c in another goroutine.
func take(p *Platform, c *Context) <-chan acquired {
	ch := make(chan acquired, 1)
	go func() {
		v, err := p.acquire(c)
		if v != nil {
			c.vp.Store(v)
		}
		ch <- acquired{v, err}
	}()
	return ch
}

// give returns the processor of c.
func give(p *Platform, c *Context) { p.release(c.vp.Swap(nil)) }

func taken(t *testing.T, name string, ch <-chan acquired) *vcpu {
	t.Helper()
	select {
	case r := <-ch:
		if r.err != nil {
			t.Fatalf("%s: %v", name, r.err)
		}
		return r.v
	case <-time.After(10 * time.Second):
		t.Fatalf("%s waits", name)
		return nil
	}
}

// keepFP lets v hold the floating-point state of c, as after a Switch.
func keepFP(p *Platform, v *vcpu, c *Context) {
	p.mu.Lock()
	defer p.mu.Unlock()
	c.fpMu.Lock()
	defer c.fpMu.Unlock()
	c.fpVP.Store(v)
	c.fpWhere.Store(uint32(fpOnVP))
	v.fpOwner = c
}

func TestDefaultVPs(t *testing.T) {
	for cpus, want := range map[int]int{0: 4, 1: 4, 4: 16, 16: maxVPs, 128: maxVPs} {
		if got := defaultVPs(cpus); got != want {
			t.Errorf("a host with %d processors gets a partition with %d, want %d", cpus, got, want)
		}
	}
}

func TestBusyShare(t *testing.T) {
	for _, tt := range []struct{ cpus, processors, want int }{{0, 4, 1}, {4, 16, 4}, {16, maxVPs, 16}, {128, maxVPs, maxVPs}} {
		if got := busyShare(tt.cpus, tt.processors); got != tt.want {
			t.Errorf("the busy threads of a host with %d processors can use %d of %d virtual processors, want %d", tt.cpus, got, tt.processors, tt.want)
		}
	}
}

// fullBackend belongs to a host without memory for one more processor.
type fullBackend struct{ *fakeBackend }

func (fullBackend) createVP(uint32) error { return errors.New("no memory for a processor") }

// When the host creates no more processors, each thread waits for an existing one.
func TestThreadsWaitWhenTheHostCreatesNoProcessor(t *testing.T) {
	p, fb := sharePlatform(t, 4, 2)
	a, b, c := newContext(p), newContext(p), newContext(p)
	v := taken(t, "a", take(p, a))
	p.be = fullBackend{fb}
	first := take(p, b)
	waitForWaiters(t, p, 1)
	second := take(p, c)
	waitForWaiters(t, p, 2)
	give(p, a)
	if got := taken(t, "b", first); got != v {
		t.Errorf("b got processor %d, want %d", got.index, v.index)
	}
	give(p, b)
	taken(t, "c", second)
	// The host has memory again.
	p.be = fb
	if got := taken(t, "b again", take(p, b)); got == v {
		t.Errorf("two threads have processor %d", v.index)
	}
	give(p, b)
	give(p, c)
}

// Busy threads wait for each other, and a thread that wakes up gets a processor at once.
func TestBusyThreadsWaitForTheirShare(t *testing.T) {
	p, _ := sharePlatform(t, 4, 2)
	a, b, c, d := busyContext(p), busyContext(p), busyContext(p), newContext(p)
	taken(t, "the first busy thread", take(p, a))
	taken(t, "the second busy thread", take(p, b))
	third := take(p, c)
	waitForWaiters(t, p, 1)
	taken(t, "a thread that wakes up", take(p, d))
	give(p, d)
	waitForWaiters(t, p, 1)
	v := a.vp.Load()
	give(p, a)
	if got := taken(t, "the third busy thread", third); got != v {
		t.Errorf("the waiter got processor %d, want the released processor %d", got.index, v.index)
	}
	if !v.byBusy || p.busyRunning != 2 {
		t.Errorf("after the change, the processor is busy: %v, and %d busy threads run", v.byBusy, p.busyRunning)
	}
	give(p, b)
	give(p, c)
	if p.busyRunning != 0 || p.waiters != 0 {
		t.Errorf("%d busy threads run and %d threads wait at the end", p.busyRunning, p.waiters)
	}
}

// The floating-point state of a thread stays in a processor. This processor can stay idle while the thread waits only for
// its share. Then the thread must get this one.
func TestBusyThreadReturnsToItsFloatingPointState(t *testing.T) {
	p, _ := sharePlatform(t, 3, 1)
	a, b := newContext(p), newContext(p)
	va := taken(t, "a", take(p, a))
	vb := taken(t, "b", take(p, b))
	keepFP(p, va, a)
	give(p, a)
	b.use.Store(useBusy)
	p.mu.Lock()
	p.markBusyLocked(vb)
	p.mu.Unlock()
	a.use.Store(useBusy)
	waits := take(p, a)
	waitForWaiters(t, p, 1)
	give(p, b)
	if got := taken(t, "a", waits); got != va {
		t.Errorf("the thread got processor %d, and processor %d has its floating-point state", got.index, va.index)
	}
	if !va.busy || vb.busy {
		t.Errorf("processor %d is busy: %v, and processor %d is busy: %v", va.index, va.busy, vb.index, vb.busy)
	}
	give(p, a)
}

// More threads than processors wait all the time. The busy threads get their turn, each queue keeps its order, and a busy
// thread does not pass an older one.
func TestTheQueuesTakeTurns(t *testing.T) {
	p, _ := sharePlatform(t, 1, 1)
	names, gets := map[*Context]string{}, map[*Context]<-chan acquired{}
	wait := func(name string, c *Context) {
		p.mu.Lock()
		n := p.waiters
		p.mu.Unlock()
		names[c], gets[c] = name, take(p, c)
		waitForWaiters(t, p, n+1)
	}
	holder := busyContext(p)
	taken(t, "the first thread", take(p, holder))
	wait("busy 1", busyContext(p))
	wait("1", newContext(p))
	wait("2", newContext(p))
	wait("3", newContext(p))
	var order []string
	for {
		give(p, holder)
		p.mu.Lock()
		holder = p.vps[0].holder
		p.mu.Unlock()
		if holder == nil {
			break
		}
		taken(t, names[holder], gets[holder])
		order = append(order, names[holder])
		if len(order) == 1 {
			wait("busy 2", busyContext(p))
		}
	}
	if want := []string{"1", "busy 1", "2", "busy 2", "3"}; !slices.Equal(order, want) {
		t.Errorf("the threads ran in the order %v, want %v", order, want)
	}
}

// Close ends the wait of a busy thread for its share.
func TestCloseWakesABusyWaiter(t *testing.T) {
	p, _ := sharePlatform(t, 2, 1)
	a, b := busyContext(p), busyContext(p)
	taken(t, "a", take(p, a))
	waits := take(p, b)
	waitForWaiters(t, p, 1)
	closed := make(chan error, 1)
	go func() { closed <- p.Close() }()
	select {
	case r := <-waits:
		if !errors.Is(r.err, errClosed) {
			t.Errorf("the waiter got %v, %v", r.v, r.err)
		}
	case <-time.After(10 * time.Second):
		t.Error("the busy thread waits after Close")
	}
	give(p, a)
	if err := <-closed; err != nil {
		t.Error(err)
	}
}

// Threads that became busy on their processors use more than the share. A clock tick stops them without a waiter.
func TestPreemptStopsABusyThreadAboveTheShare(t *testing.T) {
	p, fb := sharePlatform(t, 2, 1)
	a, b := busyContext(p), newContext(p)
	taken(t, "a", take(p, a))
	v := taken(t, "b", take(p, b))
	b.interrupt.Enable()
	defer b.interrupt.Disable()
	v.enter()
	b.Preempt()
	var used time.Duration
	fb.onRuntime = func(uint32) (time.Duration, error) { used += busyTime; return used, nil }
	b.Preempt()
	fb.mu.Lock()
	n := fb.vps[v.index].cancels
	fb.mu.Unlock()
	if n != 1 {
		t.Errorf("the processor got %d cancels, and %d busy threads run", n, p.busyRunning)
	}
	v.leave()
	give(p, a)
	give(p, b)
}

// A clock tick does not move a waiting thread to the end of the queue.
func TestPreemptKeepsThePlaceInTheQueue(t *testing.T) {
	fb := newFakeBackend()
	p := newTestPlatform(t, fb, Options{processors: 1})
	a, b, c := newContext(p), newContext(p), newContext(p)
	taken(t, "a", take(p, a))
	b.interrupt.Enable()
	defer b.interrupt.Disable()
	first := take(p, b)
	waitForWaiters(t, p, 1)
	second := take(p, c)
	waitForWaiters(t, p, 2)
	for range 3 {
		b.Preempt()
	}
	give(p, a)
	taken(t, "the first waiter", first)
	give(p, b)
	taken(t, "the second waiter", second)
	give(p, c)
}

// A clock tick stops a busy thread only for another thread.
func TestPreemptStopsABusyThreadForAWaiter(t *testing.T) {
	p, fb := sharePlatform(t, 2, 1)
	a, b := busyContext(p), busyContext(p)
	v := taken(t, "a", take(p, a))
	a.interrupt.Enable()
	defer a.interrupt.Disable()
	v.enter()
	cancels := func() int {
		fb.mu.Lock()
		defer fb.mu.Unlock()
		return fb.vps[v.index].cancels
	}
	for range 5 {
		a.Preempt()
	}
	if n := cancels(); n != 0 || !v.byBusy || p.busyRunning != 1 {
		t.Errorf("without a waiter: %d cancels, busy %v, %d busy threads run", n, v.byBusy, p.busyRunning)
	}
	waits := take(p, b)
	waitForWaiters(t, p, 1)
	a.Preempt()
	if n := cancels(); n != 1 {
		t.Errorf("with a waiter: %d cancels", n)
	}
	v.leave()
	give(p, a)
	taken(t, "b", waits)
	give(p, b)
}

// A thread is busy after it used 10 ms in the guest. The time counts only while the host runs the thread.
func TestLongUseMakesAThreadBusy(t *testing.T) {
	for _, tt := range []struct {
		name    string
		step    time.Duration
		unknown int // the number of first questions without an answer
		want    bool
	}{
		{name: "the host runs the thread", step: 10 * time.Millisecond, want: true},
		{name: "the host runs the thread for a part of the time", step: 4 * time.Millisecond, want: true},
		{name: "the host runs other programs", step: 2 * time.Millisecond},
		{name: "the host does not know the time", step: 10 * time.Millisecond, unknown: 100},
		{name: "the host does not know the time at the start", step: 10 * time.Millisecond, unknown: 1},
	} {
		t.Run(tt.name, func(t *testing.T) {
			p, fb := sharePlatform(t, 1, 1)
			var used time.Duration
			fb.onRuntime = func(uint32) (time.Duration, error) {
				used += tt.step
				if tt.unknown--; tt.unknown >= 0 {
					return 0, errors.New("no counter")
				}
				return used, nil
			}
			c := newContext(p)
			v := taken(t, "the thread", take(p, c))
			for range 4 {
				c.Preempt()
			}
			if c.busy() != tt.want || v.byBusy != tt.want {
				t.Errorf("after 4 clock ticks the thread is busy: %v, and its processor is busy: %v, want %v", c.busy(), v.byBusy, tt.want)
			}
			give(p, c)
			if p.busyRunning != 0 {
				t.Errorf("%d busy threads run at the end", p.busyRunning)
			}
		})
	}
}

// More threads than processors start together, so each clock tick stops them. The time of the short runs counts together,
// and the time of other threads on the same processor does not count.
func TestTimeCountsAcrossProcessors(t *testing.T) {
	p, fb := sharePlatform(t, 2, 1)
	var used [2]time.Duration
	fb.onRuntime = func(index uint32) (time.Duration, error) { return used[index], nil }
	a, b, other := newContext(p), newContext(p), newContext(p)
	run := func(c *Context, d time.Duration) {
		v := taken(t, "the thread", take(p, c))
		c.Preempt()
		used[v.index] += d
		give(p, c)
	}
	run(a, 3*time.Millisecond)
	run(b, time.Second)
	hold := taken(t, "the other thread", take(p, other))
	used[hold.index] += time.Second
	run(a, 4*time.Millisecond)
	give(p, other)
	run(a, 2*time.Millisecond)
	if a.busy() || b.busy() {
		t.Errorf("after 9 ms the first thread is busy: %v, and the thread without a second clock tick is busy: %v", a.busy(), b.busy())
	}
	run(a, time.Millisecond)
	run(a, 0)
	if !a.busy() {
		t.Error("the thread is not busy after 10 ms")
	}

	// A system call ends the count.
	c := newContext(p)
	run(c, 9*time.Millisecond)
	c.use.Store(useUnknown)
	run(c, 3*time.Millisecond)
	run(c, 0)
	if c.busy() {
		t.Error("the time before a system call counts")
	}
}

// A thread stays busy after an interrupt. It is not busy after a system call.
func TestReturnEndsABusyTime(t *testing.T) {
	e := newRootEnv(t)
	e.block = true
	e.c.use.Store(useBusy)
	done := make(chan error)
	go func() {
		_, _, err := e.c.Switch(nil, &fakeMM{as: e.as}, e.ac, -1)
		done <- err
	}()
	e.fb.waitRunning(0)
	e.stopInReload()
	e.c.Interrupt()
	if err := <-done; !errors.Is(err, platform.ErrContextInterrupt) || !e.c.busy() {
		t.Errorf("after an interrupt: Switch returned %v, and the thread is busy: %v", err, e.c.busy())
	}
	for _, use := range []int32{useBusy, useCounted} {
		e.c.use.Store(use)
		e.mustEnter(e.as)
		if got := e.c.use.Load(); got != useUnknown {
			t.Errorf("a system call changed the use from %d to %d", use, got)
		}
	}
}

// A clock tick stops each thread while a thread waits for a processor.
func TestPreemptStopsAThreadForAWaiter(t *testing.T) {
	p, fb := sharePlatform(t, 1, 1)
	a, b := newContext(p), newContext(p)
	v := taken(t, "a", take(p, a))
	a.interrupt.Enable()
	defer a.interrupt.Disable()
	v.enter()
	waits := take(p, b)
	waitForWaiters(t, p, 1)
	a.Preempt()
	fb.mu.Lock()
	n := fb.vps[v.index].cancels
	fb.mu.Unlock()
	if n != 1 {
		t.Errorf("the processor got %d cancels", n)
	}
	v.leave()
	give(p, a)
	taken(t, "b", waits)
	give(p, b)
}

// A waiter that became busy does not create the processor that it was woken for. The next waiter creates it.
func TestBusyWaiterPassesTheCreationOn(t *testing.T) {
	p, fb := sharePlatform(t, 3, 1)
	holder, a, b, c := newContext(p), busyContext(p), newContext(p), newContext(p)
	taken(t, "the holder", take(p, holder))
	creates, finish := make(chan struct{}, 3), make(chan struct{})
	fb.mu.Lock()
	fb.onCreateVP = func(uint32) { creates <- struct{}{}; <-finish }
	fb.mu.Unlock()
	first := take(p, a)
	<-creates
	second := take(p, b)
	waitForWaiters(t, p, 1)
	third := take(p, c)
	waitForWaiters(t, p, 2)
	b.use.Store(useBusy)
	close(finish)
	taken(t, "a", first)
	taken(t, "c", third)
	give(p, a)
	taken(t, "b", second)
	for _, x := range []*Context{b, c, holder} {
		give(p, x)
	}
}

// stressRun uses a processor for c with random clock ticks, and finds the floating-point state of c in it. It reports
// whether the thread was busy.
func stressRun(t *testing.T, p *Platform, c *Context) (busy bool) {
	v, err := p.acquire(c)
	if err != nil {
		if !errors.Is(err, platform.ErrContextInterrupt) {
			t.Error(err)
		}
		return false
	}
	c.vp.Store(v)
	defer give(p, c)
	// Another thread can still save the state at this time. Switch waits for it in the same way.
	c.fpMu.Lock()
	if at := c.fpVP.Load(); fpWhere(c.fpWhere.Load()) == fpOnVP && at != v {
		t.Errorf("the thread got processor %d, and its state is in processor %d", v.index, at.index)
	}
	c.fpMu.Unlock()
	keepFP(p, v, c)
	v.enter()
	for range rand.IntN(4) {
		c.Preempt()
	}
	runtime.Gosched()
	v.leave()
	busy = c.busy()
	if rand.IntN(8) == 0 {
		c.use.Store(useUnknown)
	}
	return busy
}

// Many threads with random ticks, returns, and interrupts always continue, and each one finds its floating-point state.
func TestShareStress(t *testing.T) {
	p, fb := sharePlatform(t, 6, 2)
	var used, busyRuns atomic.Int64
	fb.onRuntime = func(uint32) (time.Duration, error) { return time.Duration(used.Add(int64(busyTime))), nil }
	const threads, rounds = 24, 400
	contexts := make([]*Context, threads)
	for i := range contexts {
		contexts[i] = newContext(p)
	}
	var work, ticker sync.WaitGroup
	done := make(chan struct{})
	ticker.Go(func() {
		for {
			select {
			case <-done:
				return
			default:
				contexts[rand.IntN(threads)].Preempt()
				runtime.Gosched()
			}
		}
	})
	for _, c := range contexts {
		work.Go(func() {
			for range rounds {
				c.kicked.Store(false)
				if !c.interrupt.Enable() {
					continue
				}
				if stressRun(t, p, c) {
					busyRuns.Add(1)
				}
				c.interrupt.Disable()
			}
		})
	}
	work.Wait()
	close(done)
	ticker.Wait()
	if busyRuns.Load() == 0 {
		t.Error("no thread was busy")
	}
	if p.busyRunning != 0 || p.waiters != 0 || p.queue.head != nil || p.busyQueue.head != nil {
		t.Errorf("%d busy threads run and %d threads wait at the end", p.busyRunning, p.waiters)
	}
}
