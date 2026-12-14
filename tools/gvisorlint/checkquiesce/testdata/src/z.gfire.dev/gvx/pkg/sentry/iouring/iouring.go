// Package iouring is a fixture for the checkquiesce analyzer.
package iouring

import (
	"context"
	"runtime"
	"time"

	"z.gfire.dev/gvx/pkg/sentry/ktime"
)

type entry struct{}

type queue struct{}

func (*queue) EventRegister(*entry)         {}
func (*queue) EventRegisterChildren(*entry) {}

type waitable interface{ EventRegister(*entry) error }

type task struct{}

func (*task) RegisterWork(any) {}

type listener struct{}

func (listener) NotifyTimer(uint64) {}

func bareGo() {
	go func() {}() // want `go statement outside a \+checkquiesce:wrapper function`
	var gt goroutineTracker
	gt.spawn(func() {})       // want `reference to goroutineTracker.spawn outside its owner files`
	gt.spawnWorker(func() {}) // want `reference to goroutineTracker.spawnWorker outside its owner files`
	var reg *Registry
	reg.spawn(func() {})   // want `reference to Registry.spawn outside its owner files`
	spawnValue := gt.spawn // want `reference to goroutineTracker.spawn outside its owner files`
	_ = spawnValue
}

// otherSpawn is a spawn method of a type that starts no engine goroutine.
type otherSpawn struct{}

func (otherSpawn) spawn(func()) {}

func harmlessSpawn() {
	otherSpawn{}.spawn(nil)
}

// A blocker in a body is a mint; only Shutdown in save.go may mint one.
func mintsBlocker() {
	var b blocker // want `blocker named outside Shutdown`
	waitIdle(b)
	waitIdle(blocker{}) // want `blocker named outside Shutdown`
	passesBlocker(b)
}

// passesBlocker names blocker only in its parameter lists.
func passesBlocker(b blocker) func(blocker) {
	waitIdle(b)
	return func(blocker) {}
}

// A blocker in a result list mints one, even as a bare named result.
func mintsByResult() (b blocker) { // want `blocker named outside Shutdown`
	return
}

func mintsByLiteralResult() {
	waitIdle(func() (b blocker) { return }()) // want `blocker named outside Shutdown`
}

func acceptsMinter(mint func() blocker) { // want `blocker named outside Shutdown`
	waitIdle(mint())
}

func mintsViaGeneric[T any](f func(T)) {
	var zero T
	f(zero)
}

func genericBlockerBypass() {
	mintsViaGeneric(waitIdle) // want `blocker-taking function waitIdle escaped as a value outside Shutdown`
}

func funcLitBlockerBypass() {
	_ = func(b blocker) { // want `blocker named outside Shutdown`
		waitIdle(b)
	}
}

func stdlibCallbackBypasses(ctx context.Context, p *int) {
	context.AfterFunc(ctx, bareGo)         // want `reference to context.AfterFunc`
	runtime.SetFinalizer(p, func(*int) {}) // want `reference to runtime.SetFinalizer`
}

func nestedGo() {
	f := func() {
		go bareGo() // want `go statement outside a \+checkquiesce:wrapper function`
	}
	f()
}

var initGo = func() {
	go bareGo() // want `go statement outside a \+checkquiesce:wrapper function`
}

func directRegistrations(q *queue, w waitable, t *task, e *entry) {
	q.EventRegister(e)                    // want `reference to EventRegister`
	q.EventRegisterChildren(e)            // want `reference to EventRegisterChildren`
	_ = w.EventRegister(e)                // want `reference to EventRegister`
	t.RegisterWork(nil)                   // want `reference to RegisterWork`
	_ = ktime.NewSampledTimer(listener{}) // want `reference to ktime.NewSampledTimer`
	time.AfterFunc(time.Second, bareGo)   // want `reference to time.AfterFunc`
	var k kernel
	_ = k.RealtimeClock().NewTimer(listener{})  // want `reference to ktime.Clock.NewTimer`
	_ = k.MonotonicClock().NewTimer(listener{}) // want `reference to ktime.Clock.NewTimer`
	sc := &ktime.SyntheticClock{}
	_ = sc.NewTimer(listener{})                 // want `reference to ktime.Clock.NewTimer`
	_ = ktime.NewSyntheticTimer(sc, listener{}) // want `reference to ktime.NewSyntheticTimer`
	registerTransientQueueWaiter(q, e)
	registerTaskWork(t)
	newGatedTimer()
}

// Saved method values, method expressions, and function values escape call
// matching, so every reference is checked.
func savedValues(q *queue, t *task, e *entry) {
	reg := q.EventRegister // want `reference to EventRegister`
	reg(e)
	expr := (*queue).EventRegisterChildren // want `reference to EventRegisterChildren`
	expr(q, e)
	work := t.RegisterWork // want `reference to RegisterWork`
	work(nil)
	after := time.AfterFunc // want `reference to time.AfterFunc`
	_ = after
	timer := ktime.NewSampledTimer // want `reference to ktime.NewSampledTimer`
	_ = timer
	var c ktime.Clock
	newTimer := c.NewTimer // want `reference to ktime.Clock.NewTimer`
	_ = newTimer
	clockExpr := ktime.Clock.NewTimer // want `reference to ktime.Clock.NewTimer`
	_ = clockExpr
}

// kernel stubs the kernel clock accessors.
type kernel struct{}

func (kernel) RealtimeClock() ktime.Clock  { return &ktime.SyntheticClock{} }
func (kernel) MonotonicClock() ktime.Clock { return &ktime.SyntheticClock{} }

// stopwatch has a NewTimer method that returns no ktime.Timer.
type stopwatch struct{}

func (stopwatch) NewTimer() *time.Timer { return time.NewTimer(time.Second) }

// A directive that is not on its own line does not mark a wrapper.
// See +checkquiesce:wrapper for the rule.
func notWrapper() {
	go bareGo() // want `go statement outside a \+checkquiesce:wrapper function`
}

// sneaky carries the directive but is not in the allowlist, so the directive
// is reported and its body is still checked.
//
// +checkquiesce:wrapper
func sneaky(q *queue, e *entry) { // want `\+checkquiesce:wrapper on sneaky is not allowlisted`
	go bareGo()        // want `go statement outside a \+checkquiesce:wrapper function`
	q.EventRegister(e) // want `reference to EventRegister`
}

// registerGatedChildWaiter has an allowlisted name in the wrong file.
//
// +checkquiesce:wrapper
func registerGatedChildWaiter(q *queue, e *entry) { // want `\+checkquiesce:wrapper on registerGatedChildWaiter is not allowlisted`
	q.EventRegisterChildren(e) // want `reference to EventRegisterChildren`
}

// EventRegister declares, but does not reference, a registration method.
func (*task) EventRegister(*entry) error { return nil }

func harmless() {
	timer := time.NewTimer(time.Second)
	timer.Stop()
	stopwatch{}.NewTimer().Stop()
}
