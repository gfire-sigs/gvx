// Package iouring is a fixture for the checkquiesce analyzer.
package iouring

import (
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

// spawn is the sanctioned goroutine helper.
//
// +checkquiesce:wrapper
func spawn(fn func()) {
	go fn()
}

// register is a sanctioned registration wrapper.
//
// +checkquiesce:wrapper
func register(q *queue, w waitable, t *task, e *entry) {
	q.EventRegister(e)
	q.EventRegisterChildren(e)
	_ = w.EventRegister(e)
	t.RegisterWork(nil)
	_ = ktime.NewSampledTimer(listener{})
}

func bareGo() {
	go func() {}() // want `go statement outside a \+checkquiesce:wrapper function`
	spawn(func() {})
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
	q.EventRegister(e)                    // want `direct call of EventRegister`
	q.EventRegisterChildren(e)            // want `direct call of EventRegisterChildren`
	_ = w.EventRegister(e)                // want `direct call of EventRegister`
	t.RegisterWork(nil)                   // want `direct call of RegisterWork`
	_ = ktime.NewSampledTimer(listener{}) // want `direct call of ktime.NewSampledTimer`
	time.AfterFunc(time.Second, bareGo)   // want `direct call of time.AfterFunc`
	register(q, w, t, e)
}

// A directive that is not on its own line does not mark a wrapper.
// See +checkquiesce:wrapper for the rule.
func notWrapper() {
	go bareGo() // want `go statement outside a \+checkquiesce:wrapper function`
}

// EventRegister declares, but does not call, a registration method.
func (*task) EventRegister(*entry) error { return nil }

func harmless() {
	timer := time.NewTimer(time.Second)
	timer.Stop()
}
