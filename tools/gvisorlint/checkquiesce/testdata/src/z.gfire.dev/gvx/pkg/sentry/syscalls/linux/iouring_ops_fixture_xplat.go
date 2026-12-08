// Package linux is a fixture for the io_uring opcode files that the
// checkquiesce analyzer checks.
package linux

import (
	"time"

	"z.gfire.dev/gvx/pkg/sentry/ktime"
)

type queue struct{}

func (*queue) EventRegister() {}

func issueOp(q *queue) {
	go issueOp(q)                          // want `go statement outside a \+checkquiesce:wrapper function`
	q.EventRegister()                      // want `reference to EventRegister`
	time.AfterFunc(time.Second, func() {}) // want `reference to time.AfterFunc`
	var c ktime.Clock
	_ = c.NewTimer(nil)                                       // want `reference to ktime.Clock.NewTimer`
	_ = ktime.NewSyntheticTimer(&ktime.SyntheticClock{}, nil) // want `reference to ktime.NewSyntheticTimer`
}

// opWrapper cannot be a wrapper outside the engine package.
//
// +checkquiesce:wrapper
func opWrapper() { // want `\+checkquiesce:wrapper on opWrapper is not allowlisted`
	go opWrapper() // want `go statement outside a \+checkquiesce:wrapper function`
}
