// Package linux is a fixture for the io_uring opcode files that the
// checkquiesce analyzer checks.
package linux

import "time"

type queue struct{}

func (*queue) EventRegister() {}

func issueOp(q *queue) {
	go issueOp(q)                          // want `go statement outside a \+checkquiesce:wrapper function`
	q.EventRegister()                      // want `reference to EventRegister`
	time.AfterFunc(time.Second, func() {}) // want `reference to time.AfterFunc`
}

// opWrapper cannot be a wrapper outside the engine package.
//
// +checkquiesce:wrapper
func opWrapper() { // want `\+checkquiesce:wrapper on opWrapper is not allowlisted`
	go opWrapper() // want `go statement outside a \+checkquiesce:wrapper function`
}
