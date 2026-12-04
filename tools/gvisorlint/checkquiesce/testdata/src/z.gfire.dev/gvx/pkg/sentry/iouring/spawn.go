package iouring

type goroutineTracker struct{}

// spawn is the sanctioned goroutine helper.
//
// +checkquiesce:wrapper
func (gt *goroutineTracker) spawn(fn func()) {
	go fn()
}
