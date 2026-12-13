// Package iouring holds the sanctioned spawn helper for the checkquiesce
// analyzer, declared in its allowlisted file.
package iouring

type goroutineTracker struct{}

// spawn starts fn on a goroutine that the tracker counts.
//
// +checkquiesce:wrapper
func (gt *goroutineTracker) spawn(fn func()) {
	go fn()
}

// Spawn starts fn through the tracker.
func Spawn(fn func()) {
	var gt goroutineTracker
	gt.spawn(fn)
}
