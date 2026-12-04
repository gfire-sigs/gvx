// Package iouring holds a sanctioned spawn helper for the checkquiesce analyzer.
package iouring

// Spawn starts fn on a goroutine that the caller tracks.
//
// +checkquiesce:wrapper
func Spawn(fn func()) {
	go fn()
}
