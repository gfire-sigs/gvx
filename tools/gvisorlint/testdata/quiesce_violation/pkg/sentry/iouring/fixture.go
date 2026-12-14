// Package iouring holds a bare go statement for the checkquiesce analyzer.
package iouring

// Run starts an untracked goroutine.
func Run(fn func()) {
	if fn == nil {
		return
	}
	go fn()
}
