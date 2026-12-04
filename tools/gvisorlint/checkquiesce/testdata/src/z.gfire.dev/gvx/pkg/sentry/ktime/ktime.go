// Package ktime is a stub of the timer API for the checkquiesce fixtures.
package ktime

// Listener receives timer expirations.
type Listener interface{ NotifyTimer(exp uint64) }

// SampledTimer is a stub timer.
type SampledTimer struct{ l Listener }

// NewSampledTimer returns a stub timer.
func NewSampledTimer(l Listener) *SampledTimer { return &SampledTimer{l: l} }
