// Package ktime is a stub of the timer API for the checkquiesce fixtures.
package ktime

// Listener receives timer expirations.
type Listener interface{ NotifyTimer(exp uint64) }

// Timer is a stub of the timer interface.
type Timer interface{ Destroy() }

// Clock is a stub of the clock interface.
type Clock interface{ NewTimer(Listener) Timer }

// SampledTimer is a stub timer.
type SampledTimer struct{ l Listener }

// NewSampledTimer returns a stub timer.
func NewSampledTimer(l Listener) *SampledTimer { return &SampledTimer{l: l} }

// SyntheticClock is a stub clock.
type SyntheticClock struct{}

// SyntheticTimer is a stub timer.
type SyntheticTimer struct{ l Listener }

// Destroy implements Timer.Destroy.
func (*SyntheticTimer) Destroy() {}

// NewSyntheticTimer returns a stub timer.
func NewSyntheticTimer(c *SyntheticClock, l Listener) *SyntheticTimer { return &SyntheticTimer{l: l} }

// NewTimer implements Clock.NewTimer.
func (c *SyntheticClock) NewTimer(l Listener) Timer { return NewSyntheticTimer(c, l) }
