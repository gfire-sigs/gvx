package iouring

import "z.gfire.dev/gvx/pkg/sentry/ktime"

// registerTransientWaiter is a sanctioned registration wrapper.
//
// +checkquiesce:wrapper
func registerTransientWaiter(w waitable, e *entry) error {
	return w.EventRegister(e)
}

// registerTransientQueueWaiter is a sanctioned registration wrapper.
//
// +checkquiesce:wrapper
func registerTransientQueueWaiter(q *queue, e *entry) {
	q.EventRegister(e)
	q.EventRegisterChildren(e)
}

// registerTaskWork is a sanctioned registration wrapper.
//
// +checkquiesce:wrapper
func registerTaskWork(t *task) {
	t.RegisterWork(nil)
}

// newGatedTimer is a sanctioned registration wrapper.
//
// +checkquiesce:wrapper
func newGatedTimer() {
	_ = ktime.NewSampledTimer(listener{})
	var c ktime.Clock
	_ = c.NewTimer(listener{})
	_ = ktime.NewSyntheticTimer(&ktime.SyntheticClock{}, listener{})
}

// registerUnlisted sits in callbacks.go but is not in the allowlist.
//
// +checkquiesce:wrapper
func registerUnlisted(q *queue, e *entry) { // want `\+checkquiesce:wrapper on registerUnlisted is not allowlisted`
	q.EventRegister(e) // want `reference to EventRegister`
}
