package iouring

// Ring is a fixture ring.
type Ring struct{ q queue }

// EventRegister is the sanctioned waiter registration of a ring.
//
// +checkquiesce:wrapper
func (r *Ring) EventRegister(e *entry) error {
	r.q.EventRegister(e)
	return nil
}
