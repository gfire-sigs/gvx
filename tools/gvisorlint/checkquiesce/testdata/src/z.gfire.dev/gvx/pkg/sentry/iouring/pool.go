package iouring

// Registry is the fixture sandbox registry.
type Registry struct {
	goroutines goroutineTracker
}

// spawn starts fn; pool.go owns pool worker goroutines.
func (reg *Registry) spawn(fn func()) {
	reg.goroutines.spawn(fn)
}

func (reg *Registry) startWorker() {
	reg.spawn(func() {})
}

// blocker is the fixture wait capability.
type blocker struct{}

func waitIdle(blocker) {}
