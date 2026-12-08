package iouring

// Shutdown is the only blocker minter.
func Shutdown(reg *Registry) {
	b := blocker{}
	waitIdle(b)
	var again blocker
	waitIdle(again)
}

// QuiesceForSave must use deadline waits and cannot mint a blocker.
func QuiesceForSave(reg *Registry) {
	waitIdle(blocker{})  // want `blocker named outside Shutdown`
	reg.spawn(func() {}) // want `reference to Registry.spawn outside its owner files`
}
