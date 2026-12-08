package linux

// Other syscall files are outside the analyzer's scope.
func other(q *queue) {
	go other(q)
	q.EventRegister()
}
