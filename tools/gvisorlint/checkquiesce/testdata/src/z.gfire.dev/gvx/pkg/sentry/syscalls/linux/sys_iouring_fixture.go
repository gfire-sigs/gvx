package linux

func enter() {
	go enter() // want `go statement outside a \+checkquiesce:wrapper function`
}
