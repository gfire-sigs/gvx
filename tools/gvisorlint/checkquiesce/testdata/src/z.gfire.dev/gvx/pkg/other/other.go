// Package other is outside the checked package and may use go statements.
package other

type queue struct{}

func (*queue) EventRegister() {}

func run() {
	go run()
	(&queue{}).EventRegister()
}
