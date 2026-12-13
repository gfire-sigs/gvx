package iouring

import "testing"

func TestFixture(t *testing.T) {
	done := make(chan struct{})
	go close(done)
	<-done
	q := &queue{}
	q.EventRegister(&entry{})
}
