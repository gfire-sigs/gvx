package kernel

import (
	"reflect"

	"z.gfire.dev/gvx/pkg/sync"
	"z.gfire.dev/gvx/pkg/sync/locking"
)

// Mutex is sync.Mutex with the correctness validator.
type taskMutex struct {
	mu sync.Mutex
}

var taskprefixIndex *locking.MutexClass

// lockNames is a list of user-friendly lock names.
// Populated in init.
var tasklockNames []string

// lockNameIndex is used as an index passed to NestedLock and NestedUnlock,
// referring to an index within lockNames.
// Values are specified using the "consts" field of go_template_instance.
type tasklockNameIndex int

// DO NOT REMOVE: The following function automatically replaced with lock index constants.
const (
	taskLockChild = tasklockNameIndex(0)
)
const ()

// Lock locks m.
// +checklocksignore
func (m *taskMutex) Lock() {
	locking.AddGLock(taskprefixIndex, -1) // escapes: lockdep.
	m.mu.Lock()
}

// NestedLock locks m knowing that another lock of the same type is held.
// +checklocksignore
func (m *taskMutex) NestedLock(i tasklockNameIndex) {
	locking.AddGLock(taskprefixIndex, int(i)) // escapes: lockdep.
	m.mu.Lock()
}

// Unlock unlocks m.
// +checklocksignore
func (m *taskMutex) Unlock() {
	locking.DelGLock(taskprefixIndex, -1) // escapes: lockdep.
	m.mu.Unlock()
}

// NestedUnlock unlocks m knowing that another lock of the same type is held.
// +checklocksignore
func (m *taskMutex) NestedUnlock(i tasklockNameIndex) {
	locking.DelGLock(taskprefixIndex, int(i)) // escapes: lockdep.
	m.mu.Unlock()
}

// LockBypass locks m without executing the validator.
// +checklocksignore
func (m *taskMutex) LockBypass() {
	m.mu.Lock()
}

// UnlockBypass undoes a single LockBypass call.
// +checklocksignore
func (m *taskMutex) UnlockBypass() {
	m.mu.Unlock()
}

// DO NOT REMOVE: The following function is automatically replaced.
func taskinitLockNames() { tasklockNames = []string{"child"} }

func init() {
	taskinitLockNames()
	taskprefixIndex = locking.NewMutexClass(reflect.TypeFor[taskMutex](), tasklockNames)
}
