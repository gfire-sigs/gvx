package kernel

import (
	"reflect"

	"z.gfire.dev/gvx/pkg/sync"
	"z.gfire.dev/gvx/pkg/sync/locking"
)

// Mutex is sync.Mutex with the correctness validator.
type threadGroupTimerMutex struct {
	mu sync.Mutex
}

var threadGroupTimerprefixIndex *locking.MutexClass

// lockNames is a list of user-friendly lock names.
// Populated in init.
var threadGroupTimerlockNames []string

// lockNameIndex is used as an index passed to NestedLock and NestedUnlock,
// referring to an index within lockNames.
// Values are specified using the "consts" field of go_template_instance.
type threadGroupTimerlockNameIndex int

// DO NOT REMOVE: The following function automatically replaced with lock index constants.
// LOCK_NAME_INDEX_CONSTANTS
const ()

// Lock locks m.
// +checklocksignore
func (m *threadGroupTimerMutex) Lock() {
	locking.AddGLock(threadGroupTimerprefixIndex, -1) // escapes: lockdep.
	m.mu.Lock()
}

// NestedLock locks m knowing that another lock of the same type is held.
// +checklocksignore
func (m *threadGroupTimerMutex) NestedLock(i threadGroupTimerlockNameIndex) {
	locking.AddGLock(threadGroupTimerprefixIndex, int(i)) // escapes: lockdep.
	m.mu.Lock()
}

// Unlock unlocks m.
// +checklocksignore
func (m *threadGroupTimerMutex) Unlock() {
	locking.DelGLock(threadGroupTimerprefixIndex, -1) // escapes: lockdep.
	m.mu.Unlock()
}

// NestedUnlock unlocks m knowing that another lock of the same type is held.
// +checklocksignore
func (m *threadGroupTimerMutex) NestedUnlock(i threadGroupTimerlockNameIndex) {
	locking.DelGLock(threadGroupTimerprefixIndex, int(i)) // escapes: lockdep.
	m.mu.Unlock()
}

// LockBypass locks m without executing the validator.
// +checklocksignore
func (m *threadGroupTimerMutex) LockBypass() {
	m.mu.Lock()
}

// UnlockBypass undoes a single LockBypass call.
// +checklocksignore
func (m *threadGroupTimerMutex) UnlockBypass() {
	m.mu.Unlock()
}

// DO NOT REMOVE: The following function is automatically replaced.
func threadGroupTimerinitLockNames() {}

func init() {
	threadGroupTimerinitLockNames()
	threadGroupTimerprefixIndex = locking.NewMutexClass(reflect.TypeFor[threadGroupTimerMutex](), threadGroupTimerlockNames)
}
