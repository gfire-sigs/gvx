package kernel

import (
	"reflect"

	"z.gfire.dev/gvx/pkg/sync"
	"z.gfire.dev/gvx/pkg/sync/locking"
)

// Mutex is sync.Mutex with the correctness validator.
type runningTasksMutex struct {
	mu sync.Mutex
}

var runningTasksprefixIndex *locking.MutexClass

// lockNames is a list of user-friendly lock names.
// Populated in init.
var runningTaskslockNames []string

// lockNameIndex is used as an index passed to NestedLock and NestedUnlock,
// referring to an index within lockNames.
// Values are specified using the "consts" field of go_template_instance.
type runningTaskslockNameIndex int

// DO NOT REMOVE: The following function automatically replaced with lock index constants.
// LOCK_NAME_INDEX_CONSTANTS
const ()

// Lock locks m.
// +checklocksignore
func (m *runningTasksMutex) Lock() {
	locking.AddGLock(runningTasksprefixIndex, -1) // escapes: lockdep.
	m.mu.Lock()
}

// NestedLock locks m knowing that another lock of the same type is held.
// +checklocksignore
func (m *runningTasksMutex) NestedLock(i runningTaskslockNameIndex) {
	locking.AddGLock(runningTasksprefixIndex, int(i)) // escapes: lockdep.
	m.mu.Lock()
}

// Unlock unlocks m.
// +checklocksignore
func (m *runningTasksMutex) Unlock() {
	locking.DelGLock(runningTasksprefixIndex, -1) // escapes: lockdep.
	m.mu.Unlock()
}

// NestedUnlock unlocks m knowing that another lock of the same type is held.
// +checklocksignore
func (m *runningTasksMutex) NestedUnlock(i runningTaskslockNameIndex) {
	locking.DelGLock(runningTasksprefixIndex, int(i)) // escapes: lockdep.
	m.mu.Unlock()
}

// LockBypass locks m without executing the validator.
// +checklocksignore
func (m *runningTasksMutex) LockBypass() {
	m.mu.Lock()
}

// UnlockBypass undoes a single LockBypass call.
// +checklocksignore
func (m *runningTasksMutex) UnlockBypass() {
	m.mu.Unlock()
}

// DO NOT REMOVE: The following function is automatically replaced.
func runningTasksinitLockNames() {}

func init() {
	runningTasksinitLockNames()
	runningTasksprefixIndex = locking.NewMutexClass(reflect.TypeFor[runningTasksMutex](), runningTaskslockNames)
}
