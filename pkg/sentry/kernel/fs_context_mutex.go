package kernel

import (
	"reflect"

	"z.gfire.dev/gvx/pkg/sync"
	"z.gfire.dev/gvx/pkg/sync/locking"
)

// RWMutex is sync.RWMutex with the correctness validator.
type fsContextRWMutex struct {
	mu sync.RWMutex
}

// lockNames is a list of user-friendly lock names.
// Populated in init.
var fsContextlockNames []string

// lockNameIndex is used as an index passed to NestedLock and NestedUnlock,
// referring to an index within lockNames.
// Values are specified using the "consts" field of go_template_instance.
type fsContextlockNameIndex int

// DO NOT REMOVE: The following function automatically replaced with lock index constants.
// LOCK_NAME_INDEX_CONSTANTS
const ()

// Lock locks m.
// +checklocksignore
func (m *fsContextRWMutex) Lock() {
	locking.AddGLock(fsContextprefixIndex, -1) // escapes: lockdep.
	m.mu.Lock()
}

// NestedLock locks m knowing that another lock of the same type is held.
// +checklocksignore
func (m *fsContextRWMutex) NestedLock(i fsContextlockNameIndex) {
	locking.AddGLock(fsContextprefixIndex, int(i)) // escapes: lockdep.
	m.mu.Lock()
}

// Unlock unlocks m.
// +checklocksignore
func (m *fsContextRWMutex) Unlock() {
	m.mu.Unlock()
	locking.DelGLock(fsContextprefixIndex, -1) // escapes: lockdep.
}

// NestedUnlock unlocks m knowing that another lock of the same type is held.
// +checklocksignore
func (m *fsContextRWMutex) NestedUnlock(i fsContextlockNameIndex) {
	m.mu.Unlock()
	locking.DelGLock(fsContextprefixIndex, int(i)) // escapes: lockdep.
}

// RLock locks m for reading.
// +checklocksignore
func (m *fsContextRWMutex) RLock() {
	locking.AddGLock(fsContextprefixIndex, -1) // escapes: lockdep.
	m.mu.RLock()
}

// NestedRLock locks m for reading knowing that another lock of the same type is held.
// +checklocksignore
func (m *fsContextRWMutex) NestedRLock(i fsContextlockNameIndex) {
	locking.AddGLock(fsContextprefixIndex, int(i)) // escapes: lockdep.
	m.mu.RLock()
}

// RUnlock undoes a single RLock call.
// +checklocksignore
func (m *fsContextRWMutex) RUnlock() {
	m.mu.RUnlock()
	locking.DelGLock(fsContextprefixIndex, -1) // escapes: lockdep.
}

// NestedRUnlock undoes a single NestedRLock call.
// +checklocksignore
func (m *fsContextRWMutex) NestedRUnlock(i fsContextlockNameIndex) {
	m.mu.RUnlock()
	locking.DelGLock(fsContextprefixIndex, int(i)) // escapes: lockdep.
}

// RLockBypass locks m for reading without executing the validator.
// +checklocksignore
func (m *fsContextRWMutex) RLockBypass() {
	m.mu.RLock()
}

// RUnlockBypass undoes a single RLockBypass call.
// +checklocksignore
func (m *fsContextRWMutex) RUnlockBypass() {
	m.mu.RUnlock()
}

// DowngradeLock atomically unlocks rw for writing and locks it for reading.
// +checklocksignore
func (m *fsContextRWMutex) DowngradeLock() {
	m.mu.DowngradeLock()
}

var fsContextprefixIndex *locking.MutexClass

// DO NOT REMOVE: The following function is automatically replaced.
func fsContextinitLockNames() {}

func init() {
	fsContextinitLockNames()
	fsContextprefixIndex = locking.NewMutexClass(reflect.TypeFor[fsContextRWMutex](), fsContextlockNames)
}
