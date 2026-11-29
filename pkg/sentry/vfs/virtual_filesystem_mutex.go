package vfs

import (
	"reflect"

	"z.gfire.dev/gvx/pkg/sync"
	"z.gfire.dev/gvx/pkg/sync/locking"
)

// Mutex is sync.Mutex with the correctness validator.
type virtualFilesystemMutex struct {
	mu sync.Mutex
}

var virtualFilesystemprefixIndex *locking.MutexClass

// lockNames is a list of user-friendly lock names.
// Populated in init.
var virtualFilesystemlockNames []string

// lockNameIndex is used as an index passed to NestedLock and NestedUnlock,
// referring to an index within lockNames.
// Values are specified using the "consts" field of go_template_instance.
type virtualFilesystemlockNameIndex int

// DO NOT REMOVE: The following function automatically replaced with lock index constants.
// LOCK_NAME_INDEX_CONSTANTS
const ()

// Lock locks m.
// +checklocksignore
func (m *virtualFilesystemMutex) Lock() {
	locking.AddGLock(virtualFilesystemprefixIndex, -1) // escapes: lockdep.
	m.mu.Lock()
}

// NestedLock locks m knowing that another lock of the same type is held.
// +checklocksignore
func (m *virtualFilesystemMutex) NestedLock(i virtualFilesystemlockNameIndex) {
	locking.AddGLock(virtualFilesystemprefixIndex, int(i)) // escapes: lockdep.
	m.mu.Lock()
}

// Unlock unlocks m.
// +checklocksignore
func (m *virtualFilesystemMutex) Unlock() {
	locking.DelGLock(virtualFilesystemprefixIndex, -1) // escapes: lockdep.
	m.mu.Unlock()
}

// NestedUnlock unlocks m knowing that another lock of the same type is held.
// +checklocksignore
func (m *virtualFilesystemMutex) NestedUnlock(i virtualFilesystemlockNameIndex) {
	locking.DelGLock(virtualFilesystemprefixIndex, int(i)) // escapes: lockdep.
	m.mu.Unlock()
}

// LockBypass locks m without executing the validator.
// +checklocksignore
func (m *virtualFilesystemMutex) LockBypass() {
	m.mu.Lock()
}

// UnlockBypass undoes a single LockBypass call.
// +checklocksignore
func (m *virtualFilesystemMutex) UnlockBypass() {
	m.mu.Unlock()
}

// DO NOT REMOVE: The following function is automatically replaced.
func virtualFilesysteminitLockNames() {}

func init() {
	virtualFilesysteminitLockNames()
	virtualFilesystemprefixIndex = locking.NewMutexClass(reflect.TypeFor[virtualFilesystemMutex](), virtualFilesystemlockNames)
}
