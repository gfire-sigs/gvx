package overlay

import (
	"reflect"

	"z.gfire.dev/gvx/pkg/sync"
	"z.gfire.dev/gvx/pkg/sync/locking"
)

// Mutex is sync.Mutex with the correctness validator.
type mapsMutex struct {
	mu sync.Mutex
}

var mapsprefixIndex *locking.MutexClass

// lockNames is a list of user-friendly lock names.
// Populated in init.
var mapslockNames []string

// lockNameIndex is used as an index passed to NestedLock and NestedUnlock,
// referring to an index within lockNames.
// Values are specified using the "consts" field of go_template_instance.
type mapslockNameIndex int

// DO NOT REMOVE: The following function automatically replaced with lock index constants.
const (
	mapsLockD1 = mapslockNameIndex(0)
	mapsLockD2 = mapslockNameIndex(1)
)
const ()

// Lock locks m.
// +checklocksignore
func (m *mapsMutex) Lock() {
	locking.AddGLock(mapsprefixIndex, -1) // escapes: lockdep.
	m.mu.Lock()
}

// NestedLock locks m knowing that another lock of the same type is held.
// +checklocksignore
func (m *mapsMutex) NestedLock(i mapslockNameIndex) {
	locking.AddGLock(mapsprefixIndex, int(i)) // escapes: lockdep.
	m.mu.Lock()
}

// Unlock unlocks m.
// +checklocksignore
func (m *mapsMutex) Unlock() {
	locking.DelGLock(mapsprefixIndex, -1) // escapes: lockdep.
	m.mu.Unlock()
}

// NestedUnlock unlocks m knowing that another lock of the same type is held.
// +checklocksignore
func (m *mapsMutex) NestedUnlock(i mapslockNameIndex) {
	locking.DelGLock(mapsprefixIndex, int(i)) // escapes: lockdep.
	m.mu.Unlock()
}

// LockBypass locks m without executing the validator.
// +checklocksignore
func (m *mapsMutex) LockBypass() {
	m.mu.Lock()
}

// UnlockBypass undoes a single LockBypass call.
// +checklocksignore
func (m *mapsMutex) UnlockBypass() {
	m.mu.Unlock()
}

// DO NOT REMOVE: The following function is automatically replaced.
func mapsinitLockNames() { mapslockNames = []string{"d1", "d2"} }

func init() {
	mapsinitLockNames()
	mapsprefixIndex = locking.NewMutexClass(reflect.TypeFor[mapsMutex](), mapslockNames)
}
