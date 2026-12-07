// Copyright 2026 The gVisor Authors.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package overlay

import (
	"z.gfire.dev/gvx/pkg/sync"
	"z.gfire.dev/gvx/pkg/sync/locking"
)

// dirRWMutex is a read-write lock replacing dirMutex so concurrent cached
// path-component lookups share d.dirMu while mutations take an exclusive write
// lock. It reuses dirprefixIndex from dir_mutex.go so -tags lockdep continues
// validating overlay directory lock ordering at zero cost in normal builds.
type dirRWMutex struct {
	mu sync.RWMutex
}

// Lock locks m for writing.
// +checklocksignore
func (m *dirRWMutex) Lock() {
	locking.AddGLock(dirprefixIndex, -1) // escapes: lockdep.
	m.mu.Lock()
}

// NestedLock locks m for writing with lockdep subclass i.
// +checklocksignore
func (m *dirRWMutex) NestedLock(i dirlockNameIndex) {
	locking.AddGLock(dirprefixIndex, int(i)) // escapes: lockdep.
	m.mu.Lock()
}

// Unlock unlocks m from writing.
// +checklocksignore
func (m *dirRWMutex) Unlock() {
	m.mu.Unlock()
	locking.DelGLock(dirprefixIndex, -1) // escapes: lockdep.
}

// NestedUnlock unlocks m from writing with lockdep subclass i.
// +checklocksignore
func (m *dirRWMutex) NestedUnlock(i dirlockNameIndex) {
	m.mu.Unlock()
	locking.DelGLock(dirprefixIndex, int(i)) // escapes: lockdep.
}

// RLock locks m for reading.
// +checklocksignore
func (m *dirRWMutex) RLock() {
	locking.AddGLock(dirprefixIndex, -1) // escapes: lockdep.
	m.mu.RLock()
}

// NestedRLock locks m for reading with lockdep subclass i.
// +checklocksignore
func (m *dirRWMutex) NestedRLock(i dirlockNameIndex) {
	locking.AddGLock(dirprefixIndex, int(i)) // escapes: lockdep.
	m.mu.RLock()
}

// RUnlock unlocks m from reading.
// +checklocksignore
func (m *dirRWMutex) RUnlock() {
	m.mu.RUnlock()
	locking.DelGLock(dirprefixIndex, -1) // escapes: lockdep.
}

// NestedRUnlock unlocks m from reading with lockdep subclass i.
// +checklocksignore
func (m *dirRWMutex) NestedRUnlock(i dirlockNameIndex) {
	m.mu.RUnlock()
	locking.DelGLock(dirprefixIndex, int(i)) // escapes: lockdep.
}

// LockBypass locks m for writing without executing the validator.
// +checklocksignore
func (m *dirRWMutex) LockBypass() {
	m.mu.Lock()
}

// UnlockBypass undoes a single LockBypass call.
// +checklocksignore
func (m *dirRWMutex) UnlockBypass() {
	m.mu.Unlock()
}

// devRWMutex is a read-write lock replacing devMutex so concurrent
// getLowerDevMinor lookups share fs.devMu while inserting a new lower device
// mapping takes an exclusive write lock.
type devRWMutex struct {
	mu sync.RWMutex
}

// Lock locks m for writing.
// +checklocksignore
func (m *devRWMutex) Lock() {
	locking.AddGLock(devprefixIndex, -1) // escapes: lockdep.
	m.mu.Lock()
}

// Unlock unlocks m from writing.
// +checklocksignore
func (m *devRWMutex) Unlock() {
	m.mu.Unlock()
	locking.DelGLock(devprefixIndex, -1) // escapes: lockdep.
}

// RLock locks m for reading.
// +checklocksignore
func (m *devRWMutex) RLock() {
	locking.AddGLock(devprefixIndex, -1) // escapes: lockdep.
	m.mu.RLock()
}

// RUnlock unlocks m from reading.
// +checklocksignore
func (m *devRWMutex) RUnlock() {
	m.mu.RUnlock()
	locking.DelGLock(devprefixIndex, -1) // escapes: lockdep.
}
