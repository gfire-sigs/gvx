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

package kernel

import (
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/sentry/kernel/auth"
)

// maxRootKeys is the default of /proc/sys/kernel/keys/root_maxkeys in Linux.
const maxRootKeys = 1000000

// JoinSessionKeyring causes the task to join a keyring with the given
// key description (not ID).
// If `keyDesc` is nil, then the task joins a newly-instantiated session
// keyring instead.
//
// Linux frees a keyring with its last user. Here, the keyrings without a user
// are freed when the set is full. Container runtimes join a new keyring for
// each container and for each command in it.
func (t *Task) JoinSessionKeyring(keyDesc *string) (*auth.Key, error) {
	limit := int(t.Kernel().MaxKeySetSize.Load())
	key, err := t.joinSessionKeyring(keyDesc, limit)
	if !linuxerr.Equals(linuxerr.EDQUOT, err) {
		return key, err
	}
	t.freeUnusedKeyrings()
	if t.Credentials().EffectiveKUID == auth.RootKUID {
		limit = max(limit, maxRootKeys)
	}
	return t.joinSessionKeyring(keyDesc, limit)
}

// freeUnusedKeyrings removes the keyrings of the user namespace of t that are
// the session keyring of no task.
func (t *Task) freeUnusedKeyrings() {
	keys := &t.UserNamespace().Keys
	// A keyring that a task creates after this must stay.
	unused := make(map[*auth.Key]struct{})
	keys.ForEach(func(key *auth.Key) bool {
		unused[key] = struct{}{}
		return false
	})
	ts := t.Kernel().TaskSet()
	ts.mu.RLock()
	ts.forEachTaskLocked(func(o *Task) {
		o.mu.Lock()
		delete(unused, o.sessionKeyring)
		o.mu.Unlock()
	})
	ts.mu.RUnlock()
	keys.Remove(unused)
}
