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

// withSessionKeyringReclaim runs op, which may assign t.sessionKeyring and
// takes t.mu itself. On quota exhaustion it reclaims unused rings and retries
// while excluding both task publication and other joins.
func (t *Task) withSessionKeyringReclaim(op func() error) error {
	ts := t.Kernel().TaskSet()
	ts.mu.RLock()
	err := op()
	ts.mu.RUnlock()
	if !linuxerr.Equals(linuxerr.EDQUOT, err) {
		return err
	}

	ts.mu.Lock()
	defer ts.mu.Unlock()
	ts.reclaimUnusedSessionKeyringsLocked(&t.UserNamespace().Keys)
	return op()
}

// reclaimUnusedSessionKeyringsLocked removes session keyrings that no task
// holds. During fork the parent holds the inherited ring until NewTask
// publishes the child under ts.mu: only the task goroutine can change it.
// A task can retain a key from another user namespace, and serials
// are unique only within one KeySet, so compare key pointers across all tasks.
//
// +checklocks:ts.mu
func (ts *TaskSet) reclaimUnusedSessionKeyringsLocked(keys *auth.KeySet) {
	unused := make(map[*auth.Key]struct{})
	keys.ForEach(func(key *auth.Key) bool {
		unused[key] = struct{}{}
		return false
	})
	ts.forEachTaskLocked(func(task *Task) {
		if len(unused) == 0 {
			return
		}
		task.mu.Lock()
		delete(unused, task.sessionKeyring)
		task.mu.Unlock()
	})
	keys.RemoveKeyrings(unused)
}
