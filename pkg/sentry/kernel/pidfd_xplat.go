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

import "z.gfire.dev/gvx/pkg/sentry/vfs"

// PIDFDTarget returns the task that the pidfd file names. isPIDFD is false
// for a file of another kind. The task is nil after its parent reaped it.
func PIDFDTarget(file *vfs.FileDescription) (target *Task, isPIDFD bool) {
	f, ok := file.Impl().(*pidFD)
	if !ok {
		return nil, false
	}
	return f.pid.t.Load(), true
}
