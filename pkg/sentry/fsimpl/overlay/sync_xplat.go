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

import "z.gfire.dev/gvx/pkg/sentry/vfs"

var _ vfs.SyncSkipper = (*filesystem)(nil)

// SkipSync implements vfs.SyncSkipper.SkipSync. Sync of an overlay is the Sync
// of its whole upper file system, which sync(2) reaches by itself. With one
// overlay for each container, it would sync the same volume again and again.
func (fs *filesystem) SkipSync() bool {
	return true
}
