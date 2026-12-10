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

package gvx

import "z.gfire.dev/gvx/pkg/gvx/procdeps"

// The system call tables belong to the process, and every kernel reads them
// without a lock. This package therefore changes them only here, before any
// kernel starts, and in one fixed order: the rules of procdeps go around the
// final handler of each call. A handler that another change puts into a
// table after this point has no rule, and a sandbox with
// ExternalSyncScopeProcess then refuses to start.
func init() {
	installKeyctl()
	installReboot()
	procdeps.Install()
}
