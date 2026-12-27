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

package sys

import (
	"slices"

	"z.gfire.dev/gvx/internal/weakmap"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
)

// vfsTopologies holds the topologies of each sandbox, with the VFS as the key.
// The map holds each VFS weakly and removes the entry of a VFS that goes away.
// An entry holds no VFS, so a sandbox or a test can drop its VFS.
var vfsTopologies weakmap.Map[vfs.VirtualFilesystem, []TopologyAddition]

// SetTopologies sets the topologies that each sysfs mount of v without
// InternalData shows. A sandbox calls it once, before its first mount of sysfs.
// It copies the list, but not the nodes in it. A call with an empty list removes
// the entry of v. The entry goes away when v goes away.
//
// Linux shows each device in each mount of sysfs. The mount of init in the guest
// has no InternalData, so it needs this entry to show the devices of the sandbox.
func SetTopologies(v *vfs.VirtualFilesystem, additions []TopologyAddition) {
	if len(additions) == 0 {
		vfsTopologies.Delete(v)
		return
	}
	vfsTopologies.Store(v, slices.Clone(additions))
}

// topologiesOf returns the topologies of v for a mount that has no InternalData.
// The list is empty when v has no entry. The mount reads the nodes and never
// changes them.
func topologiesOf(v *vfs.VirtualFilesystem) []TopologyAddition {
	additions, _ := vfsTopologies.Load(v)
	return additions
}
