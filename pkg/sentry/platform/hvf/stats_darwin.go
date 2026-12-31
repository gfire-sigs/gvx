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

package hvf

// Stage2RegionCount returns the number of Stage-2 regions that the VM maps
// now. The VM is process-wide, so the count includes the regions of every
// Platform in the process. A test of a memmap.File outside this package uses
// it to prove that an unmapped file leaves the guest physical address space.
func (p *Platform) Stage2RegionCount() int {
	p.vm.mu.Lock()
	regions := p.vm.regions
	p.vm.mu.Unlock()
	return regions.regionCount()
}
