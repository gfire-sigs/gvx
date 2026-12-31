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

package platform

import "time"

// HostWaiter is implemented by a Context that knows how long its thread waited
// for the host while a Switch ran. A caller that charges a task for CPU time
// subtracts it from the wall time of the task.
type HostWaiter interface {
	// HostWait returns the total time in which a Switch of the Context was
	// active and the host did not run the guest, by the monotonic clock of the
	// Go runtime. The value for a Switch that still runs is an estimate, and it
	// can go down when the Switch ends. Only one goroutine may call HostWait.
	HostWait() time.Duration
}
