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

package eventfd

import (
	"math"

	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/waiter"
)

// IsHostBacked reports whether efd is backed by a host eventfd descriptor.
//
// +checklocksexclude:efd.mu
func (efd *EventFileDescription) IsHostBacked() bool {
	efd.mu.Lock()
	defer efd.mu.Unlock()
	return efd.hostfd >= 0
}

// SignalWithMask adds val to the eventfd counter and notifies waiters with
// waiter.ReadableEvents | extraMask. Callers such as io_uring pass a wake-key
// bit (analogous to Linux EPOLL_URING_WAKE) so listeners distinguish wakes
// caused by this call from concurrent external writes to the same eventfd.
//
// +checklocksexclude:efd.mu
// +checklocksexclude:efd.queue.mu
func (efd *EventFileDescription) SignalWithMask(val uint64, extraMask waiter.EventMask) error {
	if val == math.MaxUint64 {
		return linuxerr.EINVAL
	}

	efd.mu.Lock()
	if fd := efd.hostfd; fd >= 0 {
		efd.mu.Unlock()
		if err := hostWrite(fd, val); err != nil {
			return err
		}
		if extraMask != 0 {
			efd.queue.Notify(waiter.ReadableEvents | extraMask)
		}
		return nil
	}

	if val > math.MaxUint64-1-efd.val {
		efd.mu.Unlock()
		return linuxerr.ErrWouldBlock
	}

	efd.val += val
	efd.mu.Unlock()

	efd.queue.Notify(waiter.ReadableEvents | extraMask)
	return nil
}
