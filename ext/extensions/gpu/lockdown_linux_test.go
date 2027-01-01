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

//go:build linux && !android

package gpu

import (
	"os"
	"testing"
)

func TestRecvMsgFDGrantIsFDScoped(t *testing.T) {
	// A negative fd grants no recvmsg descriptor.
	if got := recvMsgFDGrant(-1); len(got.RecvMsgFDs) != 0 {
		t.Fatalf("recvMsgFDGrant(-1) = %+v, want no RecvMsgFDs", got)
	}

	// A live socket descriptor is recorded exactly, and only that descriptor.
	f, err := os.Open("/dev/null")
	if err != nil {
		t.Fatalf("open /dev/null: %v", err)
	}
	defer f.Close()
	fd := int(f.Fd())

	got := recvMsgFDGrant(fd)
	if len(got.RecvMsgFDs) != 1 {
		t.Fatalf("RecvMsgFDs = %v, want exactly one descriptor", got.RecvMsgFDs)
	}
	if got.RecvMsgFDs[0] != fd {
		t.Fatalf("RecvMsgFDs[0] = %d, want socket fd %d", got.RecvMsgFDs[0], fd)
	}

	// The grant is fd-specific: it adds no host device paths, device filters,
	// or other broad lockdown rule.
	if len(got.HostDevices) != 0 || len(got.DeviceFilters) != 0 {
		t.Fatalf("lockdown grant unexpectedly broad: %+v", got)
	}

	// A nil client yields an empty grant without panicking.
	if nilGot := gpuLockdownRequirements(nil); len(nilGot.RecvMsgFDs) != 0 {
		t.Fatalf("gpuLockdownRequirements(nil) = %+v, want an empty grant", nilGot)
	}
}
