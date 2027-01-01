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
	gpurender "z.gfire.dev/gvx/ext/extensions/gpu/client"
	"z.gfire.dev/gvx/pkg/gvx"
)

// gpuLockdownRequirements reports the fd-specific seccomp grant that the Linux
// renderer client needs. After host lockdown the client still receives
// SCM_RIGHTS memfd descriptors on its renderer socket, so the core must pin
// SYS_RECVMSG to that one descriptor. It adds no broad process, path, or
// sendmsg grant.
//
// The client is pinned before its descriptor number is exposed. Once pinned,
// renderer loss shuts the socket down without releasing the number, so the
// permanent filter rule cannot outlive the socket identity it authorizes. If
// the client was already lost before the pin could be acquired, its descriptor
// is closed and no stable grant exists, so the requirements are empty.
func gpuLockdownRequirements(client *gpurender.Client) gvx.ExtensionLockdown {
	if client == nil {
		return gvx.ExtensionLockdown{}
	}
	if !client.PinForLockdown() {
		return gvx.ExtensionLockdown{}
	}
	return recvMsgFDGrant(client.RecvMsgFD())
}

// recvMsgFDGrant builds the fd-specific recvmsg lockdown grant for one renderer
// socket descriptor. A negative fd (no connected socket) grants nothing. The
// grant names exactly that descriptor and never a broad recvmsg or sendmsg rule.
func recvMsgFDGrant(fd int) gvx.ExtensionLockdown {
	if fd < 0 {
		return gvx.ExtensionLockdown{}
	}
	return gvx.ExtensionLockdown{RecvMsgFDs: []int{fd}}
}
