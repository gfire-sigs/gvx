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

//go:build !linux || android

package gpu

import (
	gpurender "z.gfire.dev/gvx/ext/extensions/gpu/client"
	"z.gfire.dev/gvx/pkg/gvx"
)

// gpuLockdownRequirements adds no fd-specific grant off non-Android Linux.
// Darwin confines the worker with Seatbelt, and Windows uses pipes plus a Job
// Object; neither pins recvmsg through ExtensionLockdown.RecvMsgFDs. Android
// uses the unsupported stub client.
func gpuLockdownRequirements(*gpurender.Client) gvx.ExtensionLockdown {
	return gvx.ExtensionLockdown{}
}
