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

package gpurender

import "os"

// platformDriverEnv returns the fixed Linux driver environment for the
// renderer child. The worker opens the host DRM render node named by
// GVX_GPU_RENDER_NODE and applies its own default of /dev/dri/renderD128 when
// the variable is absent. The scrubbed child environment inherits no other
// host variable, so an operator-set GVX_GPU_RENDER_NODE in the parent is the
// narrow pass-through that selects a non-default node; when it is unset the
// client supplies the same default explicitly.
func platformDriverEnv() []string {
	node := os.Getenv(EnvRenderNode)
	if node == "" {
		node = DefaultRenderNode
	}
	return []string{EnvRenderNode + "=" + node}
}
