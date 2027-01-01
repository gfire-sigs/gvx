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

import "z.gfire.dev/gvx/ext/extensions/gpu/gpuproto"

// defaultClientMode is the mode selected when Options.Mode is zero. The Linux
// renderer worker accepts VirGL only, so an omitted mode defaults to VirGL
// rather than the portable Venus default. The CLI passes an explicit mode;
// this default covers direct client callers.
func defaultClientMode() gpuproto.Mode { return gpuproto.ModeVirgl }
