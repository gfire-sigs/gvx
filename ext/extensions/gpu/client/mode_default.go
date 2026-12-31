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

package gpurender

import "z.gfire.dev/gvx/ext/extensions/gpu/gpuproto"

// defaultClientMode is the portable mode selected when Options.Mode is zero.
// Darwin supports Venus and VirGL, and the non-Linux transports keep the
// historical Venus default. Android uses the stub client and never starts a
// renderer, but it resolves here to the portable default rather than the
// Linux-only VirGL default.
func defaultClientMode() gpuproto.Mode { return gpuproto.ModeVenus }
