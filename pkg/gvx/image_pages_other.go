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

//go:build !windows

package gvx

import (
	"context"

	"z.gfire.dev/gvx/pkg/sentry/kernel"
)

// startImagePageRelease does nothing. The other hosts keep the pages of an image
// file in one cache for all processes, and they remove them from the sandbox
// when they need memory.
func (*Sandbox) startImagePageRelease(context.Context, *kernel.Kernel) func() { return func() {} }
