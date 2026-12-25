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

package gvx

import (
	"sync"

	"z.gfire.dev/gvx/pkg/abi/linux"
	gvcontext "z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
)

// stalledStatFD models a host file whose fstat blocks in a non-interruptible
// host call: Stat ignores ctx cancellation and returns only after release
// closes. Request classification calls Stat on the goroutine that issues
// the request.
type stalledStatFD struct {
	vfsfd vfs.FileDescription
	vfs.FileDescriptionDefaultImpl
	vfs.NoLockFD

	startOnce sync.Once
	started   chan struct{}
	release   chan struct{}
}

func (*stalledStatFD) Release(gvcontext.Context) {}

func (*stalledStatFD) SetStat(gvcontext.Context, vfs.SetStatOptions) error { return linuxerr.EPERM }

func (f *stalledStatFD) Stat(gvcontext.Context, vfs.StatOptions) (linux.Statx, error) {
	f.startOnce.Do(func() { close(f.started) })
	<-f.release
	return linux.Statx{Mask: linux.STATX_TYPE, Mode: linux.S_IFREG | 0o644}, nil
}
