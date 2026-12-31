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

//go:build darwin

package fdimport

import (
	"fmt"

	"z.gfire.dev/gvx/internal/xsys/unix"
	"z.gfire.dev/gvx/pkg/fd"
	"z.gfire.dev/gvx/pkg/sentry/fsimpl/host"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
)

func getImportFlags(f *fd.FD) (importFlags, error) {
	n := f.FD()
	descriptor, err := unix.FcntlInt(uintptr(n), unix.F_GETFD, 0)
	if err != nil {
		return importFlags{}, fmt.Errorf("get descriptor flags for fd %d: %w", n, err)
	}
	status, err := host.GetFDStatusFlags(n)
	if err != nil {
		return importFlags{}, fmt.Errorf("get status flags for fd %d: %w", n, err)
	}
	return importFlags{
		descriptor: kernel.FDFlags{CloseOnExec: descriptor&unix.FD_CLOEXEC != 0},
		status:     status,
		haveStatus: true,
	}, nil
}
