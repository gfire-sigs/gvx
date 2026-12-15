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

//go:build unix

package hostfs

import "z.gfire.dev/gvx/internal/xsys/unix"

// dupFD returns a new close-on-exec descriptor of the host file. The caller
// owns it.
func (h *hostHandle) dupFD() (int, error) {
	f, err := h.acquire()
	if err != nil {
		return -1, err
	}
	defer h.release()
	rc, err := f.SyscallConn()
	if err != nil {
		return -1, err
	}
	nfd := -1
	var dupErr error
	if err := rc.Control(func(fd uintptr) {
		nfd, dupErr = unix.FcntlInt(fd, unix.F_DUPFD_CLOEXEC, 0)
	}); err != nil {
		if nfd >= 0 {
			_ = unix.Close(nfd)
		}
		return -1, err
	}
	return nfd, dupErr
}
