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

//go:build !darwin

package host

import (
	"z.gfire.dev/gvx/internal/xsys/unix"
	"z.gfire.dev/gvx/pkg/abi/linux"
)

func isHostFDNotifiable(fd int, _ linux.FileMode) bool {
	epollfd, err := unix.EpollCreate1(0)
	if err != nil {
		return false
	}
	defer unix.Close(epollfd)

	event := unix.EpollEvent{
		Fd:     int32(fd),
		Events: unix.EPOLLIN,
	}
	return unix.EpollCtl(epollfd, unix.EPOLL_CTL_ADD, fd, &event) == nil
}

func (*inode) retryShortPipeWrite() bool {
	return false
}

// IsTTY returns whether the given file descriptor is a terminal.
func IsTTY(fd int) bool {
	_, err := ioctlGetTermios(fd)
	return err == nil
}

func hostStatusFlagsToLinux(flags uint32) uint32 {
	return flags
}
