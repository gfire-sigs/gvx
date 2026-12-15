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

//go:build linux

package main

// Independent Linux uapi constants from include/uapi/linux/io_uring.h,
// include/uapi/asm-generic/poll.h, and include/uapi/linux/eventpoll.h (v6.12).
const (
	ioRingOpPollAdd    = 6
	ioRingOpPollRemove = 7

	pollIn = 0x0001
)
