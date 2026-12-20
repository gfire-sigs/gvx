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

package linux

import (
	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/sentry/memmap"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
	"z.gfire.dev/gvx/pkg/usermem"
)

func mmapTaskAnonPages(task *kernel.Task, pages uint64) (hostarch.Addr, error) {
	length := pages * uint64(hostarch.PageSize)
	return task.MemoryManager().MMap(task, memmap.MMapOpts{
		Length:   length,
		Private:  true,
		Perms:    hostarch.ReadWrite,
		MaxPerms: hostarch.ReadWrite,
	})
}

func readTaskCQE(task *kernel.Task, ringsAddr hostarch.Addr, params linux.IOUringParams, seq uint32) (linux.IOUringCqe, error) {
	var cqe linux.IOUringCqe
	slot := seq & (params.CqEntries - 1)
	off := uint64(params.CqOff.Cqes) + uint64(slot)*16
	if _, err := cqe.CopyIn(task, ringsAddr+hostarch.Addr(off)); err != nil {
		return cqe, err
	}
	return cqe, nil
}

func writeBytesIOSeq(s string) usermem.IOSequence {
	return usermem.BytesIOSequence([]byte(s))
}

func vfsWriteOpts() vfs.WriteOptions {
	return vfs.WriteOptions{}
}
