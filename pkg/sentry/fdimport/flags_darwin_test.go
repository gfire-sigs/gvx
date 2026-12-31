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
	"testing"

	"z.gfire.dev/gvx/internal/xsys/unix"
	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/fd"
	"z.gfire.dev/gvx/pkg/sentry/fsimpl/host"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/sentry/kernel/auth"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
	"z.gfire.dev/gvx/pkg/usermem"
)

func TestDarwinImportDuplicatePipeFlags(t *testing.T) {
	for _, initial := range []struct {
		name  string
		flags uint32
	}{
		{"blocking", linux.O_RDONLY},
		{"nonblocking", linux.O_RDONLY | linux.O_NONBLOCK},
	} {
		t.Run(initial.name, func(t *testing.T) {
			k := &kernel.Kernel{}
			k.MaxFDLimit.Store(kernel.MaxFdLimit)
			ctx := k.SupervisorContext()
			if err := k.VFS().Init(ctx); err != nil {
				t.Fatal(err)
			}
			defer k.VFS().Release(ctx)
			fs, err := host.NewFilesystem(k.VFS())
			if err != nil {
				t.Fatal(err)
			}
			mnt := k.VFS().NewDisconnectedMount(fs, nil, &vfs.MountOptions{Internal: true})
			fs.DecRef(ctx)
			defer mnt.DecRef(ctx)
			k.SetHostMount(mnt)
			table := k.NewFDTable()
			defer table.DecRef(ctx)

			var pipe [2]int
			if err := unix.Pipe(pipe[:]); err != nil {
				t.Fatal(err)
			}
			defer unix.Close(pipe[1])
			first := fd.New(pipe[0])
			defer first.Close()
			if initial.flags&linux.O_NONBLOCK != 0 {
				if err := unix.SetNonblock(pipe[0], true); err != nil {
					t.Fatal(err)
				}
			}
			otherFD, err := unix.FcntlInt(uintptr(pipe[0]), unix.F_DUPFD_CLOEXEC, 0)
			if err != nil {
				t.Fatal(err)
			}
			second := fd.New(otherFD)
			defer second.Close()

			if _, err := Import(ctx, table, map[int]*fd.FD{3: first, 4: second}, ImportOptions{UID: auth.NoID, GID: auth.NoID}); err != nil {
				t.Fatal(err)
			}
			for i, raw := range [2]int{pipe[0], otherFD} {
				guestFD := int32(3 + i)
				file, flags := table.Get(guestFD)
				if file == nil {
					t.Fatalf("missing imported descriptor %d", guestFD)
				}
				defer file.DecRef(ctx)
				if got := file.StatusFlags(); got != initial.flags {
					t.Errorf("descriptor %d guest flags = %#x, want %#x", guestFD, got, initial.flags)
				}
				if flags.CloseOnExec != (i == 1) {
					t.Errorf("descriptor %d close-on-exec = %t, want %t", guestFD, flags.CloseOnExec, i == 1)
				}
				if native, err := unix.FcntlInt(uintptr(raw), unix.F_GETFL, 0); err != nil || native&unix.O_NONBLOCK == 0 {
					t.Fatalf("descriptor %d native flags = %#x, %v, want O_NONBLOCK", guestFD, native, err)
				}
				var b [1]byte
				if n, err := file.Read(ctx, usermem.BytesIOSequence(b[:]), vfs.ReadOptions{}); n != 0 || err != linuxerr.ErrWouldBlock {
					t.Errorf("descriptor %d read on empty pipe = %d, %v, want ErrWouldBlock", guestFD, n, err)
				}
			}
		})
	}
}
