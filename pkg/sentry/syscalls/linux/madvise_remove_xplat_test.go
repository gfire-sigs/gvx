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
	"bytes"
	"testing"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/sentry/arch"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
)

func (w *sxWorker) memoryCall(t *testing.T, call kernel.SyscallFn, want error, values ...uintptr) uintptr {
	t.Helper()
	var args arch.SyscallArguments
	for i, value := range values {
		args[i].Value = value
	}
	var ret uintptr
	var err error
	w.run(func(task *kernel.Task) { ret, _, err = call(task, 0, args) })
	if err != want {
		t.Fatalf("call with %x: got %v, want %v", values, err, want)
	}
	return ret
}

func TestMadviseRemoveMemfd(t *testing.T) {
	w := newSxFixture(t, false).a
	page := uintptr(hostarch.PageSize)
	w.put(t, w.scratch, []byte("mapped\x00"))
	fd := w.memoryCall(t, MemfdCreate, nil, uintptr(w.scratch), linux.MFD_ALLOW_SEALING)
	w.memoryCall(t, Ftruncate, nil, fd, 4*page)
	const rw = linux.PROT_READ | linux.PROT_WRITE
	all := w.memoryCall(t, Mmap, nil, 0, 4*page, rw, linux.MAP_SHARED, fd, 0)
	alias := w.memoryCall(t, Mmap, nil, 0, 2*page, rw, linux.MAP_SHARED, fd, page)
	private := w.memoryCall(t, Mmap, nil, 0, page, rw, linux.MAP_PRIVATE, fd, page)
	for i := range 4 {
		w.put(t, hostarch.Addr(all+uintptr(i)*page), []byte{byte(i + 1)})
	}
	if got := w.get(t, hostarch.Addr(alias), 1)[0]; got != 2 {
		t.Fatalf("mapped offset holds %d, want 2", got)
	}
	w.put(t, hostarch.Addr(private), []byte{9})
	w.memoryCall(t, Madvise, linuxerr.EACCES, private, page, linux.MADV_REMOVE)
	// Split the alias into two VMAs. Both retain VM_MAYWRITE.
	w.memoryCall(t, Mprotect, nil, alias, page, linux.PROT_READ)
	w.memoryCall(t, Close, nil, fd)
	w.memoryCall(t, Madvise, nil, alias, page+1, linux.MADV_REMOVE)
	for i, want := range []byte{1, 0, 0, 4} {
		if got := w.get(t, hostarch.Addr(all+uintptr(i)*page), 1)[0]; got != want {
			t.Errorf("page %d: got %d, want %d", i, got, want)
		}
	}
	if got := w.get(t, hostarch.Addr(private), 1)[0]; got != 9 {
		t.Errorf("private COW byte = %d, want 9", got)
	}
}

func TestMadviseRemoveSharedAnonymous(t *testing.T) {
	w := newSxFixture(t, false).a
	page := uintptr(hostarch.PageSize)
	addr := w.memoryCall(t, Mmap, nil, 0, 3*page, linux.PROT_READ|linux.PROT_WRITE, linux.MAP_SHARED|linux.MAP_ANONYMOUS, 0, 0)
	w.put(t, hostarch.Addr(addr), []byte{5})
	w.put(t, hostarch.Addr(addr+2*page), []byte{7})
	w.memoryCall(t, Madvise, nil, addr, 0, linux.MADV_REMOVE)
	w.memoryCall(t, Madvise, linuxerr.EINVAL, addr+1, page, linux.MADV_REMOVE)
	w.memoryCall(t, Madvise, linuxerr.EINVAL, addr, ^uintptr(0), linux.MADV_REMOVE)
	w.memoryCall(t, Mlock, nil, addr, page)
	w.memoryCall(t, Madvise, linuxerr.EINVAL, addr, page, linux.MADV_REMOVE)
	if got := w.get(t, hostarch.Addr(addr), 1)[0]; got != 5 {
		t.Fatalf("failed advice changed first page to %d", got)
	}
	w.memoryCall(t, Munlock, nil, addr, page)
	w.munmap(t, hostarch.Addr(addr+page), uint64(page))
	w.memoryCall(t, Madvise, linuxerr.ENOMEM, addr, 3*page, linux.MADV_REMOVE)
	for _, p := range []uintptr{addr, addr + 2*page} {
		if got := w.get(t, hostarch.Addr(p), 1)[0]; got != 0 {
			t.Errorf("page beside gap still contains %d", got)
		}
	}
}

func TestMemfdPunchAndSeal(t *testing.T) {
	w := newSxFixture(t, false).a
	page := uintptr(hostarch.PageSize)
	w.put(t, w.scratch, []byte("sealed\x00"))
	fd := w.memoryCall(t, MemfdCreate, nil, uintptr(w.scratch), linux.MFD_ALLOW_SEALING)
	const punch = linux.FALLOC_FL_PUNCH_HOLE | linux.FALLOC_FL_KEEP_SIZE
	w.memoryCall(t, fallocateXplat, nil, fd, linux.FALLOC_FL_KEEP_SIZE, 0, 2*page)
	w.memoryCall(t, Ftruncate, nil, fd, page)
	addr := w.memoryCall(t, Mmap, nil, 0, page, linux.PROT_READ|linux.PROT_WRITE, linux.MAP_SHARED, fd, 0)
	w.put(t, hostarch.Addr(addr), []byte("abcde"))
	w.memoryCall(t, fallocateXplat, nil, fd, punch, 1, 3)
	if got := w.get(t, hostarch.Addr(addr), 5); !bytes.Equal(got, []byte("a\x00\x00\x00e")) {
		t.Fatalf("partial punch returned %q", got)
	}
	w.munmap(t, hostarch.Addr(addr), uint64(page))
	w.memoryCall(t, Fcntl, nil, fd, linux.F_ADD_SEALS, linux.F_SEAL_WRITE)
	w.memoryCall(t, fallocateXplat, linuxerr.EPERM, fd, punch, 0, page)
	addr = w.memoryCall(t, Mmap, nil, 0, page, linux.PROT_READ, linux.MAP_SHARED, fd, 0)
	w.memoryCall(t, Madvise, linuxerr.EACCES, addr, page, linux.MADV_REMOVE)
	if got := w.get(t, hostarch.Addr(addr), 1)[0]; got != 'a' {
		t.Fatalf("sealed byte = %d, want 'a'", got)
	}
}

func TestMemfdFutureWriteSealKeepsExistingMapping(t *testing.T) {
	w := newSxFixture(t, false).a
	page := uintptr(hostarch.PageSize)
	w.put(t, w.scratch, []byte("future\x00"))
	fd := w.memoryCall(t, MemfdCreate, nil, uintptr(w.scratch), linux.MFD_ALLOW_SEALING)
	w.memoryCall(t, Ftruncate, nil, fd, page)
	const rw = linux.PROT_READ | linux.PROT_WRITE
	addr := w.memoryCall(t, Mmap, nil, 0, page, rw, linux.MAP_SHARED, fd, 0)
	w.memoryCall(t, Fcntl, nil, fd, linux.F_ADD_SEALS, linux.F_SEAL_FUTURE_WRITE)
	w.memoryCall(t, Mmap, linuxerr.EPERM, 0, page, rw, linux.MAP_SHARED, fd, 0)
	w.memoryCall(t, fallocateXplat, linuxerr.EPERM, fd, linux.FALLOC_FL_KEEP_SIZE|linux.FALLOC_FL_PUNCH_HOLE, 0, page)
	w.memoryCall(t, Madvise, linuxerr.EPERM, addr, page, linux.MADV_REMOVE)
	w.put(t, hostarch.Addr(addr), []byte{42})
	alias := w.memoryCall(t, Mmap, nil, 0, page, linux.PROT_READ, linux.MAP_SHARED, fd, 0)
	w.memoryCall(t, Mprotect, linuxerr.EACCES, alias, page, rw)
	if got := w.get(t, hostarch.Addr(alias), 1)[0]; got != 42 {
		t.Fatalf("new reader saw %d, want the existing mapping's write", got)
	}
}

func TestIOUringRemoveSharedFile(t *testing.T) {
	runRingTest(t, "remove-shared", 0, func(r *ringRig) error {
		fd, err := openTmpfsFileFD(r.task, "/shared", linux.O_CREAT|linux.O_RDWR)
		if err != nil {
			return err
		}
		page := uintptr(hostarch.PageSize)
		if err := r.expect("allocate", fallocateSQE(fd, 0, uint64(page), 0), 0); err != nil {
			return err
		}
		addr, _, err := Mmap(r.task, 0, arch.SyscallArguments{{}, {Value: page}, {Value: linux.PROT_READ | linux.PROT_WRITE}, {Value: linux.MAP_SHARED}, {Value: uintptr(fd)}})
		if err != nil {
			return err
		}
		for _, sqe := range []rawIOUringSQE{
			madviseSQE(hostarch.Addr(addr), uint32(page), linux.MADV_REMOVE),
			withAsync(madviseSQE(hostarch.Addr(addr), uint32(page), linux.MADV_REMOVE)),
			fallocateSQE(fd, 0, uint64(page), linux.FALLOC_FL_PUNCH_HOLE|linux.FALLOC_FL_KEEP_SIZE),
		} {
			if _, err := r.task.CopyOutBytes(hostarch.Addr(addr), []byte("dirty")); err != nil {
				return err
			}
			if err := r.expect("worker removes page", sqe, 0); err != nil {
				return err
			}
			if err := expectUserBytes(r.task, "shared file", uint64(addr), "\x00\x00\x00\x00\x00"); err != nil {
				return err
			}
		}
		if _, err := r.task.CopyOutBytes(hostarch.Addr(addr), []byte("again")); err != nil {
			return err
		}
		// The successor runs after the first request finishes off-task.
		chain := []rawIOUringSQE{
			{opcode: linux.IORING_OP_NOP, flags: linux.IOSQE_ASYNC | linux.IOSQE_IO_LINK, userData: 11},
			withUserData(madviseSQE(hostarch.Addr(addr), uint32(page), linux.MADV_REMOVE), 12),
		}
		if err := r.expectBatch("linked remove", chain, map[uint64]int32{11: 0, 12: 0}); err != nil {
			return err
		}
		if err := expectUserBytes(r.task, "linked remove", uint64(addr), "\x00\x00\x00\x00\x00"); err != nil {
			return err
		}
		return expectFileSize(r.task, "punch preserved size", fd, uint64(page))
	})
}
