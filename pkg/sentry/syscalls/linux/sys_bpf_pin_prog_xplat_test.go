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
	"testing"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/sentry/bpfmap"
)

// bpfTestProgInfoID returns the identifier in the info of the program descriptor fd. It
// runs BPF_OBJ_GET_INFO_BY_FD with a buffer of the program info size, and it reads the
// identifier at offset 4 of the info.
func bpfTestProgInfoID(t *testing.T, w *sxWorker, lay bpfTestLayout, fd int32) uint32 {
	t.Helper()
	_, err := bpfTestRun(t, w, lay, linux.BPF_OBJ_GET_INFO_BY_FD, bpfTestInfoAttr(fd, 232, lay.info))
	bpfWantErr(t, "info of a program", err, nil)
	return bpfTestU32(t, w, lay.info+4)
}

// bpfTestAccess returns whether the file of descriptor fd is readable, and whether it is
// writable. It drops the file reference that it takes.
func bpfTestAccess(t *testing.T, w *sxWorker, fd int32) (bool, bool) {
	t.Helper()
	file := bpfFile(w, fd)
	if file == nil {
		t.Fatalf("descriptor %d is missing", fd)
	}
	defer file.DecRef(w.f.sctx)
	return file.IsReadable(), file.IsWritable()
}

// TestBPFPinProgramGetFlags verifies that BPF_OBJ_GET of a pinned program accepts the
// flags 0, BPF_F_RDONLY, and BPF_F_WRONLY. Each descriptor names the program, and it has
// read and write access, because the flags select only the permission check of the path.
func TestBPFPinProgramGetFlags(t *testing.T) {
	f := newBPFPinFixture(t)
	w := f.a
	lay := bpfTestLayoutOf(w)
	progFD := bpfTestLoad(t, w, lay, 1, "gprog")
	progID := bpfTestProgInfoID(t, w, lay, progFD)
	bpfWantErr(t, "pin program", bpfTestPin(t, w, progFD, "/bpf/gprog"), nil)

	for _, flags := range []uint32{0, bpfmap.FlagRDOnly, bpfmap.FlagWROnly} {
		fd, err := bpfTestGet(t, w, "/bpf/gprog", flags)
		bpfWantErr(t, "get of a program", err, nil)
		if got := bpfTestProgInfoID(t, w, lay, fd); got != progID {
			t.Errorf("get with flags %#x: info id = %d, want %d", flags, got, progID)
		}
		readable, writable := bpfTestAccess(t, w, fd)
		if !readable || !writable {
			t.Errorf("get with flags %#x: readable = %t, writable = %t, want both", flags, readable, writable)
		}
		bpfClose(t, w, fd)
	}
}

// TestBPFPinProgramGetPermission verifies that the access check of BPF_OBJ_GET of a
// program uses the access types of the flags. A caller without the permission gets
// EACCES. Both access flags still give EINVAL.
func TestBPFPinProgramGetPermission(t *testing.T) {
	f := newBPFPinFixture(t)
	w := f.a
	lay := bpfTestLayoutOf(w)
	progFD := bpfTestLoad(t, w, lay, 1, "pperm")
	bpfWantErr(t, "pin program", bpfTestPin(t, w, progFD, "/bpf/pperm"), nil)

	u := f.newUserWorker(t, 1000)
	for _, flags := range []uint32{0, bpfmap.FlagRDOnly, bpfmap.FlagWROnly} {
		_, err := bpfTestGet(t, u, "/bpf/pperm", flags)
		bpfWantErr(t, "get of a program without the permission", err, linuxerr.EACCES)
	}
	_, err := bpfTestGet(t, u, "/bpf/pperm", bpfmap.FlagRDOnly|bpfmap.FlagWROnly)
	bpfWantErr(t, "get of a program with both access flags", err, linuxerr.EINVAL)
}
