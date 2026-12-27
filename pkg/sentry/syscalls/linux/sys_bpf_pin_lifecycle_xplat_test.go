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
	"strings"
	"testing"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
)

// TestBPFPinLongPathIsENAMETOOLONG verifies that a path of PATH_MAX bytes without a
// zero byte gives ENAMETOOLONG in both pin commands.
func TestBPFPinLongPathIsENAMETOOLONG(t *testing.T) {
	f := newBPFPinFixture(t)
	w := f.a
	lay := bpfTestLayoutOf(w)
	fd := bpfTestCreateMap(t, w, lay, bpfPinHashAttr("long"))

	long := "/bpf/" + strings.Repeat("a", linux.PATH_MAX-len("/bpf/"))
	bpfWantErr(t, "pin of a path of PATH_MAX bytes", bpfTestPin(t, w, fd, long), linuxerr.ENAMETOOLONG)
	_, err := bpfTestGet(t, w, long, 0)
	bpfWantErr(t, "get of a path of PATH_MAX bytes", err, linuxerr.ENAMETOOLONG)
	bpfClose(t, w, fd)
}

// TestBPFPinUnmountDropsObjects verifies that unmount of a bpffs drops the reference of
// each pinned object. An object that an open descriptor holds stays until the descriptor
// closes. The table holds no object after the last descriptor closes.
func TestBPFPinUnmountDropsObjects(t *testing.T) {
	f := newBPFPinFixture(t)
	w := f.a
	lay := bpfTestLayoutOf(w)

	held := bpfTestCreateMap(t, w, lay, bpfPinHashAttr("umh"))
	bpfWantErr(t, "pin held", bpfTestPin(t, w, held, "/bpf/umh"), nil)
	get, err := bpfTestGet(t, w, "/bpf/umh", 0)
	bpfWantErr(t, "get", err, nil)
	bpfClose(t, w, held)

	free := bpfTestCreateMap(t, w, lay, bpfPinHashAttr("umf"))
	bpfWantErr(t, "pin free", bpfTestPin(t, w, free, "/bpf/umf"), nil)
	bpfClose(t, w, free)
	if _, n := bpfUsage(f); n != 2 {
		t.Fatalf("before unmount: %d objects, want 2", n)
	}

	bpfWantErr(t, "unmount", bpfPinDo(f, func(task *kernel.Task) error {
		return f.vfsObj.UmountAt(task, f.creds, bpfPinPop(f, "/bpf"), &vfs.UmountOptions{})
	}), nil)
	if _, n := bpfUsage(f); n != 1 {
		t.Fatalf("after unmount: %d objects, want 1 held by the open descriptor", n)
	}
	bpfWantErr(t, "stat of a name after unmount", bpfPinStatErr(f, "/bpf/umh"), linuxerr.ENOENT)

	bpfClose(t, w, get)
	bpfWantEmpty(t, f)
}
