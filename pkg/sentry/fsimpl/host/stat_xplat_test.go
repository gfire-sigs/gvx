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

//go:build linux || darwin

package host

import (
	"os"
	"testing"

	"z.gfire.dev/gvx/internal/xsys/unix"
	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
)

func TestImportedFDStat(t *testing.T) {
	f, err := os.CreateTemp(t.TempDir(), "file")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if err := f.Truncate(123); err != nil {
		t.Fatal(err)
	}
	i := inode{hostFD: int(f.Fd()), ino: 42, devMinor: 17}
	i.virtualOwner.enabled = true
	i.virtualOwner.mu.Lock()
	i.virtualOwner.mode.Store(linux.S_IFREG | 0o640)
	i.virtualOwner.setIDsLocked(linux.STATX_UID|linux.STATX_GID, 1234, 4567)
	i.virtualOwner.mu.Unlock()
	ctx := context.Background()
	opts := vfs.StatOptions{Mask: linux.STATX_BASIC_STATS}
	st, err := i.Stat(ctx, nil, opts)
	if err != nil {
		t.Fatal(err)
	}
	if st.Size != 123 || st.Ino != 42 || st.DevMinor != 17 || st.DevMajor != linux.UNNAMED_MAJOR || st.UID != 1234 || st.GID != 4567 || st.Mode != linux.S_IFREG|0o640 {
		t.Errorf("imported file metadata = %+v", st)
	}
	i.hostFD = -1
	if _, err := i.Stat(ctx, nil, opts); err != linuxerr.EBADF {
		t.Errorf("invalid fd: got %v, want EBADF", err)
	}
}

func TestImportedPipe(t *testing.T) {
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	defer w.Close()
	out := inode{hostFD: int(w.Fd())}
	st, err := out.Stat(context.Background(), nil, vfs.StatOptions{Mask: linux.STATX_BASIC_STATS})
	if err != nil || st.Mode&linux.S_IFMT != linux.S_IFIFO {
		t.Fatalf("stat on output pipe: mode=%#o, err=%v", st.Mode, err)
	}
	fd := int(r.Fd())
	if err := unix.SetNonblock(fd, true); err != nil {
		t.Fatal(err)
	}
	var buf [1]byte
	if _, err := unix.Read(fd, buf[:]); !isBlockError(err) {
		t.Errorf("empty nonblocking pipe: %v, want would-block", err)
	}
}
