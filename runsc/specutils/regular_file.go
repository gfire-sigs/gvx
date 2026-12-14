//go:build linux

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

package specutils

import (
	"fmt"
	"os"

	"z.gfire.dev/gvx/internal/xsys/unix"
	"z.gfire.dev/gvx/pkg/cleanup"
)

// OpenAndTruncateRegularFile opens the regular file at path for writing and
// truncates it to zero length. If the file does not exist, it creates the
// file with mode perm (before umask).
//
// It returns an error if the last component of path is a symbolic link, or if
// the opened file is not a regular file. It does not block if path is a FIFO.
// Each error that it returns is an *os.PathError.
func OpenAndTruncateRegularFile(path string, perm os.FileMode) (*os.File, error) {
	// O_NOFOLLOW makes open(2) fail with ELOOP if the last component of path
	// is a symbolic link. O_TRUNC truncates only regular files.
	// O_NONBLOCK makes open(2) return immediately if path is a FIFO.
	// O_NOCTTY prevents acquiring a controlling terminal if path is a TTY.
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_TRUNC|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_NOCTTY, perm)
	if err != nil {
		return nil, err
	}
	cu := cleanup.Make(func() { _ = f.Close() })
	defer cu.Clean()

	fi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		return nil, &os.PathError{Op: "open", Path: path, Err: fmt.Errorf("not a regular file (mode %v)", fi.Mode())}
	}
	// O_NONBLOCK was only for open(2). Clear it so that the file description
	// is in the default blocking mode.
	if err := unix.SetNonblock(int(f.Fd()), false); err != nil {
		return nil, &os.PathError{Op: "fcntl", Path: path, Err: err}
	}
	cu.Release()
	return f, nil
}
