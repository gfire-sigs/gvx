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

package panel

import (
	"errors"
	"io/fs"
	"os"
	"runtime"
	"testing"
)

// A file that takes no more bytes, or that does not close, is not complete. A closed file
// gives both errors, as a full disk does.
func TestFileErrors(t *testing.T) {
	dir := t.TempDir()
	out, err := create(dir, "recording-", ".mp4", nil)
	if err != nil {
		t.Fatal(err)
	}
	if fi, err := out.f.Stat(); err != nil || runtime.GOOS != "windows" && fi.Mode().Perm() != 0o600 {
		t.Errorf("the file has the mode %v, want no access for other users; %v", fi.Mode(), err)
	}
	if err := out.f.Close(); err != nil {
		t.Fatal(err)
	}
	if n, err := out.Write([]byte(movie)); n != 0 || !errors.Is(err, fs.ErrClosed) {
		t.Errorf("Write gives %d and the error %v, want 0 and %v", n, err, fs.ErrClosed)
	}
	if path, err := out.finish(nil); path != "" || !errors.Is(err, fs.ErrClosed) {
		t.Errorf("finish gives %q and the error %v, want no path and %v", path, err, fs.ErrClosed)
	}
	if list, err := os.ReadDir(dir); len(list) != 0 || err != nil {
		t.Errorf("the folder has %d files, and the error is %v; want none", len(list), err)
	}
}
