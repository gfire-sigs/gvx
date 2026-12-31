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

package rungvx

import (
	"os"
	"path/filepath"
	"testing"

	"z.gfire.dev/gvx/pkg/gvx/control"
)

// TestServeRPCFSRepeatedWrites verifies that a write obeys the file that the path names now, also after an
// earlier write of the same path.
func TestServeRPCFSRepeatedWrites(t *testing.T) {
	dir := t.TempDir()
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	cfg := rpcfsServeConfig{root: root, written: new(writtenFiles)}
	file, other := filepath.Join(dir, "file"), filepath.Join(dir, "other")
	write := func(offset int64, data string) int {
		return serveRPCFSRequestWithConfig(cfg, control.RPCFSRequest{Op: "write", Path: "/file", Offset: offset, Data: []byte(data)}).Errno
	}
	must := func(errs ...error) {
		t.Helper()
		for _, err := range errs {
			if err != nil {
				t.Fatal(err)
			}
		}
	}
	want := func(path, text string) {
		t.Helper()
		if got, err := os.ReadFile(path); err != nil || string(got) != text {
			t.Errorf("%s has the text (%q, %v), want %q", filepath.Base(path), got, err, text)
		}
	}

	if errno := write(0, "a"); errno != control.LinuxENOENT {
		t.Errorf("a write without the file gives the errno %d, want ENOENT", errno)
	}
	must(os.WriteFile(file, nil, 0o600), os.WriteFile(other, []byte("other"), 0o600))
	for i, data := range []string{"ab", "cd", "ef"} {
		if errno := write(int64(2*i), data); errno != 0 {
			t.Fatalf("the write %d gives the errno %d", i, errno)
		}
	}
	want(file, "abcdef")

	must(os.Rename(file, file+".old"), os.WriteFile(file, []byte("new"), 0o600))
	if errno := write(3, "!"); errno != 0 {
		t.Errorf("a write of a new file with the same name gives the errno %d", errno)
	}
	want(file, "new!")
	want(file+".old", "abcdef")

	must(os.Remove(file), os.Mkdir(file, 0o700))
	if errno := write(0, "a"); errno != control.LinuxEISDIR {
		t.Errorf("a write of a directory gives the errno %d, want EISDIR", errno)
	}
	must(os.Remove(file))
	if errno := write(0, "a"); errno != control.LinuxENOENT {
		t.Errorf("a write after the end of the file gives the errno %d, want ENOENT", errno)
	}
	if known := cfg.written.get("file"); known == nil {
		t.Error("the server does not remember the file")
	}

	t.Run("symlinks", func(t *testing.T) {
		if err := os.Symlink("other", file); err != nil {
			t.Skipf("this user cannot make a symlink: %v", err)
		}
		if errno := write(0, "a"); errno != control.LinuxELOOP {
			t.Errorf("a write of a symlink gives the errno %d, want ELOOP", errno)
		}
		want(other, "other")

		// Only a server that remembers its last write does this write, because it needs no look at the path then.
		must(os.Remove(file), os.WriteFile(file, nil, 0o600))
		if errno := write(0, "one"); errno != 0 {
			t.Errorf("a write gives the errno %d", errno)
		}
		must(os.Rename(file, file+".moved"), os.Symlink("file.moved", file))
		if errno := write(3, " two"); errno != 0 {
			t.Errorf("a write through a symlink to the same file gives the errno %d", errno)
		}
		want(file+".moved", "one two")
	})
}

// TestWrittenFilesLimit verifies that the server forgets files before it remembers too many.
func TestWrittenFilesLimit(t *testing.T) {
	f, err := os.CreateTemp(t.TempDir(), "")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	var w writtenFiles
	for i := range 3 * maxWrittenFiles {
		rel := string(rune('a' + i))
		w.put(rel, f)
		if w.get(rel) == nil || len(w.files) > maxWrittenFiles {
			t.Fatalf("after %d files, the last one is %v of %d", i+1, w.get(rel), len(w.files))
		}
	}
}

// BenchmarkServeRPCFSWrite measures small writes of one file, as a program that copies a file does them.
func BenchmarkServeRPCFSWrite(b *testing.B) {
	dir := b.TempDir()
	root, err := os.OpenRoot(dir)
	if err != nil {
		b.Fatal(err)
	}
	defer root.Close()
	if err := os.WriteFile(filepath.Join(dir, "file"), nil, 0o600); err != nil {
		b.Fatal(err)
	}
	cfg := rpcfsServeConfig{root: root, written: newWrittenFiles()}
	req := control.RPCFSRequest{Op: "write", Path: "/file", Data: make([]byte, 4096)}
	for b.Loop() {
		if errno := serveRPCFSRequestWithConfig(cfg, req).Errno; errno != 0 {
			b.Fatalf("errno %d", errno)
		}
		req.Offset = (req.Offset + 4096) % (1 << 20)
	}
}
