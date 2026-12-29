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

package drop

import (
	"errors"
	"io/fs"
	"slices"
	"strings"
	"testing"
	"testing/fstest"
)

// folder is a dropped folder.
var folder = &fstest.MapFile{Mode: fs.ModeDir | 0o755}

// entries is a small form of the file system that ggwd makes for a drop. The user dropped
// each entry of the map. The other folders are only on the way to an entry.
type entries fstest.MapFS

// Open opens a file or a folder. Only a dropped entry has a path on this computer.
func (e entries) Open(name string) (fs.File, error) {
	f, err := fstest.MapFS(e).Open(name)
	if err != nil || e[name] == nil {
		return f, err
	}
	return entry{f}, nil
}

// entry is an open entry that the user dropped.
type entry struct{ fs.File }

func (entry) AbsPath() string { return `C:\folder` }

// texts returns an entry for each path. The content is the path.
func texts(paths ...string) entries {
	e := entries{}
	for _, p := range paths {
		e[p] = &fstest.MapFile{Data: []byte(p)}
	}
	return e
}

// with returns e and the entry f with the path name.
func (e entries) with(name string, f *fstest.MapFile) entries {
	e[name] = f
	return e
}

func TestWalk(t *testing.T) {
	t.Parallel()
	long := strings.Repeat("a", 240)
	for _, tt := range []struct {
		name    string
		dropped fs.FS
		want    []File
	}{
		{
			"two folders", texts("a/note.txt", "b/note.txt"),
			[]File{{Name: "note.txt", path: "a/note.txt"}, {Name: "note.txt", path: "b/note.txt"}},
		},
		{
			"two volumes", texts("C:/tmp/one.txt", "D:/git/go.mod"),
			[]File{{Name: "one.txt", path: "C:/tmp/one.txt"}, {Name: "go.mod", path: "D:/git/go.mod"}},
		},
		{
			"a folder and a file", texts("note.txt", "sub/inside.txt").with("sub", folder),
			[]File{{Name: "note.txt", path: "note.txt"}, {Name: "sub", Err: errNotFile, path: "sub"}},
		},
		{"the root of a volume", entries{}, nil},
		{"the longest name", texts(long), []File{{Name: long, path: long}}},
		{"a long name", texts(long + "a"), []File{{Name: long + "a", Err: errName, path: long + "a"}}},
		{"a control character", texts("a\nb"), []File{{Name: "a\nb", Err: errName, path: "a\nb"}}},
		{"a backslash", texts(`a\b`), []File{{Name: `a\b`, Err: errName, path: `a\b`}}},
		{"a reserved staging name", texts(".gvx-import-0123456789abcdef"), []File{{Name: ".gvx-import-0123456789abcdef", Err: errName, path: ".gvx-import-0123456789abcdef"}}},
		{"a long name of an APK file", texts(long + ".apk"), []File{{Name: long + ".apk", Err: errName, path: long + ".apk"}}},
		{
			"a lost file and the files after it",
			lostFiles{},
			[]File{{Name: "a.txt", path: "a.txt"}, {Name: "b.txt", Err: fs.ErrNotExist}, {Err: errAfterLost}, {Err: errAfterLost}},
		},
		{"a FIFO", unopened{t, "pipe", texts("a", "pipe").with("pipe", &fstest.MapFile{Mode: fs.ModeNamedPipe})}, []File{{Name: "a", path: "a"}, {Name: "pipe", Err: errNotFile}}},
		{"a locked file", lockedFile{texts("a.txt")}, []File{{Name: "a.txt", Err: fs.ErrPermission}}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if got := Walk(tt.dropped); !slices.Equal(got, tt.want) {
				t.Errorf("the entries are %q, want %q", got, tt.want)
			}
		})
	}
}

func TestWalkRejectsMalformedDirEntries(t *testing.T) {
	t.Parallel()
	for _, name := range []string{"", ".", "..", "/", "sub/note.txt"} {
		dropped := &renamedFiles{entries: texts("note.txt"), name: name}
		want := []File{{Name: name, Err: errName}}
		if got := Walk(dropped); !slices.Equal(got, want) {
			t.Errorf("Walk with directory entry %q returned %+v, want %+v", name, got, want)
		}
	}
}

type renamedFiles struct {
	entries
	name   string
	opened bool
}

func (f *renamedFiles) Open(name string) (fs.File, error) {
	if f.opened {
		return nil, fs.ErrInvalid
	}
	f.opened = true
	file, err := f.entries.Open(name)
	if err != nil {
		return nil, err
	}
	return renamedDir{file.(fs.ReadDirFile), f.name}, nil
}

type renamedDir struct {
	fs.ReadDirFile
	name string
}

func (d renamedDir) ReadDir(n int) ([]fs.DirEntry, error) {
	list, err := d.ReadDirFile.ReadDir(n)
	if err == nil && len(list) != 0 {
		list[0] = renamedEntry{list[0], d.name}
	}
	return list, err
}

type renamedEntry struct {
	fs.DirEntry
	name string
}

func (e renamedEntry) Name() string { return e.name }

// unopened is a file system with the entry name that nobody can open.
type unopened struct {
	t    *testing.T
	name string
	entries
}

func (u unopened) Open(name string) (fs.File, error) {
	if name == u.name {
		u.t.Errorf("the walk opens %s", name)
	}
	return u.entries.Open(name)
}

// lostFiles is the file system of ggwd with the files a.txt, b.txt, c.txt, and d.txt, after
// the user removed b.txt.
type lostFiles struct{}

func (lostFiles) Open(name string) (fs.File, error) {
	f, err := texts("a.txt", "b.txt", "c.txt", "d.txt").Open(name)
	if name != "." {
		return f, err
	}
	return lostFolder{f.(fs.ReadDirFile)}, err
}

// lostFolder has no entry from the first lost file on, as the folder of ggwd.
type lostFolder struct{ fs.ReadDirFile }

func (f lostFolder) ReadDir(n int) ([]fs.DirEntry, error) {
	list, err := f.ReadDirFile.ReadDir(n)
	if err != nil || len(list) != 4 {
		return nil, errors.New("the folder must have four files")
	}
	return []fs.DirEntry{list[0], nil, nil, nil}, &fs.PathError{Op: "stat", Path: "C:/folder/b.txt", Err: fs.ErrNotExist}
}

// lockedFile is a file system with files that do not open.
type lockedFile struct{ entries }

func (l lockedFile) Open(name string) (fs.File, error) {
	if name == "." {
		return l.entries.Open(name)
	}
	return nil, &fs.PathError{Op: "open", Path: "C:/folder/" + name, Err: fs.ErrPermission}
}
