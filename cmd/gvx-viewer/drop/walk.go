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
	"path"
	"path/filepath"
	"strings"
	"unicode"
)

// maxName is the size of the longest name in bytes. Android allows 255 bytes, and the guest
// can add a number to the name.
const maxName = 240

// The reasons why an entry cannot go to the guest.
var (
	errNotFile = errors.New("a drop sends only files")
	// errAfterLost has no name of a file, because ggwd does not tell it.
	errAfterLost = errors.New("a file before it is missing")
	errName      = errors.New("the name has more than 240 bytes, a control character, or a backslash")
)

// File is an entry that the user dropped.
type File struct {
	Name string // empty for an entry after a missing file
	Err  error  // why the entry cannot go to the guest, or nil
	path string // the path in the dropped file system
}

// Walk returns the entries that the user dropped, in the order of the file system.
//
// The file system of ggwd also has the folders on the way to a dropped entry. Only a
// dropped entry has a path on this computer when it is open. Walk reads the entries of
// each other folder, but it does not read a dropped folder.
//
// When a dropped file is missing, ggwd gives no entry for it and for each later entry of its
// folder. Walk returns one File for each missing entry. Only the first one has a name,
// because ggwd tells no other name. A folder on the way is one entry, so all its files count
// as one.
func Walk(dropped fs.FS) []File { return walk(dropped, ".") }

// walk returns the dropped entry with the path name, or the dropped entries below that path.
func walk(dropped fs.FS, name string) []File {
	f, err := dropped.Open(name)
	if err != nil {
		return []File{{Name: path.Base(name), Err: hostError(err)}}
	}
	defer f.Close()
	if _, ok := f.(interface{ AbsPath() string }); ok { // ggwd.AbsPather
		return []File{{Name: path.Base(name), Err: validate(f, path.Base(name)), path: name}}
	}
	dir, ok := f.(fs.ReadDirFile)
	if !ok {
		return []File{{Name: path.Base(name), Err: errNotFile}}
	}
	var files []File
	list, err := dir.ReadDir(-1)
	nameless := -1 // the first entry without a DirEntry has its name in err
	for _, e := range list {
		switch {
		case e == nil:
			nameless++
		case !e.IsDir() && !e.Type().IsRegular(): // the open of a FIFO can wait without an end
			files = append(files, File{Name: e.Name(), Err: errNotFile})
		default:
			files = append(files, walk(dropped, path.Join(name, e.Name()))...)
		}
	}
	if err == nil {
		return files
	}
	first := File{Name: path.Base(name), Err: hostError(err)}
	if e, ok := errors.AsType[*fs.PathError](err); ok {
		first.Name = filepath.Base(e.Path)
	}
	files = append(files, first)
	for range nameless {
		files = append(files, File{Err: errAfterLost})
	}
	return files
}

// validate returns the reason why the open entry f with the name name cannot go to the
// guest, or nil.
func validate(f fs.File, name string) error {
	info, err := f.Stat()
	switch {
	case err != nil:
		return hostError(err)
	case !info.Mode().IsRegular():
		return errNotFile
	case len(name) > maxName || strings.Contains(name, `\`) || strings.ContainsFunc(name, unicode.IsControl):
		return errName
	}
	return nil
}

// hostError returns the reason of err without the path of the file, because a long path
// hides the reason in the title.
func hostError(err error) error {
	if e, ok := errors.AsType[*fs.PathError](err); ok {
		return e.Err
	}
	return err
}
