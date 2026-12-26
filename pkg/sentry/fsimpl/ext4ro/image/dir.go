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

package image

import (
	"bytes"
	"fmt"
)

// Directory record layout and limits.
const (
	// dirRecordHeader is the size of the fixed part of a directory record.
	dirRecordHeader = 8
	// maxDirBytes is the largest directory that ReadDir reads.
	maxDirBytes = 16 << 20
	// maxDirEntries is the most records with an inode that ReadDir accepts in one
	// directory. The count includes "." and "..".
	maxDirEntries = 65536
)

// Dirent is one entry of a directory.
type Dirent struct {
	// Inode is the inode number of the entry.
	Inode uint32
	// Type is the file type byte of the directory record.
	Type uint8
	// Name is the name of the entry.
	Name string
}

// ReadDir returns the entries of a directory, without "." and "..". It reads one block
// at a time, and it reads at most maxDirBytes of the directory. The directories that one
// Image reads hold at most the size of the image in bytes. A valid image gives each
// directory its own blocks, so ReadDir gives ErrCorrupt for a read that passes the size.
func (m *Image) ReadDir(i *Inode) ([]Dirent, error) {
	if i.Mode&modeTypeMask != modeDir {
		return nil, fmt.Errorf("inode %d is not a directory: %w", i.Number, ErrUnsupported)
	}
	bs := uint64(m.blockSize)
	if i.Size%bs != 0 || i.Size > maxDirBytes {
		return nil, fmt.Errorf("directory %d of %d bytes: %w", i.Number, i.Size, ErrCorrupt)
	}
	// The budget is charged before the read, so a refused read reads no block.
	if m.dirBytes.Add(int64(i.Size)) > m.size {
		return nil, fmt.Errorf("directories read past the image size of %d bytes at directory %d: %w",
			m.size, i.Number, ErrCorrupt)
	}
	var out []Dirent
	seen := make(map[string]struct{})
	buf := make([]byte, bs)
	lb := uint64(0)
	err := m.scanRuns(i, 0, i.Size/bs, func(run extentRun) error {
		if run.kind != runData {
			return fmt.Errorf("directory %d block %d is a hole: %w", i.Number, lb, ErrCorrupt)
		}
		for j := range run.count {
			if err := m.readBlock(run.start+j, buf); err != nil {
				return err
			}
			if err := m.parseDirBlock(buf, seen, &out); err != nil {
				return err
			}
			lb++
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// parseDirBlock appends the entries of one directory block to out. It adds every name to
// seen, so that a duplicate name in another block is found too.
func (m *Image) parseDirBlock(b []byte, seen map[string]struct{}, out *[]Dirent) error {
	for off := 0; off < len(b); {
		recLen, err := dirRecordLen(b, off)
		if err != nil {
			return err
		}
		rec := b[off : off+recLen]
		ino := le32(rec)
		if ino == 0 {
			// A record without an inode holds no entry. It is a hash index node,
			// a deleted record, or the checksum tail.
			off += recLen
			continue
		}
		key, err := dirRecordName(rec, off)
		if err != nil {
			return err
		}
		if ino > m.inodes {
			return fmt.Errorf("directory record at offset %d names inode %d of %d: %w",
				off, ino, m.inodes, ErrCorrupt)
		}
		if _, dup := seen[key]; dup {
			return fmt.Errorf("duplicate directory name at offset %d: %w", off, ErrCorrupt)
		}
		if len(seen) >= maxDirEntries {
			return fmt.Errorf("directory has more than %d entries: %w", maxDirEntries, ErrUnsupported)
		}
		seen[key] = struct{}{}
		if key != "." && key != ".." {
			*out = append(*out, Dirent{Inode: ino, Type: rec[7], Name: key})
		}
		off += recLen
	}
	return nil
}

// dirRecordLen returns the length of the record at offset off of the directory block b. The
// record holds at least its header, and it ends inside the block.
func dirRecordLen(b []byte, off int) (int, error) {
	if len(b)-off < dirRecordHeader {
		return 0, fmt.Errorf("directory block ends inside the record at offset %d: %w", off, ErrCorrupt)
	}
	recLen := int(le16(b[off+4:]))
	if recLen < dirRecordHeader {
		return 0, fmt.Errorf("directory record length %d below %d at offset %d: %w",
			recLen, dirRecordHeader, off, ErrCorrupt)
	}
	if recLen%4 != 0 {
		return 0, fmt.Errorf("directory record length %d is not a multiple of 4 at offset %d: %w",
			recLen, off, ErrCorrupt)
	}
	if recLen > len(b)-off {
		return 0, fmt.Errorf("directory record of %d bytes at offset %d runs past the block: %w",
			recLen, off, ErrCorrupt)
	}
	return recLen, nil
}

// dirRecordName returns the name of the record rec. The record starts at offset off of its
// block. The name lies inside the record, and it has no slash and no zero byte.
func dirRecordName(rec []byte, off int) (string, error) {
	nameLen := int(rec[6])
	if nameLen == 0 {
		return "", fmt.Errorf("directory name length zero at offset %d: %w", off, ErrCorrupt)
	}
	if dirRecordHeader+nameLen > len(rec) {
		return "", fmt.Errorf("directory name of %d bytes exceeds its record of %d bytes at offset %d: %w",
			nameLen, len(rec), off, ErrCorrupt)
	}
	name := rec[dirRecordHeader : dirRecordHeader+nameLen]
	if bytes.IndexByte(name, '/') >= 0 {
		return "", fmt.Errorf("directory name at offset %d contains a slash: %w", off, ErrCorrupt)
	}
	if bytes.IndexByte(name, 0) >= 0 {
		return "", fmt.Errorf("directory name at offset %d contains a zero byte: %w", off, ErrCorrupt)
	}
	return string(name), nil
}
