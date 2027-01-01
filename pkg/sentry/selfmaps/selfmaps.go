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

// Package selfmaps reads and parses `/proc/self/maps`.
package selfmaps

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"strconv"
	"strings"

	"z.gfire.dev/gvx/internal/xsys/unix"
	"z.gfire.dev/gvx/pkg/gohacks"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/sync"
)

// File reads `/proc/self/maps` through one open file,
// useful for processes that cannot reach procfs by path.
// A nil `*File` is still usable, but opens `/proc/self/maps` by path,
// so it only works when procfs *is* still accessible.
type File struct {
	file *os.File

	// mu serializes `Mappings` calls.
	mu sync.Mutex
}

// Mapping is one parsed line of `/proc/self/maps`.
type Mapping struct {
	// Start is the first address.
	Start uintptr

	// End is the address after the last one.
	End uintptr

	// AccessType is the access that the mapping allows.
	AccessType hostarch.AccessType

	// Shared is false for a private mapping.
	Shared bool

	// Offset is the offset of `Start` in the mapped file.
	Offset uintptr

	// Name is the path of the mapped file, or a name such as `[vdso]`.
	// May be empty.
	// Keeps the whole listing in memory while it is referenced.
	Name string
}

// Open opens `/proc/self/maps`.
// The file keeps listing the address space that the caller has now.
func Open() (*File, error) {
	// `os.Open` adds four system calls for the poller, which refuses the file.
	fd, err := unix.Open("/proc/self/maps", unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NOCTTY|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: "/proc/self/maps", Err: err}
	}
	return &File{file: os.NewFile(uintptr(fd), "/proc/self/maps")}, nil
}

// Mappings returns the current mappings.
// Takes several reads, so a mapping can be missing, repeated or out of order
// if the address space changes during the call.
func (f *File) Mappings() ([]Mapping, error) {
	if f == nil {
		opened, err := Open()
		if err != nil {
			return nil, err
		}
		defer opened.Close()
		return opened.Mappings()
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	buf := bytes.NewBuffer(make([]byte, 0, 16<<10))
	if _, err := buf.ReadFrom(io.NewSectionReader(f.file, 0, math.MaxInt64)); err != nil {
		return nil, err
	}
	return parse(gohacks.StringFromImmutableBytes(buf.Bytes()))
}

// Close closes the open file.
// `Mappings` fails with `os.ErrClosed` after it.
// No-op on a nil `*File`.
func (f *File) Close() error {
	if f == nil {
		return nil
	}
	return f.file.Close()
}

// parse parses the contents of `/proc/self/maps`.
func parse(listing string) ([]Mapping, error) {
	mappings := make([]Mapping, 0, strings.Count(listing, "\n"))
	for line := range strings.Lines(listing) {
		// Fields: address range, permissions, offset, device, inode, name.
		addrs, rest, _ := strings.Cut(strings.TrimSuffix(line, "\n"), " ")
		perms, rest, _ := strings.Cut(rest, " ")
		offsetHex, rest, _ := strings.Cut(rest, " ")
		_, rest, _ = strings.Cut(rest, " ")
		inode, name, _ := strings.Cut(rest, " ")
		startHex, endHex, _ := strings.Cut(addrs, "-")
		start, startErr := strconv.ParseUint(startHex, 16, 64)
		end, endErr := strconv.ParseUint(endHex, 16, 64)
		offset, offsetErr := strconv.ParseUint(offsetHex, 16, 64)
		validPerms := len(perms) == 4 &&
			strings.IndexByte("r-", perms[0]) >= 0 &&
			strings.IndexByte("w-", perms[1]) >= 0 &&
			strings.IndexByte("x-", perms[2]) >= 0 &&
			strings.IndexByte("sp", perms[3]) >= 0
		if startErr != nil || endErr != nil || offsetErr != nil || start >= end || !validPerms || inode == "" {
			return nil, fmt.Errorf("malformed line in /proc/self/maps: %q", line)
		}
		mappings = append(mappings, Mapping{
			Start: uintptr(start),
			End:   uintptr(end),
			AccessType: hostarch.AccessType{
				Read:    perms[0] == 'r',
				Write:   perms[1] == 'w',
				Execute: perms[2] == 'x',
			},
			Shared: perms[3] == 's',
			Offset: uintptr(offset),
			// The name is padded on the left to a fixed column.
			Name: strings.TrimLeft(name, " "),
		})
	}
	// The file of an address space that no longer exists reads as empty.
	if len(mappings) == 0 {
		return nil, errors.New("no mappings in /proc/self/maps")
	}
	return mappings, nil
}
