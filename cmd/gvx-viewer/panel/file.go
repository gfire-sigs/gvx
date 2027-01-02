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
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// The start of each PNG file and of each ZIP file.
var (
	pngStart = []byte("\x89PNG\r\n\x1a\n")
	zipStart = []byte("PK\x03\x04")
)

// output is a new file on this computer.
type output struct {
	f     *os.File
	start []byte        // the rest of the bytes that the file must start with
	grew  chan struct{} // gets a signal after a write
}

// create makes the folder dir and a new file in it. The name has prefix and the present
// time. A number after the time keeps the name different from each file that exists. The
// file must start with start. Other users cannot read it, because it can have personal data.
func create(dir, prefix, suffix string, start []byte) (*output, error) {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, err
	}
	base := filepath.Join(dir, prefix+time.Now().Format("20060102-150405"))
	name := base + suffix
	for n := 2; ; n++ {
		f, err := os.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err == nil {
			return &output{f: f, start: start, grew: make(chan struct{}, 1)}, nil
		}
		if !errors.Is(err, fs.ErrExist) {
			return nil, err
		}
		name = fmt.Sprintf("%s-%d%s", base, n, suffix)
	}
}

// Write writes p to the file.
func (o *output) Write(p []byte) (int, error) {
	n := min(len(p), len(o.start))
	if !bytes.Equal(p[:n], o.start[:n]) {
		return 0, o.wrong()
	}
	o.start = o.start[n:]
	select {
	case o.grew <- struct{}{}:
	default:
	}
	return o.f.Write(p)
}

// wrong returns the error for a file with another start.
func (o *output) wrong() error {
	kind := strings.ToUpper(strings.TrimPrefix(filepath.Ext(o.f.Name()), "."))
	return fmt.Errorf("the answer of the guest is not a %s file", kind)
}

// finish closes the file and returns its path. When err is not nil, or when the file is
// not complete, finish removes the file and returns the error.
func (o *output) finish(err error) (string, error) {
	if err == nil && len(o.start) > 0 {
		err = o.wrong()
	}
	if closeErr := o.f.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		os.Remove(o.f.Name())
		return "", err
	}
	return o.f.Name(), nil
}
