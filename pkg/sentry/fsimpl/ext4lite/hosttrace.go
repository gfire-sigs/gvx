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

package ext4lite

import (
	"errors"

	"z.gfire.dev/gvx/internal/hosttrace"
)

// tracedFile gives each call that changes, orders, or flushes the host file
// to a log of internal/hosttrace. A crash recovery test builds from the log
// the contents that a loss of power can leave. The wrapper is the layer next
// to the host file.
//
// One host write is not in the log. On macOS, EnsureRange writes zeros into
// a range that a punch released, so the range gets blocks again. The bytes
// of the range are zeros before and after that write. The tests compare the
// content of the log with the host file after a run, which finds a call
// that the log does not hold.
type tracedFile struct {
	hostFile
	t *hosttrace.File
}

// traceHostFile returns hf with a log, when a test started one for path.
// Without a log it returns hf, at the cost of one atomic load.
func traceHostFile(hf hostFile, path string) (hostFile, error) {
	t, err := hosttrace.Open(path, func() ([]byte, error) {
		size, err := hf.Size()
		if err != nil {
			return nil, err
		}
		content := make([]byte, size)
		if _, err := hf.ReadAt(content, 0); err != nil {
			return nil, err
		}
		return content, nil
	})
	if err != nil {
		return nil, err
	}
	if t == nil {
		return hf, nil
	}
	return &tracedFile{hostFile: hf, t: t}, nil
}

// WriteAt implements io.WriterAt.
func (f *tracedFile) WriteAt(p []byte, off int64) (int, error) {
	c := f.t.Begin(hosttrace.Write, off, 0, p)
	n, err := f.hostFile.WriteAt(p, off)
	c.End(false, err)
	return n, err
}

// Sync implements hostFile.
func (f *tracedFile) Sync() error {
	c := f.t.Begin(hosttrace.Sync, 0, 0, nil)
	err := f.hostFile.Sync()
	c.End(false, err)
	return err
}

// Barrier implements hostBarrier.
func (f *tracedFile) Barrier() (flushed bool, err error) {
	c := f.t.Begin(hosttrace.Barrier, 0, 0, nil)
	flushed, err = barrierHost(f.hostFile)
	c.End(flushed, err)
	return flushed, err
}

// Truncate implements hostFile.
func (f *tracedFile) Truncate(size int64) error {
	c := f.t.Begin(hosttrace.Truncate, size, 0, nil)
	err := f.hostFile.Truncate(size)
	c.End(false, err)
	return err
}

// grow records a call that can grow the host file to size. The record starts
// before the call, so the log orders it against the calls of other threads.
// The host can grow the file by more than size, and a call that fails can
// still grow it, so the record gets the size that the file has afterwards.
func (f *tracedFile) grow(size int64, call func() error) error {
	c := f.t.Begin(hosttrace.EnsureSize, size, 0, nil)
	err := call()
	if now, sizeErr := f.hostFile.Size(); sizeErr == nil && (now > size || err != nil) {
		c.SetSize(now)
	}
	c.End(false, nil)
	return err
}

// EnsureSize implements hostFile.
func (f *tracedFile) EnsureSize(size int64) error {
	return f.grow(size, func() error { return f.hostFile.EnsureSize(size) })
}

// EnsureRange implements hostFile. The host file grows to the end of the
// range when it is shorter.
func (f *tracedFile) EnsureRange(off, length int64) error {
	if length <= 0 || off < 0 {
		return f.hostFile.EnsureRange(off, length)
	}
	return f.grow(off+length, func() error { return f.hostFile.EnsureRange(off, length) })
}

// PunchHole implements hostFile. The host punches the whole units of its
// granularity inside the range, and it keeps the bytes around them.
func (f *tracedFile) PunchHole(off, length int64) error {
	if isPunchDisabled(f.hostFile) {
		// The host file keeps its bytes then, so the log gets no call.
		return f.hostFile.PunchHole(off, length)
	}
	align := punchGranularityOf(f.hostFile)
	lo := (off + align - 1) / align * align
	hi := (off + length) / align * align
	if off < 0 || lo >= hi {
		return f.hostFile.PunchHole(off, length)
	}
	c := f.t.Begin(hosttrace.PunchHole, lo, hi-lo, nil)
	err := f.hostFile.PunchHole(off, length)
	recorded := err
	if err == nil && isPunchDisabled(f.hostFile) {
		// The host refused this punch and keeps the bytes.
		recorded = errors.ErrUnsupported
	}
	c.End(false, recorded)
	return err
}

// PunchGranularity forwards the host hole-punch alignment granularity.
func (f *tracedFile) PunchGranularity() int64 {
	return punchGranularityOf(f.hostFile)
}

// PunchDisabled forwards the hole-punch state of the host file.
func (f *tracedFile) PunchDisabled() bool {
	return isPunchDisabled(f.hostFile)
}
