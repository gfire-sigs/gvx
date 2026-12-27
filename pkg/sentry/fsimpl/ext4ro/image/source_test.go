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
	"errors"
	"strings"
	"testing"
)

// errSource is the error that failingSource returns.
var errSource = errors.New("source failed")

// failingSource serves the bytes of img. A read that ends past failFrom returns errSource.
type failingSource struct {
	img      []byte
	failFrom int64
}

func (s *failingSource) ReadAt(p []byte, off int64) (int, error) {
	if off+int64(len(p)) > s.failFrom {
		return 0, errSource
	}
	return copy(p, s.img[off:]), nil
}

// shortSource serves the bytes of img. A read that ends past shortFrom returns one byte less
// than it asked for, and no error.
type shortSource struct {
	img       []byte
	shortFrom int64
}

func (s *shortSource) ReadAt(p []byte, off int64) (int, error) {
	if off+int64(len(p)) > s.shortFrom && len(p) > 0 {
		return copy(p[:len(p)-1], s.img[off:]), nil
	}
	return copy(p, s.img[off:]), nil
}

// TestImageSourceErrorIsReturnedUnwrapped verifies that an error of the Source reaches the
// caller unchanged, when Open or a later read receives it.
func TestImageSourceErrorIsReturnedUnwrapped(t *testing.T) {
	img := loadImage(t, "default4k")
	size := int64(len(img))
	t.Run("superblock read", func(t *testing.T) {
		_, err := Open(&failingSource{img: img, failFrom: 0}, size)
		if err != errSource {
			t.Errorf("Open error %v, want errSource itself", err)
		}
	})
	t.Run("inode read", func(t *testing.T) {
		// The reads up to byte 8192 succeed. They are the superblock and the group descriptor block.
		m, err := Open(&failingSource{img: img, failFrom: 8192}, size)
		if err != nil {
			t.Fatalf("Open: %v", err)
		}
		_, err = m.Inode(RootInode)
		if err != errSource {
			t.Errorf("Inode error %v, want errSource itself", err)
		}
	})
}

// TestImageSourceShortReadIsCorrupt verifies that a short read without an error is corrupt.
func TestImageSourceShortReadIsCorrupt(t *testing.T) {
	img := loadImage(t, "default4k")
	size := int64(len(img))
	wantShort := func(t *testing.T, err error) {
		t.Helper()
		if !errors.Is(err, ErrCorrupt) || err == nil || !strings.Contains(err.Error(), "source ends at") {
			t.Errorf("error %v, want ErrCorrupt with \"source ends at\"", err)
		}
	}
	t.Run("superblock read", func(t *testing.T) {
		_, err := Open(&shortSource{img: img, shortFrom: 0}, size)
		wantShort(t, err)
	})
	t.Run("inode read", func(t *testing.T) {
		m, err := Open(&shortSource{img: img, shortFrom: 8192}, size)
		if err != nil {
			t.Fatalf("Open: %v", err)
		}
		_, err = m.Inode(RootInode)
		wantShort(t, err)
	})
}
