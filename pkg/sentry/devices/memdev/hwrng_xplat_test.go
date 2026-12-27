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

package memdev

import (
	"bytes"
	"testing"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
	"z.gfire.dev/gvx/pkg/usermem"
)

func TestHWRandomReadIsAtMost4096BytesPerCall(t *testing.T) {
	fd := &hwRandomFD{}
	n, err := fd.Read(context.Background(), usermem.BytesIOSequence(make([]byte, 10000)), vfs.ReadOptions{})
	if err != nil || n != 4096 {
		t.Errorf("Read of 10000 bytes = %d, %v, want 4096, nil", n, err)
	}
}

func TestHWRandomReadReturnsTheRequestedCount(t *testing.T) {
	fd := &hwRandomFD{}
	n, err := fd.Read(context.Background(), usermem.BytesIOSequence(make([]byte, 100)), vfs.ReadOptions{})
	if err != nil || n != 100 {
		t.Errorf("Read of 100 bytes = %d, %v, want 100, nil", n, err)
	}
	n, err = fd.Read(context.Background(), usermem.BytesIOSequence(nil), vfs.ReadOptions{})
	if err != nil || n != 0 {
		t.Errorf("Read of 0 bytes = %d, %v, want 0, nil", n, err)
	}
}

func TestHWRandomTwoReadsDiffer(t *testing.T) {
	fd := &hwRandomFD{}
	a := make([]byte, 64)
	b := make([]byte, 64)
	if _, err := fd.Read(context.Background(), usermem.BytesIOSequence(a), vfs.ReadOptions{}); err != nil {
		t.Fatalf("first Read: %v", err)
	}
	if _, err := fd.Read(context.Background(), usermem.BytesIOSequence(b), vfs.ReadOptions{}); err != nil {
		t.Fatalf("second Read: %v", err)
	}
	if bytes.Equal(a, b) {
		t.Error("two reads of 64 bytes returned the same bytes")
	}
}

func TestHWRandomWriteReturnsEBADF(t *testing.T) {
	fd := &hwRandomFD{}
	n, err := fd.Write(context.Background(), usermem.BytesIOSequence([]byte("x")), vfs.WriteOptions{})
	if !linuxerr.Equals(linuxerr.EBADF, err) || n != 0 {
		t.Errorf("Write = %d, %v, want 0, EBADF", n, err)
	}
}

func TestHWRandomAccessModeOnlyReadOnlyPasses(t *testing.T) {
	for _, flags := range []uint32{linux.O_RDONLY, linux.O_RDONLY | linux.O_CLOEXEC | linux.O_NONBLOCK} {
		if err := hwRandomAccessError(flags); err != nil {
			t.Errorf("hwRandomAccessError(flags %#o) = %v, want nil", flags, err)
		}
	}
	for _, flags := range []uint32{linux.O_WRONLY, linux.O_RDWR} {
		if err := hwRandomAccessError(flags); !linuxerr.Equals(linuxerr.EINVAL, err) {
			t.Errorf("hwRandomAccessError(flags %#o) = %v, want EINVAL", flags, err)
		}
	}
}

func TestHWRandomOpenRefusesWriteAccessWithEINVAL(t *testing.T) {
	for _, flags := range []uint32{linux.O_WRONLY, linux.O_RDWR} {
		_, err := hwRandomDevice{}.Open(context.Background(), nil, nil, vfs.OpenOptions{Flags: flags})
		if !linuxerr.Equals(linuxerr.EINVAL, err) {
			t.Errorf("Open(flags %#o) = %v, want EINVAL", flags, err)
		}
	}
}

func TestHWRandomRegistrationNumberAndMode(t *testing.T) {
	var vfsObj vfs.VirtualFilesystem
	if err := vfsObj.Init(context.Background()); err != nil {
		t.Fatalf("VirtualFilesystem.Init: %v", err)
	}
	if err := RegisterHWRandom(&vfsObj); err != nil {
		t.Fatalf("RegisterHWRandom: %v", err)
	}
	found := false
	if err := vfsObj.ForEachDevice(func(pathname string, kind vfs.DeviceKind, major, minor uint32, perms uint16) error {
		if pathname != "hw_random" {
			return nil
		}
		found = true
		if kind != vfs.CharDevice || major != 10 || minor != 183 || perms != 0o600 {
			t.Errorf("hw_random is kind %v, %d:%d, mode %#o, want char 10:183, mode 0600", kind, major, minor, perms)
		}
		return nil
	}); err != nil {
		t.Fatalf("ForEachDevice: %v", err)
	}
	if !found {
		t.Error("hw_random is not registered")
	}
}
