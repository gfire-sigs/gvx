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

//go:build linux

package main

import (
	"fmt"
	"os"
	"path/filepath"
	"time"

	"golang.org/x/sys/unix"
)

// Independent Linux uapi constant for fixed files
// (include/uapi/linux/io_uring.h).
const (
	ioSQEFixedFile = 1 << 0
)

func probeWaitCQE(r *probeRing, want uint32) ([]ioUringCQE, error) {
	head := r.cqHead()
	if r.cqTail()-head < want {
		if errno := waitCQETimeout(r, want, 5*time.Second); errno != 0 {
			return nil, fmt.Errorf("enter wait(%d): %w", want, errno)
		}
	}
	out := make([]ioUringCQE, want)
	for i := range want {
		out[i] = r.readCQE(head + i)
	}
	r.setCQHead(head + want)
	return out, nil
}

func probeTempFile(prefix string, content []byte) (int, string, error) {
	dir, err := os.MkdirTemp("", prefix)
	if err != nil {
		return -1, "", err
	}
	p := filepath.Join(dir, "f")
	fd, err := unix.Open(p, unix.O_CREAT|unix.O_RDWR|unix.O_TRUNC, 0o600)
	if err != nil {
		_ = os.RemoveAll(dir)
		return -1, "", err
	}
	if len(content) > 0 {
		if _, err := unix.Write(fd, content); err != nil {
			_ = unix.Close(fd)
			_ = os.RemoveAll(dir)
			return -1, "", err
		}
	}
	return fd, dir, nil
}
