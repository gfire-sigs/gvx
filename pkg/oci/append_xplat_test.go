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

//go:build unix

package oci

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestAppendLayerRejectsFIFO(t *testing.T) {
	cache, base := baseImage(t)
	fifo := filepath.Join(t.TempDir(), "layer.tar")
	if err := unix.Mkfifo(fifo, 0o600); err != nil {
		t.Fatal(err)
	}
	layer := writeLayer(t, layerOf(t, "added", "new"))
	desc, diffID, err := cache.describeLayer(layer, nil)
	if err != nil {
		t.Fatal(err)
	}
	alias := filepath.Join(filepath.Dir(layer), "alias.tar")
	if err := os.Symlink(fifo, alias); err != nil {
		t.Fatal(err)
	}
	target := mustReference(t, "mine:fifo")
	const timeout = 3 * time.Second
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	for _, tc := range []struct {
		name string
		run  func() error
	}{
		{"initial read", func() error {
			_, err := cache.AppendLayer(base, fifo, target)
			return err
		}},
		{"initial read through symlink", func() error {
			_, err := cache.AppendLayer(base, alias, target)
			return err
		}},
		{"compile after replacement", func() error {
			return cache.addLayer(layer, nil, desc, diffID)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.name == "compile after replacement" {
				if err := os.Remove(layer); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(fifo, layer); err != nil {
					t.Fatal(err)
				}
			}
			timer.Reset(timeout)
			done := make(chan error, 1)
			go func() { done <- tc.run() }()
			select {
			case err := <-done:
				if err == nil || !strings.Contains(err.Error(), "must be a regular file or a directory") {
					t.Errorf("append with FIFO = %v, want source type error", err)
				}
			case <-timer.C:
				// Release a reader blocked in open so a failure does not leak it.
				if fd, err := unix.Open(fifo, unix.O_WRONLY|unix.O_NONBLOCK|unix.O_CLOEXEC, 0); err == nil {
					_ = unix.Close(fd)
				}
				t.Fatal("append blocked on a FIFO with no writer")
			}
		})
	}
	if imgs := listImages(t, cache); len(imgs) != 1 || imgs[0].ID != base.ID {
		t.Errorf("append with FIFO changed the image cache: %+v", imgs)
	}
	if _, ok := cache.HasLayer(desc.Digest.Encoded()); ok {
		t.Error("append with FIFO installed a layer")
	}
}
