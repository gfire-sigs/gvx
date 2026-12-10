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
	"bytes"
	"fmt"
	"math/rand"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"z.gfire.dev/gvx/internal/hosttrace"
	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
)

// traceObserver is the DurabilityObserver of the trace test. It lets the
// test wait until a host flush covers every promise.
type traceObserver struct {
	mu       sync.Mutex
	promised uint64
	durable  uint64
	failed   error
}

func (o *traceObserver) Promised(epoch uint64) {
	o.mu.Lock()
	o.promised = max(o.promised, epoch)
	o.mu.Unlock()
}

func (o *traceObserver) Durable(epoch uint64) {
	o.mu.Lock()
	o.durable = max(o.durable, epoch)
	o.mu.Unlock()
}

func (o *traceObserver) Failed(err error) {
	o.mu.Lock()
	o.failed = err
	o.mu.Unlock()
}

func (o *traceObserver) waitDurable(t *testing.T) {
	t.Helper()
	deadline := time.Now().Add(30 * time.Second)
	for {
		o.mu.Lock()
		promised, durable, failed := o.promised, o.durable, o.failed
		o.mu.Unlock()
		if failed != nil {
			t.Fatalf("the volume lost a promise: %v", failed)
		}
		if durable >= promised {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("promise %d is not durable (durable %d)", promised, durable)
		}
		time.Sleep(time.Millisecond)
	}
}

// TestHostTraceRebuildsAVolumeAfterAPowerLoss records the host calls of a
// real volume file. The volume defers its host flush, as a volume of a
// sandbox with ExternalSync does. The test takes a position of the log each
// time the volume reported a sync call as durable. A loss of power at such a
// position must leave an image that mounts and that holds every file of the
// sync calls before it.
func TestHostTraceRebuildsAVolumeAfterAPowerLoss(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "vol.ext4")
	log, err := hosttrace.Start(func(p string) bool { return p == path })
	if err != nil {
		t.Fatal(err)
	}
	defer log.Stop()
	obs := &traceObserver{}
	e := openEnv(t, path, VolumeOptions{Durability: obs}, vfs.MountOptions{})
	content := func(i int) []byte {
		return bytes.Repeat([]byte(fmt.Sprintf("file %d ", i)), 3000)
	}
	const files = 6
	var points []uint64
	for i := range files {
		fd := e.mustOpen(fmt.Sprintf("/kept%d", i), linux.O_CREAT|linux.O_RDWR)
		e.write(fd, content(i))
		if err := fd.Sync(e.ctx); err != nil {
			t.Fatalf("Sync: %v", err)
		}
		fd.DecRef(e.ctx)
		obs.waitDurable(t)
		points = append(points, log.Now())
		// A file without a sync call can survive or not.
		e.writeFile(fmt.Sprintf("/loose%d", i), content(i))
		if i > 0 {
			// The volume punches the blocks of a removed file after a host
			// flush, and a later file gets them again.
			if err := e.unlink(fmt.Sprintf("/loose%d", i-1)); err != nil {
				t.Fatalf("unlink: %v", err)
			}
		}
	}
	e.unmount()
	log.Stop()
	n := log.Counts()
	if n.Writes == 0 || n.Syncs == 0 || n.Punches == 0 || n.SizeChanges == 0 {
		t.Fatalf("the log holds %+v, want writes, flushes, punches, and size changes of the volume", n)
	}
	t.Logf("host calls: %+v", n)
	if n.Overlaps != 0 {
		t.Fatalf("the volume made %d writes to bytes that another write changed at the same time", n.Overlaps)
	}
	// The log must hold every call that changed the host file.
	host, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if got := log.Content()[path]; !bytes.Equal(got, host) {
		t.Fatalf("the content of the log differs from the host file: %s", firstDifference(got, host))
	}

	check := func(what string, at uint64, kept int, loss hosttrace.Loss) {
		t.Helper()
		loss.At = at
		image := log.PowerLoss(loss)[path]
		lost := filepath.Join(dir, "lost.ext4")
		if err := os.WriteFile(lost, image, 0o600); err != nil {
			t.Fatal(err)
		}
		r := openEnv(t, lost, VolumeOptions{}, vfs.MountOptions{})
		defer r.unmount()
		for i := range kept {
			if got := r.readFile(fmt.Sprintf("/kept%d", i)); !bytes.Equal(got, content(i)) {
				t.Fatalf("%s: file %d of a durable sync call has %d bytes, want %d bytes of its content", what, i, len(got), len(content(i)))
			}
		}
	}
	for i, at := range points {
		check(fmt.Sprintf("point %d, only the durable writes", i), at, i+1, hosttrace.Loss{})
		for seed := range int64(6) {
			check(fmt.Sprintf("point %d, seed %d, all but one change", i, seed), at, i+1,
				hosttrace.Loss{Rand: rand.New(rand.NewSource(seed)), LoseOne: true})
			check(fmt.Sprintf("point %d, seed %d, one change", i, seed), at, i+1,
				hosttrace.Loss{Rand: rand.New(rand.NewSource(seed)), KeepOne: true})
		}
		for seed := range int64(4) {
			for _, sectors := range []bool{false, true} {
				check(fmt.Sprintf("point %d, seed %d, sectors %t", i, seed, sectors), at, i+1,
					hosttrace.Loss{Rand: rand.New(rand.NewSource(seed)), Keep: 0.5, Sectors: sectors})
			}
		}
	}
}

// firstDifference describes where two file contents differ.
func firstDifference(a, b []byte) string {
	if len(a) != len(b) {
		return fmt.Sprintf("%d bytes and %d bytes", len(a), len(b))
	}
	for i := range a {
		if a[i] != b[i] {
			return fmt.Sprintf("byte %d (block %d) is %#x and %#x", i, i/blockSize, a[i], b[i])
		}
	}
	return "no difference"
}

// sliceHostFile is a host file in memory for the test of the wrapper. It
// punches whole units of 8 KiB, and it grows in steps of 16 KiB, so a call
// changes other bytes than the caller named.
type sliceHostFile struct {
	hostFile
	content []byte
}

const (
	slicePunchUnit = 8 << 10
	sliceGrowStep  = 16 << 10
)

func (f *sliceHostFile) ReadAt(p []byte, off int64) (int, error) {
	return copy(p, f.content[off:]), nil
}

func (f *sliceHostFile) WriteAt(p []byte, off int64) (int, error) {
	if end := int(off) + len(p); end > len(f.content) {
		f.content = append(f.content, make([]byte, end-len(f.content))...)
	}
	return copy(f.content[off:], p), nil
}

func (f *sliceHostFile) Sync() error                    { return nil }
func (f *sliceHostFile) Barrier() (bool, error)         { return false, nil }
func (f *sliceHostFile) Size() (int64, error)           { return int64(len(f.content)), nil }
func (f *sliceHostFile) Tier() storageTier              { return platformTier }
func (f *sliceHostFile) PunchGranularity() int64        { return slicePunchUnit }
func (f *sliceHostFile) PunchDisabled() bool            { return false }
func (f *sliceHostFile) AvailBytes() (uint64, error)    { return 1 << 30, nil }
func (f *sliceHostFile) Close() error                   { return nil }
func (f *sliceHostFile) EnsureRange(off, n int64) error { return f.EnsureSize(off + n) }

func (f *sliceHostFile) EnsureSize(size int64) error {
	size = (size + sliceGrowStep - 1) / sliceGrowStep * sliceGrowStep
	if int(size) > len(f.content) {
		f.content = append(f.content, make([]byte, int(size)-len(f.content))...)
	}
	return nil
}

func (f *sliceHostFile) Truncate(size int64) error {
	if int(size) <= len(f.content) {
		f.content = f.content[:size]
		return nil
	}
	f.content = append(f.content, make([]byte, int(size)-len(f.content))...)
	return nil
}

func (f *sliceHostFile) PunchHole(off, length int64) error {
	lo := (off + slicePunchUnit - 1) / slicePunchUnit * slicePunchUnit
	hi := (off + length) / slicePunchUnit * slicePunchUnit
	for i := lo; i < hi && int(i) < len(f.content); i++ {
		f.content[i] = 0
	}
	return nil
}

// TestTracedFileRecordsEachCallOfTheHost makes sure that the log of a traced
// file holds what each call did to the host file, also when the host changed
// other bytes than the caller named. The crash recovery tests build their
// images from this log.
func TestTracedFileRecordsEachCallOfTheHost(t *testing.T) {
	const name = "traced-file-test"
	log, err := hosttrace.Start(func(path string) bool { return path == name })
	if err != nil {
		t.Fatal(err)
	}
	defer log.Stop()
	host := &sliceHostFile{content: pattern(1, 3000)}
	hf, err := traceHostFile(host, name)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := hf.(*tracedFile); !ok {
		t.Fatalf("the host file got no log")
	}
	same := func(after string) {
		t.Helper()
		if got := log.Content()[name]; !bytes.Equal(got, host.content) {
			t.Fatalf("after %s the log differs from the host file: %s", after, firstDifference(got, host.content))
		}
	}
	same("the open")
	if _, err := hf.WriteAt(pattern(2, 40000), 5000); err != nil {
		t.Fatal(err)
	}
	same("a write behind the end")
	if err := hf.Truncate(30000); err != nil {
		t.Fatal(err)
	}
	same("a cut")
	if err := hf.EnsureSize(33000); err != nil {
		t.Fatal(err)
	}
	same("a growth that the host rounds up")
	if err := hf.EnsureRange(60000, 9000); err != nil {
		t.Fatal(err)
	}
	same("a growth for a range")
	if _, err := hf.WriteAt(pattern(3, len(host.content)), 0); err != nil {
		t.Fatal(err)
	}
	if err := hf.PunchHole(1000, 30000); err != nil {
		t.Fatal(err)
	}
	same("a punch that the host aligns")
	if _, err := barrierHost(hf); err != nil {
		t.Fatal(err)
	}
	if err := hf.Sync(); err != nil {
		t.Fatal(err)
	}
	n := log.Counts()
	if n.Barriers != 1 || n.Syncs != 1 || n.Punches != 1 || n.Writes != 2 || n.SizeChanges != 3 {
		t.Fatalf("the log counts %+v, want 1 barrier, 1 flush, 1 punch, 2 writes, and 3 size changes", n)
	}
}
