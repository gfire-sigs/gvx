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

//go:build windows

package gvx

import (
	"bytes"
	"context"
	"crypto/sha256"
	"hash"
	"io"
	"math"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"

	"z.gfire.dev/gvx/internal/testelf"
	"z.gfire.dev/gvx/internal/testimage"
	gvcontext "z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/gvx/tuning"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
)

// residentImageBytes returns the bytes in the working set of the process that
// belong to read-only file mappings of size bytes or more.
func residentImageBytes(t *testing.T, size uintptr) uint64 {
	t.Helper()
	queryPages := windows.NewLazySystemDLL("kernel32.dll").NewProc("K32QueryWorkingSetEx")
	type page struct{ addr, attributes uintptr }
	pages := make([]page, 1<<14)
	var total uint64
	for addr := uintptr(0); ; {
		var info windows.MemoryBasicInformation
		if err := windows.VirtualQuery(addr, &info, unsafe.Sizeof(info)); err != nil {
			return total
		}
		addr = info.BaseAddress + info.RegionSize
		const memMapped = 0x40000
		if info.Type != memMapped || info.Protect != windows.PAGE_READONLY || info.RegionSize < size {
			continue
		}
		for at := info.BaseAddress; at < addr; {
			n := min(uintptr(len(pages)), (addr-at)>>12)
			for i := range n {
				pages[i] = page{addr: at + i<<12}
			}
			if ok, _, err := queryPages.Call(uintptr(windows.CurrentProcess()), uintptr(unsafe.Pointer(&pages[0])), n*unsafe.Sizeof(pages[0])); ok == 0 {
				t.Fatalf("QueryWorkingSetEx at %#x: %v", at, err)
			}
			for i := range n {
				total += uint64(pages[i].attributes&1) << 12
			}
			at += n << 12
		}
	}
}

// sumWriter counts and hashes the bytes that a guest writes.
type sumWriter struct {
	n   atomic.Int64
	sum hash.Hash
}

func (w *sumWriter) Write(p []byte) (int, error) {
	w.sum.Write(p)
	w.n.Add(int64(len(p)))
	return len(p), nil
}

// TestImagePagesLeaveTheWorkingSet reads a large file of the image in the
// guest. The pages of the image must leave the working set of the process
// while the guest does not use them, and the guest must read the same data
// after that.
func TestImagePagesLeaveTheWorkingSet(t *testing.T) {
	const size = 96 << 20
	data := make([]byte, size)
	for i := range data {
		data[i] = byte(i>>12) ^ byte(i*7) | 1
	}
	catELF, err := testelf.BuildGuestCatELF64(runtime.GOARCH)
	if err != nil {
		t.Fatalf("BuildGuestCatELF64: %v", err)
	}
	layer, err := testimage.Tar(
		testimage.File{Name: "bin/cat", Data: catELF, Mode: 0o755},
		testimage.File{Name: "data.bin", Data: data, Mode: 0o644},
	)
	if err != nil {
		t.Fatalf("testimage.Tar: %v", err)
	}
	cfg := newCheckpointTestConfig(t, t.TempDir())
	cfg.Tuning, err = tuning.Parse(map[string]string{"memory.image.release_interval": "1s"})
	if err != nil {
		t.Fatal(err)
	}
	stdin, stopStdin := io.Pipe()
	out := &sumWriter{sum: sha256.New()}
	var stderr syncBuffer
	cfg.OCILayerTars = [][]byte{layer}
	cfg.Argv = []string{"/bin/cat", "/data.bin", "/proc/self/fd/0", "/data.bin"}
	cfg.Stdin, cfg.Stdout, cfg.Stderr = stdin, out, &stderr
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	sb, err := New(ctx, cfg)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer sb.Close()
	type outcome struct {
		code int
		err  error
	}
	done := make(chan outcome, 1)
	// The lock of a checkpoint stops the release.
	sb.ckptMu.Lock()
	unlock := sync.OnceFunc(sb.ckptMu.Unlock)
	defer unlock()
	go func() {
		code, err := sb.Run(ctx)
		done <- outcome{code, err}
	}()

	var most uint64
	for out.n.Load() < size {
		if ctx.Err() != nil {
			t.Fatalf("the guest wrote %d bytes, stderr %q", out.n.Load(), stderr.String())
		}
		most = max(most, residentImageBytes(t, size))
	}
	if most = max(most, residentImageBytes(t, size)); most < size/4 {
		t.Fatalf("at most %d MiB of the image were in the working set, so the test shows nothing", most>>20)
	}
	time.Sleep(2500 * time.Millisecond)
	// Windows can remove a few pages by itself.
	if held := residentImageBytes(t, size); held < size-size/8 {
		t.Errorf("%d MiB of %d MiB left the working set during a checkpoint", (size-held)>>20, size>>20)
	}
	unlock()

	const low = 8 << 20
	last := most
	for deadline := time.Now().Add(15 * time.Second); last > low && time.Now().Before(deadline); time.Sleep(100 * time.Millisecond) {
		last = residentImageBytes(t, size)
	}
	t.Logf("image pages in the working set: %d MiB, then %d MiB", most>>20, last>>20)
	if last > low {
		t.Errorf("%d MiB of the image stay in the working set of an idle guest, want at most %d MiB", last>>20, low>>20)
	}

	stopStdin.Close()
	if got := <-done; got.code != 0 || got.err != nil {
		t.Fatalf("Run = (%d, %v), stderr %q", got.code, got.err, stderr.String())
	}
	want := sha256.New()
	want.Write(data)
	want.Write(data)
	if !bytes.Equal(out.sum.Sum(nil), want.Sum(nil)) {
		t.Error("the guest read other data after the release")
	}
}

// fakeFS is a file system without an image.
type fakeFS struct {
	vfs.FilesystemImpl
	fs     vfs.Filesystem
	closed atomic.Bool
}

func (f *fakeFS) Release(gvcontext.Context) { f.closed.Store(true) }

// fakeImageFS is a file system that maps an image. It records the references
// of the other file system during each query of the image.
type fakeImageFS struct {
	fakeFS
	other *fakeFS
	refs  []int64
}

func (f *fakeImageFS) ImageBytes() ([]byte, error) {
	f.refs = append(f.refs, f.other.fs.ReadRefs())
	return nil, nil
}

// The guest expects that umount closes a volume before it returns. So the
// release must never hold a file system that has no image. The last loop drops
// a volume while a release runs.
func TestImageReleaseHoldsImagesOnly(t *testing.T) {
	ctx := gvcontext.Background()
	vfsObj := &vfs.VirtualFilesystem{}
	if err := vfsObj.Init(ctx); err != nil {
		t.Fatal(err)
	}
	volume := &fakeFS{}
	image := &fakeImageFS{other: volume}
	volume.fs.Init(vfsObj, nil, volume)
	image.fs.Init(vfsObj, nil, image)
	if _, err := releaseImagePages(ctx, vfsObj, time.Hour); err != nil {
		t.Fatal(err)
	}
	if len(image.refs) != 1 || image.refs[0] != 1 {
		t.Errorf("references of the volume during the query of the image = %v, want [1]", image.refs)
	}
	if v, i := volume.fs.ReadRefs(), image.fs.ReadRefs(); v != 1 || i != 1 {
		t.Errorf("references after the release = %d and %d, want 1 and 1", v, i)
	}

	late := 0
	const umounts = 200000
	start, end := make(chan struct{}), make(chan struct{})
	go func() {
		for range start {
			_, _ = releaseImagePages(ctx, vfsObj, time.Hour)
			end <- struct{}{}
		}
	}()
	for range umounts {
		volume := &fakeFS{}
		volume.fs.Init(vfsObj, nil, volume)
		start <- struct{}{}
		volume.fs.DecRef(ctx)
		if !volume.closed.Load() {
			late++
		}
		<-end
	}
	close(start)
	if late > 0 {
		t.Errorf("%d of %d umounts returned before the volume was closed", late, umounts)
	}
}

// A query of the working set costs processor time. So the loop must not query
// the images while no release can be due.
func TestImageReleaseQueriesOnlyWhenDue(t *testing.T) {
	ctx := gvcontext.Background()
	vfsObj := &vfs.VirtualFilesystem{}
	if err := vfsObj.Init(ctx); err != nil {
		t.Fatal(err)
	}
	image := &fakeImageFS{other: &fakeFS{}}
	image.fs.Init(vfsObj, nil, image)
	if released, err := releaseImagePages(ctx, vfsObj, time.Second); released || err != nil {
		t.Fatalf("releaseImagePages = (%t, %v), want (false, nil)", released, err)
	}
	if len(image.refs) != 0 {
		t.Errorf("%d queries of the image one second after a release, want 0", len(image.refs))
	}
}

// The pause must cover each page, and not only each whole MiB.
func TestImageReleasePauseCoversEachPage(t *testing.T) {
	const faultCost = 14 * time.Microsecond
	for _, pages := range []uint64{4096, 4096 + 255, 230000 + 255} {
		pause := 100 * time.Duration(pages) * faultCost
		if imageReleaseDue(pages<<12, pause-1) {
			t.Errorf("a release of %d pages is due before %v, so the page faults cost more than 1%%", pages, pause)
		}
		if !imageReleaseDue(pages<<12, pause) {
			t.Errorf("a release of %d pages is not due after %v", pages, pause)
		}
	}
}

// TestImageReleaseCostHasALimit simulates guests that read their image again
// and again. The page faults after the releases must cost at most 1% of the
// time. A guest that reads its image one time must lose all pages in the first
// round.
func TestImageReleaseCostHasALimit(t *testing.T) {
	const (
		interval  = time.Minute
		runTime   = 6 * time.Hour
		faultCost = 14 * time.Microsecond
	)
	for _, tc := range []struct {
		name  string
		bytes uint64
		every time.Duration
	}{
		{"all the time", 900 << 20, interval},
		{"every 3 minutes", 900 << 20, 3 * interval},
		{"every 10 minutes", 1700 << 20, 10 * interval},
		{"a small part", 40 << 20, interval},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var resident uint64
			var cost time.Duration
			releases := 0
			sinceLast := time.Duration(math.MaxInt64)
			for now := time.Duration(0); now < runTime; now += interval {
				if now%tc.every == 0 {
					if releases > 0 {
						cost += time.Duration((tc.bytes-resident)>>12) * faultCost
					}
					resident = tc.bytes
				}
				if imageReleaseDue(resident, sinceLast) {
					resident, sinceLast = 0, 0
					releases++
				}
				if now == 0 && resident != 0 {
					t.Error("the first round released nothing")
				}
				if sinceLast < runTime {
					sinceLast += interval
				}
			}
			t.Logf("%d releases, page faults cost %v", releases, cost)
			if cost > runTime/100 {
				t.Errorf("page faults after the releases cost %v of %v, want at most 1%%", cost, runTime)
			}
		})
	}
	if imageReleaseDue(imageReleaseMinBytes-1, math.MaxInt64) {
		t.Error("a release of a small amount is due")
	}
}
