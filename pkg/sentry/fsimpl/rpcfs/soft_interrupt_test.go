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

package rpcfs

import (
	goContext "context"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"z.gfire.dev/gvx/pkg/abi/linux"
	gvcontext "z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/fspath"
	"z.gfire.dev/gvx/pkg/sentry/kernel/auth"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
	"z.gfire.dev/gvx/pkg/usermem"
)

// trackerCtx is a caller context that implements SideEffectTracker with the
// soft and hard interruption contract of the io_uring worker context.
type trackerCtx struct {
	gvcontext.Context
	marks     atomic.Int32
	softOnce  sync.Once
	softCh    chan struct{}
	hardOnce  sync.Once
	abandonCh chan struct{}
}

var _ SideEffectTracker = (*trackerCtx)(nil)

func newTrackerCtx() *trackerCtx {
	return &trackerCtx{
		Context:   gvcontext.Background(),
		softCh:    make(chan struct{}),
		abandonCh: make(chan struct{}),
	}
}

func (c *trackerCtx) softInterrupt() { c.softOnce.Do(func() { close(c.softCh) }) }

func (c *trackerCtx) cancel() {
	c.softInterrupt()
	c.hardOnce.Do(func() { close(c.abandonCh) })
}

func (c *trackerCtx) Interrupted() bool {
	select {
	case <-c.softCh:
		return true
	default:
		return false
	}
}

func (c *trackerCtx) Block(ch <-chan struct{}) error {
	select {
	case <-c.softCh:
		return linuxerr.ErrInterrupted
	case <-ch:
		return nil
	}
}

func (c *trackerCtx) MarkSideEffect()            { c.marks.Add(1) }
func (c *trackerCtx) HasSideEffect() bool        { return c.marks.Load() != 0 }
func (c *trackerCtx) Abandoned() <-chan struct{} { return c.abandonCh }

// stallWriteClient delays each Write until release closes, then applies it.
// A nonzero maxChunk sets the write chunk size of the mount.
type stallWriteClient struct {
	*localRootClient
	maxChunk int64
	calls    atomic.Int32
	entered  chan struct{}
	release  chan struct{}
}

func (c *stallWriteClient) Write(ctx goContext.Context, rel string, offset int64, data []byte) (int64, error) {
	c.calls.Add(1)
	c.entered <- struct{}{}
	select {
	case <-c.release:
	case <-ctx.Done():
		return 0, linuxerr.EINTR
	}
	return c.localRootClient.Write(ctx, rel, offset, data)
}

func (c *stallWriteClient) MaxChunkBytes() int64 { return c.maxChunk }

// openStallWriteFile mounts rpcfs over a stallWriteClient and opens "f" for
// writing. A nonzero maxChunk sets the write chunk size. It returns the host
// path of "f".
func openStallWriteFile(t *testing.T, maxChunk int64) (*stallWriteClient, *vfs.FileDescription, string) {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "f"), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	client := &stallWriteClient{
		localRootClient: &localRootClient{root: root},
		maxChunk:        maxChunk,
		entered:         make(chan struct{}, 4),
		release:         make(chan struct{}),
	}
	t.Cleanup(func() { _ = client.Close() })

	ctx := gvcontext.Background()
	creds := auth.NewRootCredentials(auth.NewRootUserNamespace())
	var vfsObj vfs.VirtualFilesystem
	if err := vfsObj.Init(ctx); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { vfsObj.Release(ctx) })
	fs, rootD, err := NewFilesystem(ctx, &vfsObj, client, "host-dir", false)
	if err != nil {
		t.Fatal(err)
	}
	mnt := vfsObj.NewDisconnectedMount(fs, rootD, &vfs.MountOptions{})
	fs.DecRef(ctx)
	rootVD := vfs.MakeVirtualDentry(mnt, rootD)
	t.Cleanup(func() { rootVD.DecRef(ctx) })

	fd, err := vfsObj.OpenAt(ctx, creds, &vfs.PathOperation{Root: rootVD, Start: rootVD, Path: fspath.Parse("f")}, &vfs.OpenOptions{Flags: linux.O_WRONLY})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { fd.DecRef(ctx) })
	return client, fd, filepath.Join(dir, "f")
}

type pwriteResult struct {
	n   int64
	err error
}

func startPWrite(ctx gvcontext.Context, fd *vfs.FileDescription, data string) <-chan pwriteResult {
	out := make(chan pwriteResult, 1)
	go func() {
		n, err := fd.PWrite(ctx, usermem.BytesIOSequence([]byte(data)), 0, vfs.WriteOptions{})
		out <- pwriteResult{n, err}
	}()
	return out
}

// TestMutatingRPCWaitsForReplyAfterSoftInterrupt verifies that a soft
// interruption does not abandon a mutating RPC that the peer already received:
// rpcfs waits for the reply and reports the applied count, so the caller never
// sees an interruption error for a write that the peer applied.
func TestMutatingRPCWaitsForReplyAfterSoftInterrupt(t *testing.T) {
	client, fd, hostPath := openStallWriteFile(t, 0)
	ctx := newTrackerCtx()
	resCh := startPWrite(ctx, fd, "hello")
	<-client.entered

	ctx.softInterrupt()
	select {
	case res := <-resCh:
		close(client.release)
		t.Fatalf("PWrite returned (%d, %v) before the peer replied", res.n, res.err)
	case <-time.After(50 * time.Millisecond):
	}
	close(client.release)

	res := <-resCh
	if res.err != nil || res.n != 5 {
		t.Fatalf("PWrite = (%d, %v), want (5, nil)", res.n, res.err)
	}
	if got := ctx.marks.Load(); got != 1 {
		t.Fatalf("MarkSideEffect calls = %d, want 1", got)
	}
	if got := client.calls.Load(); got != 1 {
		t.Fatalf("peer Write calls = %d, want 1", got)
	}
	raw, err := os.ReadFile(hostPath)
	if err != nil || string(raw) != "hello" {
		t.Fatalf("host file = (%q, %v), want \"hello\"", raw, err)
	}
}

// TestMutatingRPCNotSentAfterSoftInterrupt verifies that rpcfs sends no
// mutating RPC after a soft interruption and returns ERESTARTSYS without a
// side-effect mark, so the caller may restart the operation.
func TestMutatingRPCNotSentAfterSoftInterrupt(t *testing.T) {
	client, fd, hostPath := openStallWriteFile(t, 0)
	close(client.release)
	ctx := newTrackerCtx()
	ctx.softInterrupt()

	res := <-startPWrite(ctx, fd, "hello")
	if res.n != 0 || !linuxerr.Equals(linuxerr.ERESTARTSYS, res.err) {
		t.Fatalf("PWrite = (%d, %v), want (0, ERESTARTSYS)", res.n, res.err)
	}
	if got := ctx.marks.Load(); got != 0 {
		t.Fatalf("MarkSideEffect calls = %d, want 0", got)
	}
	select {
	case <-client.entered:
		t.Fatal("peer received a Write after the soft interruption")
	case <-time.After(50 * time.Millisecond):
	}
	if raw, err := os.ReadFile(hostPath); err != nil || len(raw) != 0 {
		t.Fatalf("host file = (%q, %v), want empty", raw, err)
	}
}

// TestMutatingRPCAbandonedOnCancel verifies that cancellation still abandons a
// mutating RPC waiting for its reply after a soft interruption (invariant S-1:
// cancellation wins).
func TestMutatingRPCAbandonedOnCancel(t *testing.T) {
	client, fd, _ := openStallWriteFile(t, 0)
	defer close(client.release)
	ctx := newTrackerCtx()
	resCh := startPWrite(ctx, fd, "hello")
	<-client.entered

	ctx.softInterrupt()
	ctx.cancel()
	select {
	case res := <-resCh:
		if res.n != 0 || !linuxerr.Equals(linuxerr.ERESTARTSYS, res.err) {
			t.Fatalf("PWrite = (%d, %v), want (0, ERESTARTSYS)", res.n, res.err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("PWrite did not return after cancellation")
	}
}

// lateInterruptCtx is a trackerCtx whose first Interrupted call reports no
// interruption and then soft-interrupts the context. It places a soft
// interruption between the refusal check of doMutatingRPC and MarkSideEffect.
type lateInterruptCtx struct {
	*trackerCtx
	checks atomic.Int32
}

func (c *lateInterruptCtx) Interrupted() bool {
	if c.checks.Add(1) == 1 {
		c.softInterrupt()
		return false
	}
	return c.trackerCtx.Interrupted()
}

// TestMutatingRPCSoftInterruptAfterRefusalCheck verifies that one point
// decides between refusal and a side-effect mark. A soft interruption that
// lands after the refusal check and before MarkSideEffect must not refuse the
// operation after the mark: rpcfs sends the RPC once and waits for its reply.
func TestMutatingRPCSoftInterruptAfterRefusalCheck(t *testing.T) {
	client, fd, hostPath := openStallWriteFile(t, 0)
	close(client.release)
	ctx := &lateInterruptCtx{trackerCtx: newTrackerCtx()}

	res := <-startPWrite(ctx, fd, "hello")
	if res.err != nil || res.n != 5 {
		t.Fatalf("PWrite = (%d, %v), want (5, nil)", res.n, res.err)
	}
	if got := ctx.checks.Load(); got == 0 {
		t.Fatal("doMutatingRPC never checked for a soft interruption")
	}
	if got := ctx.marks.Load(); got != 1 {
		t.Fatalf("MarkSideEffect calls = %d, want 1", got)
	}
	if got := client.calls.Load(); got != 1 {
		t.Fatalf("peer Write calls = %d, want 1", got)
	}
	if raw, err := os.ReadFile(hostPath); err != nil || string(raw) != "hello" {
		t.Fatalf("host file = (%q, %v), want \"hello\"", raw, err)
	}
}

// TestAbandonedWriteChunkIsImmutable verifies that the RPC goroutine of an
// abandoned write chunk reads only its own offset and slice. The caller
// already marked a side effect and abandoned the operation, so PWrite returns
// at once while the RPC goroutine may still start. Before the fix, the RPC
// closure read the loop counter that PWrite updates after the wait. Only the
// race detector reports that, so this test proves nothing without -race.
func TestAbandonedWriteChunkIsImmutable(t *testing.T) {
	client, fd, _ := openStallWriteFile(t, 0)
	close(client.release)
	for i := 0; i < 200; i++ {
		ctx := newTrackerCtx()
		ctx.MarkSideEffect()
		ctx.cancel()
		res := <-startPWrite(ctx, fd, "hello")
		if res.n != 0 && res.n != 5 {
			t.Fatalf("PWrite = (%d, %v), want 0 or 5 bytes", res.n, res.err)
		}
	}
}

// TestTrackedWriteStopsAfterConfirmedChunkOnSoftInterrupt verifies that a soft
// interruption during the first chunk of a multi-chunk write ends the write
// with the count that the peer confirmed. rpcfs must not send the next chunk.
func TestTrackedWriteStopsAfterConfirmedChunkOnSoftInterrupt(t *testing.T) {
	const chunk = 512
	client, fd, hostPath := openStallWriteFile(t, chunk)
	ctx := newTrackerCtx()
	done := startPWrite(ctx, fd, strings.Repeat("a", chunk)+strings.Repeat("b", chunk))
	<-client.entered
	ctx.softInterrupt()
	close(client.release)
	res := <-done
	if res.n != chunk || res.err != nil {
		t.Fatalf("PWrite = (%d, %v), want (%d, nil)", res.n, res.err, chunk)
	}
	if got := client.calls.Load(); got != 1 {
		t.Fatalf("peer Write calls = %d, want 1", got)
	}
	got, err := os.ReadFile(hostPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != strings.Repeat("a", chunk) {
		t.Fatalf("host file = %d bytes, want %d bytes of the first chunk", len(got), chunk)
	}
}
