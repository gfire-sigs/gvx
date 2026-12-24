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

// trackerCtx implements SideEffectTracker with the soft and hard interruption
// contract of the io_uring worker context.
type trackerCtx struct {
	gvcontext.Context
	marks     atomic.Int32
	softOnce  sync.Once
	softCh    chan struct{}
	hardOnce  sync.Once
	abandonCh chan struct{}
	blocked   chan struct{}
}

var _ SideEffectTracker = (*trackerCtx)(nil)

func newTrackerCtx() *trackerCtx {
	creds := auth.NewRootCredentials(auth.NewRootUserNamespace())
	return &trackerCtx{
		Context:   auth.ContextWithCredentials(gvcontext.Background(), creds),
		softCh:    make(chan struct{}),
		abandonCh: make(chan struct{}),
		blocked:   make(chan struct{}, 16),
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
	case c.blocked <- struct{}{}:
	default:
	}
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

// stallClient delays mutating RPCs until release closes, then applies them.
// A nonzero maxChunk sets the write chunk size of the mount.
type stallClient struct {
	*localRootClient
	maxChunk     int64
	calls        atomic.Int32
	entered      chan struct{}
	release      chan struct{}
	disconnected chan struct{}
	releaseOnce  sync.Once
	onTruncate   func()
}

func (c *stallClient) unblock() { c.releaseOnce.Do(func() { close(c.release) }) }

func (c *stallClient) waitStall(ctx goContext.Context) error {
	c.calls.Add(1)
	select {
	case c.entered <- struct{}{}:
	default:
	}
	select {
	case <-c.release:
		if ctx.Err() != nil {
			return linuxerr.EINTR
		}
		return nil
	case <-c.disconnected:
		return linuxerr.EIO
	case <-ctx.Done():
		return linuxerr.EINTR
	}
}

func (c *stallClient) Write(ctx goContext.Context, rel string, offset int64, data []byte) (int64, error) {
	if err := c.waitStall(ctx); err != nil {
		return 0, err
	}
	return c.localRootClient.Write(ctx, rel, offset, data)
}

func (c *stallClient) Create(ctx goContext.Context, rel string, mode, flags uint32) (Entry, error) {
	if err := c.waitStall(ctx); err != nil {
		return Entry{}, err
	}
	return c.localRootClient.Create(ctx, rel, mode, flags)
}

func (c *stallClient) Mkdir(ctx goContext.Context, rel string, mode uint32) error {
	if err := c.waitStall(ctx); err != nil {
		return err
	}
	return c.localRootClient.Mkdir(ctx, rel, mode)
}

func (c *stallClient) Unlink(ctx goContext.Context, rel string) error {
	if err := c.waitStall(ctx); err != nil {
		return err
	}
	return c.localRootClient.Unlink(ctx, rel)
}

func (c *stallClient) Rmdir(ctx goContext.Context, rel string) error {
	if err := c.waitStall(ctx); err != nil {
		return err
	}
	return c.localRootClient.Rmdir(ctx, rel)
}

func (c *stallClient) Rename(ctx goContext.Context, oldRel, newRel string) error {
	if err := c.waitStall(ctx); err != nil {
		return err
	}
	return c.localRootClient.Rename(ctx, oldRel, newRel)
}

func (c *stallClient) Truncate(ctx goContext.Context, rel string, size int64) error {
	if err := c.waitStall(ctx); err != nil {
		return err
	}
	err := c.localRootClient.Truncate(ctx, rel, size)
	if c.onTruncate != nil {
		c.onTruncate()
	}
	return err
}

func (c *stallClient) Chmod(ctx goContext.Context, rel string, mode uint32) error {
	if err := c.waitStall(ctx); err != nil {
		return err
	}
	return c.localRootClient.Chmod(ctx, rel, mode)
}

func (c *stallClient) Utimens(ctx goContext.Context, rel string, atimeNS, mtimeNS int64, setAtime, setMtime bool) error {
	if err := c.waitStall(ctx); err != nil {
		return err
	}
	return c.localRootClient.Utimens(ctx, rel, atimeNS, mtimeNS, setAtime, setMtime)
}

func (c *stallClient) Symlink(ctx goContext.Context, target, linkRel string) error {
	if err := c.waitStall(ctx); err != nil {
		return err
	}
	return c.localRootClient.Symlink(ctx, target, linkRel)
}

func (c *stallClient) MaxChunkBytes() int64 { return c.maxChunk }

type stallMount struct {
	ctx    gvcontext.Context
	dir    string
	client *stallClient
	vfsObj *vfs.VirtualFilesystem
	creds  *auth.Credentials
	fs     *filesystem
	rootVD vfs.VirtualDentry
}

func newStallMount(t *testing.T, maxChunk int64) *stallMount {
	t.Helper()
	dir := t.TempDir()
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	client := &stallClient{
		localRootClient: &localRootClient{root: root},
		maxChunk:        maxChunk,
		entered:         make(chan struct{}, 16),
		release:         make(chan struct{}),
		disconnected:    make(chan struct{}),
	}
	t.Cleanup(func() { _ = client.Close() })

	ctx := gvcontext.Background()
	creds := auth.NewRootCredentials(auth.NewRootUserNamespace())
	vfsObj := &vfs.VirtualFilesystem{}
	if err := vfsObj.Init(ctx); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { vfsObj.Release(ctx) })
	fsType := testRPCFSRootType{client: client}
	vfsObj.MustRegisterFilesystemType(fsType.Name(), fsType, &vfs.RegisterFilesystemTypeOptions{})
	mntns, err := vfsObj.NewMountNamespace(ctx, creds, "", fsType.Name(), &vfs.MountOptions{}, nil)
	if err != nil {
		t.Fatalf("NewMountNamespace: %v", err)
	}
	t.Cleanup(func() { mntns.DecRef(ctx) })
	ctx = vfs.WithMountNamespace(ctx, mntns)
	rootVD := mntns.Root(ctx)
	fsImpl := rootVD.Mount().Filesystem().Impl().(*filesystem)
	t.Cleanup(func() { rootVD.DecRef(ctx) })
	// Register quiesce drain last so LIFO cleanup waits for all in-flight RPC
	// goroutines before closing root.
	t.Cleanup(func() {
		client.unblock()
		if err := fsImpl.quiesceForSave(goContext.Background()); err != nil {
			t.Errorf("quiesce for cleanup: %v", err)
		}
	})
	return &stallMount{
		ctx:    ctx,
		dir:    dir,
		client: client,
		vfsObj: vfsObj,
		creds:  creds,
		fs:     fsImpl,
		rootVD: rootVD,
	}
}

func (m *stallMount) pop(rel string) *vfs.PathOperation {
	return &vfs.PathOperation{
		Root:  m.rootVD,
		Start: m.rootVD,
		Path:  fspath.Parse(rel),
	}
}

// openStallWriteFile mounts rpcfs over a stallClient and opens "f" for
// writing. A nonzero maxChunk sets the write chunk size. It returns the host
// path of "f".
func openStallWriteFile(t *testing.T, maxChunk int64) (*stallClient, *vfs.FileDescription, string) {
	t.Helper()
	m := newStallMount(t, maxChunk)
	hostPath := filepath.Join(m.dir, "f")
	if err := os.WriteFile(hostPath, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	ctx := gvcontext.Background()
	fd, err := m.vfsObj.OpenAt(ctx, m.creds, m.pop("f"), &vfs.OpenOptions{Flags: linux.O_WRONLY})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { fd.DecRef(ctx) })
	// Drain in-flight RPCs before fd.DecRef and client.Close on teardown.
	t.Cleanup(func() {
		m.client.unblock()
		if err := m.fs.quiesceForSave(goContext.Background()); err != nil {
			t.Errorf("quiesce for cleanup: %v", err)
		}
	})
	return m.client, fd, hostPath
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

func awaitPWrite(t *testing.T, ch <-chan pwriteResult) pwriteResult {
	t.Helper()
	select {
	case res := <-ch:
		return res
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for PWrite")
		return pwriteResult{}
	}
}

func awaitEnter(t *testing.T, ch <-chan struct{}) {
	t.Helper()
	select {
	case <-ch:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for peer RPC")
	}
}

// TestReportsSideEffects verifies that rpcfs advertises SideEffectTracker
// support to io_uring.
func TestReportsSideEffects(t *testing.T) {
	m := newStallMount(t, 0)
	if !m.fs.ReportsSideEffects() {
		t.Fatal("ReportsSideEffects() = false, want true")
	}
}

// TestMutatingRPCWaitsForReplyAfterSoftInterrupt verifies that a soft
// interruption keeps waiting for a sent mutating RPC. rpcfs reports the
// applied count instead of returning an interruption error.
func TestMutatingRPCWaitsForReplyAfterSoftInterrupt(t *testing.T) {
	client, fd, hostPath := openStallWriteFile(t, 0)
	ctx := newTrackerCtx()
	resCh := startPWrite(ctx, fd, "hello")
	awaitEnter(t, client.entered)

	ctx.softInterrupt()
	select {
	case res := <-resCh:
		client.unblock()
		t.Fatalf("PWrite returned (%d, %v) before the peer replied", res.n, res.err)
	case <-time.After(50 * time.Millisecond):
	}
	client.unblock()

	res := awaitPWrite(t, resCh)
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

// TestMutatingRPCNotSentAfterSoftInterrupt verifies that rpcfs refuses a first
// mutating RPC after a soft interruption. It returns ERESTARTSYS with zero
// side-effect marks so the caller can restart cleanly.
func TestMutatingRPCNotSentAfterSoftInterrupt(t *testing.T) {
	client, fd, hostPath := openStallWriteFile(t, 0)
	client.unblock()
	ctx := newTrackerCtx()
	ctx.softInterrupt()

	res := awaitPWrite(t, startPWrite(ctx, fd, "hello"))
	if res.n != 0 || !linuxerr.Equals(linuxerr.ERESTARTSYS, res.err) {
		t.Fatalf("PWrite = (%d, %v), want (0, ERESTARTSYS)", res.n, res.err)
	}
	if got := ctx.marks.Load(); got != 0 {
		t.Fatalf("MarkSideEffect calls = %d, want 0", got)
	}
	if got := client.calls.Load(); got != 0 {
		t.Fatalf("peer Write calls = %d, want 0", got)
	}
	if raw, err := os.ReadFile(hostPath); err != nil || len(raw) != 0 {
		t.Fatalf("host file = (%q, %v), want empty", raw, err)
	}
}

// TestMutatingRPCNotSentWhenAlreadyAbandoned verifies that an already
// abandoned tracker context refuses new mutating RPCs even after a mark.
func TestMutatingRPCNotSentWhenAlreadyAbandoned(t *testing.T) {
	client, fd, hostPath := openStallWriteFile(t, 0)
	client.unblock()
	ctx := newTrackerCtx()
	ctx.MarkSideEffect()
	ctx.cancel()

	res := awaitPWrite(t, startPWrite(ctx, fd, "hello"))
	if res.n != 0 || !linuxerr.Equals(linuxerr.ERESTARTSYS, res.err) {
		t.Fatalf("PWrite = (%d, %v), want (0, ERESTARTSYS)", res.n, res.err)
	}
	if got := client.calls.Load(); got != 0 {
		t.Fatalf("peer Write calls = %d, want 0", got)
	}
	if raw, err := os.ReadFile(hostPath); err != nil || len(raw) != 0 {
		t.Fatalf("host file = (%q, %v), want empty", raw, err)
	}
}

// TestMutatingRPCAbandonedOnCancel verifies that cancellation still abandons a
// mutating RPC waiting after a soft interruption.
func TestMutatingRPCAbandonedOnCancel(t *testing.T) {
	client, fd, _ := openStallWriteFile(t, 0)
	ctx := newTrackerCtx()
	resCh := startPWrite(ctx, fd, "hello")
	awaitEnter(t, client.entered)

	ctx.softInterrupt()
	ctx.cancel()
	res := awaitPWrite(t, resCh)
	if res.n != 0 || !linuxerr.Equals(linuxerr.ERESTARTSYS, res.err) {
		t.Fatalf("PWrite = (%d, %v), want (0, ERESTARTSYS)", res.n, res.err)
	}
}

// lateInterruptCtx soft-interrupts itself during its first Interrupted check.
// It exercises a soft interruption between the refusal check and
// MarkSideEffect.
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

// TestMutatingRPCSoftInterruptAfterRefusalCheck verifies that a soft
// interruption after the refusal check does not abort after MarkSideEffect.
// rpcfs sends the RPC once and waits for its reply.
func TestMutatingRPCSoftInterruptAfterRefusalCheck(t *testing.T) {
	client, fd, hostPath := openStallWriteFile(t, 0)
	client.unblock()
	ctx := &lateInterruptCtx{trackerCtx: newTrackerCtx()}

	res := awaitPWrite(t, startPWrite(ctx, fd, "hello"))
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

// TestAbandonedWriteChunkIsImmutable verifies that an abandoned write RPC
// goroutine reads only its own offset and slice without racing under -race.
func TestAbandonedWriteChunkIsImmutable(t *testing.T) {
	client, fd, _ := openStallWriteFile(t, 0)
	client.unblock()
	for range 100 {
		ctx := newTrackerCtx()
		resCh := startPWrite(ctx, fd, "hello")
		ctx.cancel()
		res := awaitPWrite(t, resCh)
		validAborted := res.n == 0 && linuxerr.Equals(linuxerr.ERESTARTSYS, res.err)
		validCompleted := res.n == 5 && res.err == nil
		if !validAborted && !validCompleted {
			t.Fatalf("PWrite = (%d, %v), want (0, ERESTARTSYS) or (5, nil)", res.n, res.err)
		}
	}
}

// TestTrackedWriteStopsAfterConfirmedChunkOnSoftInterrupt verifies that a soft
// interruption during chunk 1 ends a multi-chunk write with the confirmed
// count. rpcfs must not send chunk 2.
func TestTrackedWriteStopsAfterConfirmedChunkOnSoftInterrupt(t *testing.T) {
	const chunk = 512
	client, fd, hostPath := openStallWriteFile(t, chunk)
	ctx := newTrackerCtx()
	done := startPWrite(ctx, fd, strings.Repeat("a", chunk)+strings.Repeat("b", chunk))
	awaitEnter(t, client.entered)
	ctx.softInterrupt()
	client.unblock()
	res := awaitPWrite(t, done)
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

// TestQuiesceAcquireClientHonorsSoftInterrupt verifies that a marked caller
// waiting for save quiesce in acquireClient unblocks on soft interruption
// instead of deadlocking rpcfs.QuiesceForSave.
func TestQuiesceAcquireClientHonorsSoftInterrupt(t *testing.T) {
	m := newStallMount(t, 0)
	m.client.unblock()
	if err := m.fs.quiesceForSave(t.Context()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.fs.resumeAfterSave() })

	ctx := newTrackerCtx()
	ctx.MarkSideEffect()
	errCh := make(chan error, 1)
	go func() {
		errCh <- m.vfsObj.MkdirAt(ctx, m.creds, m.pop("blocked-dir"), &vfs.MkdirOptions{Mode: 0o755})
	}()

	awaitEnter(t, ctx.blocked)
	ctx.softInterrupt()
	select {
	case err := <-errCh:
		if !linuxerr.Equals(linuxerr.ERESTARTSYS, err) {
			t.Fatalf("MkdirAt during quiesce = %v, want ERESTARTSYS", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("MkdirAt deadlocked in acquireClient during quiesce")
	}
	if got := m.client.calls.Load(); got != 0 {
		t.Fatalf("peer calls = %d, want 0", got)
	}
}

// TestSetStatAbandonStopsSecondRPC verifies that canceling a tracker context
// after Truncate prevents SetStatAt from sending a trailing Chmod RPC.
func TestSetStatAbandonStopsSecondRPC(t *testing.T) {
	m := newStallMount(t, 0)
	hostPath := filepath.Join(m.dir, "f")
	if err := os.WriteFile(hostPath, []byte("hello"), 0o644); err != nil {
		t.Fatal(err)
	}
	m.client.unblock()
	ctx := newTrackerCtx()
	m.client.onTruncate = ctx.cancel

	err := m.vfsObj.SetStatAt(ctx, m.creds, m.pop("f"), &vfs.SetStatOptions{
		Stat: linux.Statx{
			Mask: linux.STATX_SIZE | linux.STATX_MODE,
			Size: 2,
			Mode: 0o600,
		},
	})
	if !linuxerr.Equals(linuxerr.ERESTARTSYS, err) {
		t.Fatalf("SetStatAt = %v, want ERESTARTSYS", err)
	}
	if got := m.client.calls.Load(); got != 1 {
		t.Fatalf("peer mutating calls = %d, want 1 (Truncate only)", got)
	}
	fi, err := os.Stat(hostPath)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Size() != 2 {
		t.Fatalf("file size = %d, want 2", fi.Size())
	}
	if fi.Mode().Perm() == 0o600 {
		t.Fatalf("file mode changed to %o after abandonment", fi.Mode().Perm())
	}
}

// TestMetadataMutatingRPCsRespectSoftInterrupt verifies that metadata mutators
// refuse before sending on soft interrupt and finish sent RPCs through a soft
// interrupt.
func TestMetadataMutatingRPCsRespectSoftInterrupt(t *testing.T) {
	cases := []struct {
		name  string
		setup func(t *testing.T, m *stallMount)
		run   func(ctx gvcontext.Context, m *stallMount) error
	}{
		{
			name: "MkdirAt",
			run: func(ctx gvcontext.Context, m *stallMount) error {
				return m.vfsObj.MkdirAt(ctx, m.creds, m.pop("d"), &vfs.MkdirOptions{Mode: 0o755})
			},
		},
		{
			name: "SymlinkAt",
			run: func(ctx gvcontext.Context, m *stallMount) error {
				return m.vfsObj.SymlinkAt(ctx, m.creds, m.pop("lnk"), "target")
			},
		},
		{
			name: "UnlinkAt",
			setup: func(t *testing.T, m *stallMount) {
				if err := os.WriteFile(filepath.Join(m.dir, "u"), []byte("x"), 0o644); err != nil {
					t.Fatal(err)
				}
			},
			run: func(ctx gvcontext.Context, m *stallMount) error {
				return m.vfsObj.UnlinkAt(ctx, m.creds, m.pop("u"))
			},
		},
		{
			name: "RmdirAt",
			setup: func(t *testing.T, m *stallMount) {
				if err := os.Mkdir(filepath.Join(m.dir, "rd"), 0o755); err != nil {
					t.Fatal(err)
				}
			},
			run: func(ctx gvcontext.Context, m *stallMount) error {
				return m.vfsObj.RmdirAt(ctx, m.creds, m.pop("rd"))
			},
		},
		{
			name: "RenameAt",
			setup: func(t *testing.T, m *stallMount) {
				if err := os.WriteFile(filepath.Join(m.dir, "src"), []byte("x"), 0o644); err != nil {
					t.Fatal(err)
				}
			},
			run: func(ctx gvcontext.Context, m *stallMount) error {
				return m.vfsObj.RenameAt(ctx, m.creds, m.pop("src"), m.pop("dst"), &vfs.RenameOptions{})
			},
		},
		{
			name: "OpenAtCreate",
			run: func(ctx gvcontext.Context, m *stallMount) error {
				fd, err := m.vfsObj.OpenAt(ctx, m.creds, m.pop("created"), &vfs.OpenOptions{
					Flags: linux.O_CREAT | linux.O_RDWR,
					Mode:  0o644,
				})
				if fd != nil {
					fd.DecRef(gvcontext.Background())
				}
				return err
			},
		},
		{
			name: "OpenAtTrunc",
			setup: func(t *testing.T, m *stallMount) {
				if err := os.WriteFile(filepath.Join(m.dir, "tr"), []byte("abc"), 0o644); err != nil {
					t.Fatal(err)
				}
			},
			run: func(ctx gvcontext.Context, m *stallMount) error {
				fd, err := m.vfsObj.OpenAt(ctx, m.creds, m.pop("tr"), &vfs.OpenOptions{
					Flags: linux.O_WRONLY | linux.O_TRUNC,
				})
				if fd != nil {
					fd.DecRef(gvcontext.Background())
				}
				return err
			},
		},
		{
			name: "SetStatChmod",
			setup: func(t *testing.T, m *stallMount) {
				if err := os.WriteFile(filepath.Join(m.dir, "cm"), []byte("a"), 0o644); err != nil {
					t.Fatal(err)
				}
			},
			run: func(ctx gvcontext.Context, m *stallMount) error {
				return m.vfsObj.SetStatAt(ctx, m.creds, m.pop("cm"), &vfs.SetStatOptions{
					Stat: linux.Statx{Mask: linux.STATX_MODE, Mode: 0o600},
				})
			},
		},
		{
			name: "SetStatUtimens",
			setup: func(t *testing.T, m *stallMount) {
				if err := os.WriteFile(filepath.Join(m.dir, "ut"), []byte("a"), 0o644); err != nil {
					t.Fatal(err)
				}
			},
			run: func(ctx gvcontext.Context, m *stallMount) error {
				return m.vfsObj.SetStatAt(ctx, m.creds, m.pop("ut"), &vfs.SetStatOptions{
					Stat: linux.Statx{
						Mask:  linux.STATX_MTIME,
						Mtime: linux.StatxTimestamp{Sec: 1700000000},
					},
				})
			},
		},
		{
			name: "FDSetStatTruncate",
			setup: func(t *testing.T, m *stallMount) {
				if err := os.WriteFile(filepath.Join(m.dir, "ft"), []byte("abcd"), 0o644); err != nil {
					t.Fatal(err)
				}
			},
			run: func(ctx gvcontext.Context, m *stallMount) error {
				bg := gvcontext.Background()
				fd, err := m.vfsObj.OpenAt(bg, m.creds, m.pop("ft"), &vfs.OpenOptions{Flags: linux.O_WRONLY})
				if err != nil {
					return err
				}
				defer fd.DecRef(bg)
				return fd.SetStat(ctx, vfs.SetStatOptions{
					Stat: linux.Statx{Mask: linux.STATX_SIZE, Size: 1},
				})
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name+"/RefusedBeforeSend", func(t *testing.T) {
			m := newStallMount(t, 0)
			if tc.setup != nil {
				tc.setup(t, m)
			}
			m.client.unblock()
			ctx := newTrackerCtx()
			ctx.softInterrupt()
			err := tc.run(ctx, m)
			if !linuxerr.Equals(linuxerr.ERESTARTSYS, err) {
				t.Fatalf("%s = %v, want ERESTARTSYS", tc.name, err)
			}
			if got := ctx.marks.Load(); got != 0 {
				t.Fatalf("%s marks = %d, want 0", tc.name, got)
			}
			if got := m.client.calls.Load(); got != 0 {
				t.Fatalf("%s peer calls = %d, want 0", tc.name, got)
			}
		})

		t.Run(tc.name+"/WaitsAfterSend", func(t *testing.T) {
			m := newStallMount(t, 0)
			if tc.setup != nil {
				tc.setup(t, m)
			}
			ctx := newTrackerCtx()
			errCh := make(chan error, 1)
			go func() { errCh <- tc.run(ctx, m) }()
			awaitEnter(t, m.client.entered)
			ctx.softInterrupt()
			dwell := time.NewTimer(30 * time.Millisecond)
			defer dwell.Stop()
			select {
			case err := <-errCh:
				m.client.unblock()
				t.Fatalf("%s returned %v before peer replied", tc.name, err)
			case <-dwell.C:
			}
			m.client.unblock()
			deadline := time.NewTimer(5 * time.Second)
			defer deadline.Stop()
			select {
			case err := <-errCh:
				if err != nil {
					t.Fatalf("%s = %v, want nil", tc.name, err)
				}
			case <-deadline.C:
				t.Fatalf("timed out waiting for %s", tc.name)
			}
			if got := ctx.marks.Load(); got != 1 {
				t.Fatalf("%s marks = %d, want 1", tc.name, got)
			}
		})
	}
}
