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

package gvx

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"

	"z.gfire.dev/gvx/pkg/abi/linux"
	gvcontext "z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/fspath"
	"z.gfire.dev/gvx/pkg/sentry/fsimpl/rpcfs"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
)

// softTrackerCtx wraps a task context with the soft interruption contract of
// the io_uring worker context (rpcfs.SideEffectTracker).
type softTrackerCtx struct {
	gvcontext.Context
	marks     atomic.Int32
	softOnce  sync.Once
	softCh    chan struct{}
	abandonCh chan struct{}
}

var _ rpcfs.SideEffectTracker = (*softTrackerCtx)(nil)

func newSoftTrackerCtx(parent gvcontext.Context) *softTrackerCtx {
	return &softTrackerCtx{
		Context:   parent,
		softCh:    make(chan struct{}),
		abandonCh: make(chan struct{}),
	}
}

func (c *softTrackerCtx) softInterrupt() { c.softOnce.Do(func() { close(c.softCh) }) }

func (c *softTrackerCtx) Interrupted() bool {
	select {
	case <-c.softCh:
		return true
	default:
		return false
	}
}

func (c *softTrackerCtx) Block(ch <-chan struct{}) error {
	select {
	case <-c.softCh:
		return linuxerr.ErrInterrupted
	case <-ch:
		return nil
	}
}

func (c *softTrackerCtx) MarkSideEffect()            { c.marks.Add(1) }
func (c *softTrackerCtx) HasSideEffect() bool        { return c.marks.Load() != 0 }
func (c *softTrackerCtx) Abandoned() <-chan struct{} { return c.abandonCh }

// TestRPCFSCreateExclTruncNotSplitBySoftInterrupt verifies that a soft
// interruption arriving after the real local peer created a file for
// OPENAT(O_CREAT|O_EXCL|O_TRUNC) does not split the open. Before the fix, rpcfs
// sent a redundant Truncate after Create, refused it because the context was
// interrupted, and returned ERESTARTSYS with the new file present, so a retry
// failed with EEXIST.
func TestRPCFSCreateExclTruncNotSplitBySoftInterrupt(t *testing.T) {
	hostDir := t.TempDir()
	base, _, _, err := openLocalRPCFSClient(hostDir, false)
	if err != nil {
		t.Fatalf("openLocalRPCFSClient: %v", err)
	}
	var (
		tracker    atomic.Pointer[softTrackerCtx]
		truncCalls atomic.Int32
	)
	cli := &hookRPCFSClient{
		Client: base,
		onCreate: func(ctx context.Context, rel string, mode, flags uint32) (rpcfs.Entry, error) {
			e, err := base.Create(ctx, rel, mode, flags)
			// Checkpoint quiesce interrupts the worker after the peer
			// created the file and before the reply arrives.
			if tr := tracker.Load(); tr != nil {
				tr.softInterrupt()
			}
			return e, err
		},
		onTruncate: func(ctx context.Context, rel string, size int64) error {
			truncCalls.Add(1)
			return base.Truncate(ctx, rel, size)
		},
	}
	h := bootCkptIOUringKernel(t, "rpcfs-create-trunc")
	mountHookRPCFS(t, h, hostDir, cli)

	h.run(t, func(task *kernel.Task) error {
		tr := newSoftTrackerCtx(task)
		tracker.Store(tr)
		root := task.FSContext().RootDirectory()
		defer root.DecRef(task)
		fd, err := task.Kernel().VFS().OpenAt(tr, task.Credentials(), &vfs.PathOperation{
			Root:  root,
			Start: root,
			Path:  fspath.Parse("/rpc/new.txt"),
		}, &vfs.OpenOptions{
			Flags: linux.O_WRONLY | linux.O_CREAT | linux.O_EXCL | linux.O_TRUNC,
			Mode:  0o644,
		})
		if err != nil {
			return fmt.Errorf("OpenAt(O_CREAT|O_EXCL|O_TRUNC) after a soft interruption between Create and Truncate = %v, want success (the peer already created the file)", err)
		}
		fd.DecRef(task)
		if got := tr.marks.Load(); got != 1 {
			return fmt.Errorf("MarkSideEffect calls = %d, want 1", got)
		}
		return nil
	})
	if got := truncCalls.Load(); got != 0 {
		t.Fatalf("peer Truncate calls = %d, want 0 (Create already returned an empty file)", got)
	}
	if st, err := os.Stat(filepath.Join(hostDir, "new.txt")); err != nil || st.Size() != 0 {
		t.Fatalf("host file = (%v, %v), want an empty file", st, err)
	}
}

// TestRPCFSOpenCreateTruncSendsNoSecondTruncate verifies the rpcfs Create
// contract: Create applies O_TRUNC in its own open, so OpenAt never truncates
// again after its own Create. The peer here reports a nonempty file, as when a
// host writer appends between the truncating open and the stat. Before the
// fix, rpcfs decided by size alone, sent a second Truncate, and discarded that
// host data.
func TestRPCFSOpenCreateTruncSendsNoSecondTruncate(t *testing.T) {
	hostDir := t.TempDir()
	base, _, _, err := openLocalRPCFSClient(hostDir, false)
	if err != nil {
		t.Fatalf("openLocalRPCFSClient: %v", err)
	}
	const hostData = "host"
	var truncCalls atomic.Int32
	cli := &hookRPCFSClient{
		Client: base,
		onCreate: func(ctx context.Context, rel string, mode, flags uint32) (rpcfs.Entry, error) {
			e, err := base.Create(ctx, rel, mode, flags)
			if err != nil {
				return e, err
			}
			// A host writer appends after the truncating open.
			if err := os.WriteFile(filepath.Join(hostDir, "new.txt"), []byte(hostData), 0o644); err != nil {
				return rpcfs.Entry{}, err
			}
			e.Size = int64(len(hostData))
			return e, nil
		},
		onTruncate: func(ctx context.Context, rel string, size int64) error {
			truncCalls.Add(1)
			return base.Truncate(ctx, rel, size)
		},
	}
	h := bootCkptIOUringKernel(t, "rpcfs-create-trunc-once")
	mountHookRPCFS(t, h, hostDir, cli)

	h.run(t, func(task *kernel.Task) error {
		root := task.FSContext().RootDirectory()
		defer root.DecRef(task)
		fd, err := task.Kernel().VFS().OpenAt(task, task.Credentials(), &vfs.PathOperation{
			Root:  root,
			Start: root,
			Path:  fspath.Parse("/rpc/new.txt"),
		}, &vfs.OpenOptions{
			Flags: linux.O_WRONLY | linux.O_CREAT | linux.O_TRUNC,
			Mode:  0o644,
		})
		if err != nil {
			return fmt.Errorf("OpenAt(O_CREAT|O_TRUNC) = %v, want success", err)
		}
		fd.DecRef(task)
		return nil
	})
	if got := truncCalls.Load(); got != 0 {
		t.Fatalf("peer Truncate calls = %d, want 0 (Create applies O_TRUNC)", got)
	}
	if b, err := os.ReadFile(filepath.Join(hostDir, "new.txt")); err != nil || string(b) != hostData {
		t.Fatalf("host file = (%q, %v), want %q", b, err, hostData)
	}
}
