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
	"testing"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/fspath"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/sentry/arch"
	"z.gfire.dev/gvx/pkg/sentry/fsimpl/rpcfs"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
)

type hookRPCFSClient struct {
	rpcfs.Client
	onWrite  func(ctx context.Context, rel string, off int64, data []byte) (int64, error)
	onCreate func(ctx context.Context, rel string, mode, flags uint32) (rpcfs.Entry, error)
	onRead   func(ctx context.Context, rel string, off, length int64) ([]byte, error)
	// onTruncate, when set, replaces Truncate.
	onTruncate func(ctx context.Context, rel string, size int64) error
}

func (c *hookRPCFSClient) Truncate(ctx context.Context, rel string, size int64) error {
	if c.onTruncate != nil {
		return c.onTruncate(ctx, rel, size)
	}
	return c.Client.Truncate(ctx, rel, size)
}

func (c *hookRPCFSClient) Write(ctx context.Context, rel string, off int64, data []byte) (int64, error) {
	if c.onWrite != nil {
		return c.onWrite(ctx, rel, off, data)
	}
	return c.Client.Write(ctx, rel, off, data)
}

func (c *hookRPCFSClient) Create(ctx context.Context, rel string, mode, flags uint32) (rpcfs.Entry, error) {
	if c.onCreate != nil {
		return c.onCreate(ctx, rel, mode, flags)
	}
	return c.Client.Create(ctx, rel, mode, flags)
}

func (c *hookRPCFSClient) Read(ctx context.Context, rel string, off, length int64) ([]byte, error) {
	if c.onRead != nil {
		return c.onRead(ctx, rel, off, length)
	}
	return c.Client.Read(ctx, rel, off, length)
}

func mountHookRPCFS(t *testing.T, h *ckptTaskHarness, hostDir string, cli rpcfs.Client) {
	t.Helper()
	t.Cleanup(func() { _ = cli.Close() })
	h.run(t, func(task *kernel.Task) error {
		vfsObj := task.Kernel().VFS()
		creds := task.Credentials()
		root := task.FSContext().RootDirectory()
		defer root.DecRef(task)

		if err := vfsObj.MkdirAt(task, creds, &vfs.PathOperation{
			Root:  root,
			Start: root,
			Path:  fspath.Parse("/rpc"),
		}, &vfs.MkdirOptions{Mode: 0o755}); err != nil {
			return fmt.Errorf("mkdir /rpc: %w", err)
		}
		fs, rootD, err := rpcfs.NewFilesystemWithOptions(task, vfsObj, cli, rpcfs.Options{
			Target: "/rpc",
			Label:  hostDir,
		})
		if err != nil {
			return fmt.Errorf("rpcfs.NewFilesystemWithOptions: %w", err)
		}
		mnt := vfsObj.NewDisconnectedMount(fs, rootD, &vfs.MountOptions{})
		fs.DecRef(task)
		rootD.DecRef(task)
		if err := vfsObj.ConnectMountAt(task, creds, mnt, &vfs.PathOperation{
			Root:  root,
			Start: root,
			Path:  fspath.Parse("/rpc"),
		}); err != nil {
			mnt.DecRef(task)
			return fmt.Errorf("ConnectMountAt /rpc: %w", err)
		}
		mnt.DecRef(task)
		return nil
	})
}

// ckptRing locates a ring mapped into a task and tracks the SQ tail that the
// task publishes.
type ckptRing struct {
	ringFD    int32
	params    linux.IOUringParams
	ringsAddr hostarch.Addr
	sqesAddr  hostarch.Addr
	sqTail    uint32
}

// q2SubmitOne writes sqe at the SQ tail of r and submits it.
func q2SubmitOne(task *kernel.Task, r *ckptRing, sqe linux.IOUringSqe, opFlags uint32) error {
	slot := r.sqTail & (r.params.SqEntries - 1)
	if err := ckptPutSQE(task, r.sqesAddr, slot, sqe, opFlags); err != nil {
		return err
	}
	r.sqTail++
	if err := ckptPutU32(task, r.ringsAddr+hostarch.Addr(r.params.SqOff.Tail), r.sqTail); err != nil {
		return err
	}
	n, err := ckptInvokeSyscall(task, 426, arch.SyscallArguments{
		{Value: uintptr(r.ringFD)},
		{Value: 1},
		{Value: 0},
		{Value: 0},
		{Value: 0},
		{Value: 0},
	})
	if err != nil {
		return fmt.Errorf("io_uring_enter(1,0): %w", err)
	}
	if n != 1 {
		return fmt.Errorf("io_uring_enter submitted %d, want 1", n)
	}
	return nil
}
