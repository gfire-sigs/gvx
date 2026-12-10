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

	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/sentry/fsimpl/rpcfs"
)

// gateRPCFSClient puts an rpcfs client behind the output gate of the sandbox.
// It returns client for a sandbox without an ExternalSync volume.
//
// The peer of an rpcfs mount is a store outside the sandbox. Each request is
// an output: a write changes that store, and a read names the file that the
// guest wants. A request therefore waits until the promises of that moment
// are durable (the wait form of the gate). The guest task that made the
// request blocks in rpcfs, and a signal ends the wait, because rpcfs cancels
// the context of the request.
//
// The wrapper keeps the optional interfaces of client, because rpcfs asks for
// them with a type assertion.
func (s *Sandbox) gateRPCFSClient(client rpcfs.Client) rpcfs.Client {
	x := s.extSync
	if x == nil || client == nil {
		return client
	}
	g := &gatedRPCFSClient{Client: client, wait: x.gate.WaitNow}
	sizer, hasSizer := client.(rpcfs.ChunkSizer)
	watcher, hasWatcher := client.(rpcfs.WatchClient)
	switch {
	case hasSizer && hasWatcher:
		return &gatedRPCFSSizedWatchClient{gatedRPCFSWatchClient{g, watcher}, sizer}
	case hasWatcher:
		return &gatedRPCFSWatchClient{g, watcher}
	case hasSizer:
		return &gatedRPCFSSizedClient{g, sizer}
	}
	return g
}

// gatedRPCFSClient is an rpcfs client whose requests wait at the output gate.
type gatedRPCFSClient struct {
	rpcfs.Client
	wait func(context.Context) error
}

// pass blocks until the request can leave. rpcfs needs a Linux error: the end
// of ctx is an interrupted call, and a failed or closed gate is an I/O error,
// because the request never reaches the store.
func (c *gatedRPCFSClient) pass(ctx context.Context) error {
	if err := c.wait(ctx); err != nil {
		if ctx.Err() != nil {
			return linuxerr.EINTR
		}
		return linuxerr.EIO
	}
	return nil
}

func (c *gatedRPCFSClient) Stat(ctx context.Context, relPath string) (rpcfs.Entry, error) {
	if err := c.pass(ctx); err != nil {
		return rpcfs.Entry{}, err
	}
	return c.Client.Stat(ctx, relPath)
}

func (c *gatedRPCFSClient) Readdir(ctx context.Context, relPath string) ([]rpcfs.Entry, error) {
	if err := c.pass(ctx); err != nil {
		return nil, err
	}
	return c.Client.Readdir(ctx, relPath)
}

func (c *gatedRPCFSClient) Read(ctx context.Context, relPath string, offset, length int64) ([]byte, error) {
	if err := c.pass(ctx); err != nil {
		return nil, err
	}
	return c.Client.Read(ctx, relPath, offset, length)
}

func (c *gatedRPCFSClient) Write(ctx context.Context, relPath string, offset int64, data []byte) (int64, error) {
	if err := c.pass(ctx); err != nil {
		return 0, err
	}
	return c.Client.Write(ctx, relPath, offset, data)
}

func (c *gatedRPCFSClient) Create(ctx context.Context, relPath string, mode, flags uint32) (rpcfs.Entry, error) {
	if err := c.pass(ctx); err != nil {
		return rpcfs.Entry{}, err
	}
	return c.Client.Create(ctx, relPath, mode, flags)
}

func (c *gatedRPCFSClient) Mkdir(ctx context.Context, relPath string, mode uint32) error {
	if err := c.pass(ctx); err != nil {
		return err
	}
	return c.Client.Mkdir(ctx, relPath, mode)
}

func (c *gatedRPCFSClient) Unlink(ctx context.Context, relPath string) error {
	if err := c.pass(ctx); err != nil {
		return err
	}
	return c.Client.Unlink(ctx, relPath)
}

func (c *gatedRPCFSClient) Rmdir(ctx context.Context, relPath string) error {
	if err := c.pass(ctx); err != nil {
		return err
	}
	return c.Client.Rmdir(ctx, relPath)
}

func (c *gatedRPCFSClient) Rename(ctx context.Context, oldRel, newRel string) error {
	if err := c.pass(ctx); err != nil {
		return err
	}
	return c.Client.Rename(ctx, oldRel, newRel)
}

func (c *gatedRPCFSClient) Truncate(ctx context.Context, relPath string, size int64) error {
	if err := c.pass(ctx); err != nil {
		return err
	}
	return c.Client.Truncate(ctx, relPath, size)
}

func (c *gatedRPCFSClient) Chmod(ctx context.Context, relPath string, mode uint32) error {
	if err := c.pass(ctx); err != nil {
		return err
	}
	return c.Client.Chmod(ctx, relPath, mode)
}

func (c *gatedRPCFSClient) Utimens(ctx context.Context, relPath string, atimeNS, mtimeNS int64, setAtime, setMtime bool) error {
	if err := c.pass(ctx); err != nil {
		return err
	}
	return c.Client.Utimens(ctx, relPath, atimeNS, mtimeNS, setAtime, setMtime)
}

func (c *gatedRPCFSClient) Readlink(ctx context.Context, relPath string) (string, error) {
	if err := c.pass(ctx); err != nil {
		return "", err
	}
	return c.Client.Readlink(ctx, relPath)
}

func (c *gatedRPCFSClient) Symlink(ctx context.Context, target, linkRel string) error {
	if err := c.pass(ctx); err != nil {
		return err
	}
	return c.Client.Symlink(ctx, target, linkRel)
}

// gatedRPCFSSizedClient keeps the rpcfs.ChunkSizer of the client. The size is
// a fact about the transport, so it does not wait.
type gatedRPCFSSizedClient struct {
	*gatedRPCFSClient
	rpcfs.ChunkSizer
}

// gatedRPCFSWatchClient keeps the rpcfs.WatchClient of the client. A watch
// names a path of the guest to the peer, so it waits. The events that the
// peer sends come in, so they do not wait.
type gatedRPCFSWatchClient struct {
	*gatedRPCFSClient
	watcher rpcfs.WatchClient
}

func (c *gatedRPCFSWatchClient) Watch(ctx context.Context, relPath string) error {
	if err := c.pass(ctx); err != nil {
		return err
	}
	return c.watcher.Watch(ctx, relPath)
}

func (c *gatedRPCFSWatchClient) Unwatch(ctx context.Context, relPath string) error {
	if err := c.pass(ctx); err != nil {
		return err
	}
	return c.watcher.Unwatch(ctx, relPath)
}

func (c *gatedRPCFSWatchClient) SetNotifyHandler(fn func(rpcfs.NotifyEvent)) {
	c.watcher.SetNotifyHandler(fn)
}

type gatedRPCFSSizedWatchClient struct {
	gatedRPCFSWatchClient
	rpcfs.ChunkSizer
}
