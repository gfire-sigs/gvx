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
	"errors"
	"reflect"
	"sync/atomic"
	"testing"
	"time"

	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/sentry/fsimpl/rpcfs"
)

// countingRPCFSClient counts the requests that reach it.
type countingRPCFSClient struct {
	calls atomic.Int64
}

func (c *countingRPCFSClient) Stat(context.Context, string) (rpcfs.Entry, error) {
	c.calls.Add(1)
	return rpcfs.Entry{}, nil
}
func (c *countingRPCFSClient) Readdir(context.Context, string) ([]rpcfs.Entry, error) {
	c.calls.Add(1)
	return nil, nil
}
func (c *countingRPCFSClient) Read(context.Context, string, int64, int64) ([]byte, error) {
	c.calls.Add(1)
	return nil, nil
}
func (c *countingRPCFSClient) Write(context.Context, string, int64, []byte) (int64, error) {
	c.calls.Add(1)
	return 0, nil
}
func (c *countingRPCFSClient) Create(context.Context, string, uint32, uint32) (rpcfs.Entry, error) {
	c.calls.Add(1)
	return rpcfs.Entry{}, nil
}
func (c *countingRPCFSClient) Mkdir(context.Context, string, uint32) error {
	c.calls.Add(1)
	return nil
}
func (c *countingRPCFSClient) Unlink(context.Context, string) error { c.calls.Add(1); return nil }
func (c *countingRPCFSClient) Rmdir(context.Context, string) error  { c.calls.Add(1); return nil }
func (c *countingRPCFSClient) Rename(context.Context, string, string) error {
	c.calls.Add(1)
	return nil
}
func (c *countingRPCFSClient) Truncate(context.Context, string, int64) error {
	c.calls.Add(1)
	return nil
}
func (c *countingRPCFSClient) Chmod(context.Context, string, uint32) error {
	c.calls.Add(1)
	return nil
}
func (c *countingRPCFSClient) Utimens(context.Context, string, int64, int64, bool, bool) error {
	c.calls.Add(1)
	return nil
}
func (c *countingRPCFSClient) Readlink(context.Context, string) (string, error) {
	c.calls.Add(1)
	return "", nil
}
func (c *countingRPCFSClient) Symlink(context.Context, string, string) error {
	c.calls.Add(1)
	return nil
}
func (c *countingRPCFSClient) Close() error { return nil }

type sizedRPCFSClient struct{ countingRPCFSClient }

func (*sizedRPCFSClient) MaxChunkBytes() int64 { return 4242 }

type watchRPCFSClient struct {
	countingRPCFSClient
	handlers atomic.Int64
}

func (c *watchRPCFSClient) Watch(context.Context, string) error   { c.calls.Add(1); return nil }
func (c *watchRPCFSClient) Unwatch(context.Context, string) error { c.calls.Add(1); return nil }
func (c *watchRPCFSClient) SetNotifyHandler(func(rpcfs.NotifyEvent)) {
	c.handlers.Add(1)
}

type sizedWatchRPCFSClient struct{ watchRPCFSClient }

func (*sizedWatchRPCFSClient) MaxChunkBytes() int64 { return 4242 }

// requestMethods returns the methods of iface that send a request. Close and
// the two methods that send nothing are not requests.
func requestMethods(iface reflect.Type) []reflect.Method {
	var out []reflect.Method
	for i := range iface.NumMethod() {
		m := iface.Method(i)
		switch m.Name {
		case "Close", "SetNotifyHandler", "MaxChunkBytes":
			continue
		}
		out = append(out, m)
	}
	return out
}

// callRequest calls the method of client with zero arguments and ctx, and
// returns its error result.
func callRequest(t *testing.T, client any, m reflect.Method, ctx context.Context) error {
	t.Helper()
	fn := reflect.ValueOf(client).MethodByName(m.Name)
	if !fn.IsValid() {
		t.Fatalf("the client has no method %s", m.Name)
	}
	ctxType := reflect.TypeOf((*context.Context)(nil)).Elem()
	args := make([]reflect.Value, m.Type.NumIn())
	for i := range args {
		in := m.Type.In(i)
		if in == ctxType {
			args[i] = reflect.ValueOf(ctx)
		} else {
			args[i] = reflect.Zero(in)
		}
	}
	results := fn.Call(args)
	err, _ := results[len(results)-1].Interface().(error)
	return err
}

// TestGatedRPCFSClientGatesEveryRequest calls each request method of the
// rpcfs client interfaces through the wrapper. The list of methods comes from
// the interfaces, so a method that rpcfs adds later fails this test until the
// wrapper has it.
func TestGatedRPCFSClientGatesEveryRequest(t *testing.T) {
	s := &Sandbox{extSync: &externalSync{}}
	src := s.extSync.gate.NewSource("data")
	inner := &sizedWatchRPCFSClient{}
	client := s.gateRPCFSClient(inner)
	methods := append(requestMethods(reflect.TypeOf((*rpcfs.Client)(nil)).Elem()),
		requestMethods(reflect.TypeOf((*rpcfs.WatchClient)(nil)).Elem())...)
	if len(methods) < 16 {
		t.Fatalf("found %d request methods, want the 14 of Client and the 2 of WatchClient", len(methods))
	}

	// Without a promise each request reaches the client.
	for _, m := range methods {
		before := inner.calls.Load()
		if err := callRequest(t, client, m, context.Background()); err != nil {
			t.Errorf("%s without a promise: %v", m.Name, err)
		}
		if got := inner.calls.Load() - before; got != 1 {
			t.Errorf("%s without a promise reached the client %d times, want 1", m.Name, got)
		}
	}

	// While a promise waits, a request waits. The end of its context is an
	// interrupted call, and the request does not reach the client.
	src.Promised(1)
	for _, m := range methods {
		ctx, cancel := context.WithCancel(context.Background())
		before := inner.calls.Load()
		done := make(chan error, 1)
		go func() { done <- callRequest(t, client, m, ctx) }()
		select {
		case err := <-done:
			t.Errorf("%s returned %v while a promise waits", m.Name, err)
		default:
		}
		cancel()
		if err := <-done; !errors.Is(err, linuxerr.EINTR) {
			t.Errorf("%s after the end of its context = %v, want EINTR", m.Name, err)
		}
		if got := inner.calls.Load() - before; got != 0 {
			t.Errorf("%s reached the client %d times while a promise waited", m.Name, got)
		}
	}

	// A request that waits leaves after the durable event.
	waited := make(chan error, 1)
	before := inner.calls.Load()
	go func() { _, err := client.Write(context.Background(), "f", 0, []byte("x")); waited <- err }()
	src.Durable(1)
	if err := <-waited; err != nil {
		t.Fatalf("Write after the durable event: %v", err)
	}
	if got := inner.calls.Load() - before; got != 1 {
		t.Fatalf("Write after the durable event reached the client %d times, want 1", got)
	}

	// After a lost change no request reaches the client.
	src.Promised(2)
	src.Failed(errors.New("injected flush failure"))
	for _, m := range methods {
		before := inner.calls.Load()
		if err := callRequest(t, client, m, context.Background()); !errors.Is(err, linuxerr.EIO) {
			t.Errorf("%s after a lost change = %v, want EIO", m.Name, err)
		}
		if got := inner.calls.Load() - before; got != 0 {
			t.Errorf("%s reached the client %d times after a lost change", m.Name, got)
		}
	}
}

// TestGatedRPCFSClientOfAClosedSandboxSendsNothing closes the gate, as Close
// of the sandbox does. A request that waits ends with an I/O error, and no
// request reaches the client.
func TestGatedRPCFSClientOfAClosedSandboxSendsNothing(t *testing.T) {
	s := &Sandbox{extSync: &externalSync{}}
	src := s.extSync.gate.NewSource("data")
	inner := &countingRPCFSClient{}
	client := s.gateRPCFSClient(inner)
	src.Promised(1)
	waited := make(chan error, 1)
	go func() { _, err := client.Write(context.Background(), "f", 0, []byte("x")); waited <- err }()
	select {
	case err := <-waited:
		t.Fatalf("Write returned %v while a promise waits", err)
	case <-time.After(20 * time.Millisecond):
	}
	s.extSync.gate.Close()
	if err := <-waited; !errors.Is(err, linuxerr.EIO) {
		t.Fatalf("Write of a closed sandbox = %v, want EIO", err)
	}
	if err := client.Unlink(context.Background(), "f"); !errors.Is(err, linuxerr.EIO) {
		t.Fatalf("Unlink of a closed sandbox = %v, want EIO", err)
	}
	if got := inner.calls.Load(); got != 0 {
		t.Fatalf("%d requests reached the client of a closed sandbox", got)
	}
}

// TestGatedRPCFSClientKeepsTheOptionalInterfaces makes sure that the wrapper
// has the optional interfaces of its client, and no other.
func TestGatedRPCFSClientKeepsTheOptionalInterfaces(t *testing.T) {
	s := &Sandbox{extSync: &externalSync{}}
	for name, tc := range map[string]struct {
		inner          rpcfs.Client
		sizer, watcher bool
	}{
		"plain":           {inner: &countingRPCFSClient{}},
		"sizer":           {inner: &sizedRPCFSClient{}, sizer: true},
		"watcher":         {inner: &watchRPCFSClient{}, watcher: true},
		"sizer and watch": {inner: &sizedWatchRPCFSClient{}, sizer: true, watcher: true},
	} {
		client := s.gateRPCFSClient(tc.inner)
		if client == tc.inner {
			t.Errorf("%s: the sandbox with the option returned the client without a gate", name)
		}
		sizer, isSizer := client.(rpcfs.ChunkSizer)
		if isSizer != tc.sizer {
			t.Errorf("%s: ChunkSizer = %v, want %v", name, isSizer, tc.sizer)
		}
		if isSizer && sizer.MaxChunkBytes() != 4242 {
			t.Errorf("%s: MaxChunkBytes = %d, want that of the client", name, sizer.MaxChunkBytes())
		}
		watcher, isWatcher := client.(rpcfs.WatchClient)
		if isWatcher != tc.watcher {
			t.Errorf("%s: WatchClient = %v, want %v", name, isWatcher, tc.watcher)
		}
		if isWatcher {
			watcher.SetNotifyHandler(func(rpcfs.NotifyEvent) {})
			var handlers int64
			switch inner := tc.inner.(type) {
			case *watchRPCFSClient:
				handlers = inner.handlers.Load()
			case *sizedWatchRPCFSClient:
				handlers = inner.handlers.Load()
			}
			if handlers != 1 {
				t.Errorf("%s: the handler reached the client %d times, want 1", name, handlers)
			}
		}
	}
	// A sandbox without the option keeps the client as it is.
	plain := &Sandbox{}
	inner := &countingRPCFSClient{}
	if got := plain.gateRPCFSClient(inner); got != rpcfs.Client(inner) {
		t.Errorf("a sandbox without the option wrapped the client")
	}
}
