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
	"io"
	"sync"

	"z.gfire.dev/gvx/pkg/abi/linux"
	gvcontext "z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/netbackend"
	"z.gfire.dev/gvx/pkg/sentry/inet"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/sentry/pgalloc"
	"z.gfire.dev/gvx/pkg/sentry/socket/netfilter"
	"z.gfire.dev/gvx/pkg/sentry/socket/netstack"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
	"z.gfire.dev/gvx/pkg/waiter"
)

type restoreContextKey int

const (
	ctxRestoreStdio restoreContextKey = iota
	ctxRestoreNetnsHook
	ctxRestoreCollector
)

type restoreStdioCollector struct {
	mu    sync.Mutex
	ttys  []*ttyState
	pumps []*stdinPump
}

func withRestoreCollector(ctx context.Context, c *restoreStdioCollector) context.Context {
	if gctx, ok := ctx.(gvcontext.Context); ok {
		return gvcontext.WithValue(gctx, ctxRestoreCollector, c)
	}
	return context.WithValue(ctx, ctxRestoreCollector, c)
}

func restoreCollectorFromContext(ctx context.Context) *restoreStdioCollector {
	if ctx == nil {
		return nil
	}
	c, _ := ctx.Value(ctxRestoreCollector).(*restoreStdioCollector)
	return c
}

// RestoreStdio carries the host standard streams attached during checkpoint restore.
type RestoreStdio struct {
	Stdin   io.Reader
	Stdout  io.Writer
	Stderr  io.Writer
	RawHost *bool
}

type restoreStdioBinding struct {
	stdio    RestoreStdio
	stdoutMu *sync.Mutex
	stderrMu *sync.Mutex
}

// WithRestoreStdio binds host stdio streams to ctx for state.Load rebinding.
func WithRestoreStdio(ctx context.Context, stdio RestoreStdio) context.Context {
	stdoutMu := new(sync.Mutex)
	stderrMu := stdoutMu
	if !mustShareWriterMu(stdio.Stderr, stdio.Stdout) {
		stderrMu = new(sync.Mutex)
	}
	binding := restoreStdioBinding{
		stdio:    stdio,
		stdoutMu: stdoutMu,
		stderrMu: stderrMu,
	}
	if gctx, ok := ctx.(gvcontext.Context); ok {
		return gvcontext.WithValue(gctx, ctxRestoreStdio, binding)
	}
	return context.WithValue(ctx, ctxRestoreStdio, binding)
}

func restoreStdioBindingFromContext(ctx context.Context) (restoreStdioBinding, bool) {
	if ctx == nil {
		return restoreStdioBinding{}, false
	}
	binding, ok := ctx.Value(ctxRestoreStdio).(restoreStdioBinding)
	return binding, ok
}

// RestoreStdioFromContext reads the host stdio streams bound to ctx.
func RestoreStdioFromContext(ctx context.Context) (RestoreStdio, bool) {
	binding, ok := restoreStdioBindingFromContext(ctx)
	return binding.stdio, ok
}

// NetnsStackHook builds a guest network stack for a newly unshared network namespace.
type NetnsStackHook func(k *kernel.Kernel, opts netbackend.StackOptions) (inet.Stack, error)

// WithRestoreNetnsHook binds a guest network-namespace stack hook to ctx for state.Load.
func WithRestoreNetnsHook(ctx context.Context, hook NetnsStackHook) context.Context {
	if gctx, ok := ctx.(gvcontext.Context); ok {
		return gvcontext.WithValue(gctx, ctxRestoreNetnsHook, hook)
	}
	return context.WithValue(ctx, ctxRestoreNetnsHook, hook)
}

// RestoreNetnsHookFromContext reads the guest network-namespace stack hook bound to ctx.
func RestoreNetnsHookFromContext(ctx context.Context) NetnsStackHook {
	if ctx == nil {
		return nil
	}
	hook, _ := ctx.Value(ctxRestoreNetnsHook).(NetnsStackHook)
	return hook
}

// stdioStreamKind identifies which host stream backs a stdioDevice or stdioFD.
type stdioStreamKind uint8

const (
	stdioStreamStdin stdioStreamKind = iota
	stdioStreamStdout
	stdioStreamStderr
	stdioStreamCTTY
	stdioStreamConsole
)

func resolveRestoreStderr(stdio RestoreStdio, sharedOutErr bool) io.Writer {
	if stdio.Stderr == nil && sharedOutErr {
		return stdio.Stdout
	}
	return stdio.Stderr
}

func rebindStdioStream(ctx context.Context, stream stdioStreamKind, sharedOutErr bool, tty *ttyState) (io.Reader, io.Writer, *sync.Mutex) {
	binding, hasStdio := restoreStdioBindingFromContext(ctx)
	var reader io.Reader
	var writer io.Writer
	if hasStdio {
		switch {
		case tty != nil && tty.outputOnly:
			writer = binding.stdio.Stdout
		case tty != nil && stream == stdioStreamStderr:
			reader, writer = binding.stdio.Stdin, resolveRestoreStderr(binding.stdio, sharedOutErr)
		case tty != nil:
			reader, writer = binding.stdio.Stdin, binding.stdio.Stdout
		case stream == stdioStreamStdin:
			reader = binding.stdio.Stdin
		case stream == stdioStreamStdout:
			writer = binding.stdio.Stdout
		case stream == stdioStreamStderr:
			writer = resolveRestoreStderr(binding.stdio, sharedOutErr)
		}
	}
	if stream == stdioStreamStderr {
		if hasStdio {
			if (binding.stdio.Stderr == nil && sharedOutErr) || mustShareWriterMu(writer, binding.stdio.Stdout) {
				if tty != nil {
					return reader, writer, tty.outMu
				}
				return reader, writer, binding.stdoutMu
			}
			return reader, writer, binding.stderrMu
		}
		if tty != nil && sharedOutErr {
			return reader, writer, tty.outMu
		}
		return reader, writer, new(sync.Mutex)
	}
	if tty != nil {
		return reader, writer, tty.outMu
	}
	if hasStdio && stream == stdioStreamStdout {
		return reader, writer, binding.stdoutMu
	}
	return reader, writer, new(sync.Mutex)
}

// ttyState implements kernel.TTYOperations for a guest console or host terminal.
//
// +stateify savable
type ttyState struct {
	// Lock order: deliveryMu before mu, then wq.
	deliveryMu  sync.Mutex    `state:"nosave"`
	mu          sync.Mutex    `state:"nosave"`
	saveResumed chan struct{} `state:"nosave"`
	termios     linux.KernelTermios
	winsize     linux.Winsize
	fgPgrp      int32
	session     int32
	rawHost     bool
	outputOnly  bool
	lineBuf     []byte
	readBuf     []byte
	pendingEOF  bool
	hostEOF     bool
	hostErr     error `state:"nosave"`
	stopped     bool
	pumpStarted bool `state:"nosave"`

	in    io.Reader   `state:"nosave"`
	out   io.Writer   `state:"nosave"`
	outMu *sync.Mutex `state:"nosave"`
	ktty  *kernel.TTY
	wq    waiter.Queue
}

var _ kernel.TTYOperations = (*ttyState)(nil)

func (t *ttyState) afterLoad(ctx context.Context) {
	t.outMu = new(sync.Mutex)
	binding, hasStdio := restoreStdioBindingFromContext(ctx)
	if hasStdio {
		t.outMu = binding.stdoutMu
		t.out = binding.stdio.Stdout
		t.hostErr = nil
		t.stopped = false
	}
	if t.outputOnly {
		t.in = nil
		t.rawHost = false
		t.hostEOF = true
		return
	}
	if hasStdio {
		t.in = binding.stdio.Stdin
		if binding.stdio.RawHost != nil {
			t.rawHost = *binding.stdio.RawHost
		}
	}
	t.hostEOF = t.in == nil
	if c := restoreCollectorFromContext(ctx); c != nil {
		c.mu.Lock()
		c.ttys = append(c.ttys, t)
		c.mu.Unlock()
	}
}

// ActivateRestoredTTY starts the background host terminal reader pump when a
// restored TTY has a live stdin stream.
func (t *ttyState) ActivateRestoredTTY() {
	if t == nil {
		return
	}
	t.ensurePumpStarted()
}

// stdinPump reads a host io.Reader in a helper goroutine so guest reads stay interruptible.
//
// At most one host read runs at a time. The pump starts a read only when a guest
// read or poll waits for input, avoiding read-ahead beyond one chunk.
//
// +stateify savable
type stdinPump struct {
	r  io.Reader `state:"nosave"`
	wq waiter.Queue

	// Lock order: deliveryMu before mu, then wq.
	deliveryMu  sync.Mutex    `state:"nosave"`
	mu          sync.Mutex    `state:"nosave"`
	saveResumed chan struct{} `state:"nosave"`
	// buf holds bytes returned by the host reader that the guest has not consumed yet.
	buf []byte
	// err records the terminal error returned by the host reader.
	err error `state:"nosave"`
	// pending reports whether a helper goroutine currently reads the host stream.
	pending bool `state:"nosave"`
	// stopped reports whether the sandbox stopped the pump.
	stopped bool `state:"nosave"`
	// readDone closes when the active helper goroutine exits.
	readDone chan struct{} `state:"nosave"`
}

func (p *stdinPump) afterLoad(ctx context.Context) {
	if stdio, ok := RestoreStdioFromContext(ctx); ok {
		p.r = stdio.Stdin
	}
	if p.r == nil {
		p.err = io.EOF
	}
	if c := restoreCollectorFromContext(ctx); c != nil {
		c.mu.Lock()
		c.pumps = append(c.pumps, p)
		c.mu.Unlock()
	}
}

// stdioDevice implements vfs.Device for guest standard streams and /dev/console.
//
// Standard streams live on a private tmpfs mount so guests can reopen
// /dev/std* and /proc/self/fd/N. /dev/console registers as char device 5:1.
//
// +stateify savable
type stdioDevice struct {
	stream       stdioStreamKind
	sharedOutErr bool
	reader       io.Reader   `state:"nosave"`
	writer       io.Writer   `state:"nosave"`
	tty          *ttyState   `state:"wait"`
	pump         *stdinPump  `state:"wait"`
	mu           *sync.Mutex `state:"nosave"`
}

var _ vfs.Device = (*stdioDevice)(nil)

func (d *stdioDevice) afterLoad(ctx context.Context) {
	d.reader, d.writer, d.mu = rebindStdioStream(ctx, d.stream, d.sharedOutErr, d.tty)
}

// stdioFD implements vfs.FileDescriptionImpl for guest standard streams,
// /dev/console, and /dev/tty.
//
// +stateify savable
type stdioFD struct {
	vfsfd vfs.FileDescription
	vfs.FileDescriptionDefaultImpl
	vfs.NoLockFD

	stream       stdioStreamKind
	sharedOutErr bool
	dev          *stdioDevice `state:"wait"`
	reader       io.Reader    `state:"nosave"`
	writer       io.Writer    `state:"nosave"`
	tty          *ttyState    `state:"wait"`
	pump         *stdinPump   `state:"wait"`
	mu           *sync.Mutex  `state:"nosave"`
}

var _ vfs.FileDescriptionImpl = (*stdioFD)(nil)

func (f *stdioFD) afterLoad(ctx context.Context) {
	if f.dev != nil {
		f.reader = f.dev.reader
		f.writer = f.dev.writer
		f.mu = f.dev.mu
	} else {
		f.reader, f.writer, f.mu = rebindStdioStream(ctx, f.stream, f.sharedOutErr, f.tty)
	}
	if (f.stream == stdioStreamConsole || f.stream == stdioStreamCTTY) && f.vfsfd.Dentry() != nil {
		if !f.vfsfd.IsReadable() {
			f.reader = nil
		}
		if !f.vfsfd.IsWritable() {
			f.writer = nil
		}
	}
}

// guestNetnsCreator creates the loopback network stack of a newly unshared guest network namespace.
//
// +stateify savable
type guestNetnsCreator struct {
	k                 *kernel.Kernel
	rawSockets        bool
	packetSocketWrite bool
	memoryBytes       uint64
	// A sandbox with nftables refuses checkpoints, so a restored one has none.
	nftables        bool           `state:"nosave"`
	createStackHook NetnsStackHook `state:"nosave"`
}

var _ inet.NetworkStackCreator = (*guestNetnsCreator)(nil)

func newGuestNetnsCreator(k *kernel.Kernel, opts netbackend.StackOptions) *guestNetnsCreator {
	return &guestNetnsCreator{
		k:                 k,
		rawSockets:        opts.RawSockets,
		packetSocketWrite: opts.PacketSocketWrite,
		memoryBytes:       opts.MemoryBytes,
		nftables:          opts.NFTables,
	}
}

func (c *guestNetnsCreator) stackOptions() netbackend.StackOptions {
	return netbackend.StackOptions{
		RawSockets:        c.rawSockets,
		IPTables:          netfilter.DefaultLinuxTables,
		PacketSocketWrite: c.packetSocketWrite,
		MemoryBytes:       c.memoryBytes,
		NFTables:          c.nftables,
	}
}

func (c *guestNetnsCreator) afterLoad(ctx context.Context) {
	c.createStackHook = RestoreNetnsHookFromContext(ctx)
}

// CreateStack implements inet.NetworkStackCreator.CreateStack.
func (c *guestNetnsCreator) CreateStack() (inet.Stack, error) {
	opts := c.stackOptions()
	var root *netstack.Stack
	if c.k != nil {
		if rootNS := c.k.RootNetworkNamespace(); rootNS != nil {
			root, _ = rootNS.Stack().(*netstack.Stack)
		}
	}
	if root != nil && root.Stack != nil {
		opts.Clock = root.Stack.Clock()
	}
	if c.createStackHook != nil {
		return c.createStackHook(c.k, opts)
	}
	st, err := netbackend.NewLoopbackStack(opts)
	if err != nil {
		return nil, err
	}
	if c.k == nil {
		stack := netstack.NewStack(st, 0)
		stack.InitConntrackLimit(nil)
		return stack, nil
	}
	stack := netstack.NewStack(st, c.k.UniqueID())
	// Linux copies IPv4 forwarding switches and rp_filter from the root network namespace.
	if root != nil {
		if err := stack.InheritForwarding(root); err != nil {
			stack.Destroy()
			return nil, fmt.Errorf("gvx: copy the forwarding switches to a new network namespace: %w", err)
		}
		netfilter.ShareRecentModule(st, root.Stack)
		stack.InheritRPFilter(root)
	}
	stack.InitConntrackLimit(root)
	return stack, nil
}

// memoryFileChunks stores mapped hostfs and ext4lite file chunks inside the kernel MemoryFile.
//
// +stateify savable
type memoryFileChunks struct {
	*pgalloc.MemoryFile `state:"nosave"`
}

func (m *memoryFileChunks) afterLoad(ctx context.Context) {
	if mf := pgalloc.MemoryFileFromContext(ctx); mf != nil {
		m.MemoryFile = mf
	}
}
