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

package gpurender

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"time"

	"golang.org/x/sys/windows"
	"z.gfire.dev/gvx/ext/extensions/gpu/gpuproto"
)

// ErrNoBacking reports that the Windows transport has no shared-memory backing
// for a resource or a blob. It wraps errors.ErrUnsupported.
var ErrNoBacking = fmt.Errorf("gpurender: the Windows transport has no shared-memory backing for resources and blobs: %w", errors.ErrUnsupported)

// Client is the connection to one renderer process. All methods are safe for
// concurrent use.
type Client struct {
	opts      Options  // timeouts filled with defaults
	req       *os.File // requests to the renderer; closed by lose
	rep       *os.File // replies from the renderer; closed by lose
	proc      *process
	capsets   map[capsetKey][]byte // immutable after Start
	build     string               // immutable after Start
	mode      gpuproto.Mode        // immutable after Start
	writeSem  chan struct{}        // capacity 1; held while one frame is written
	failed    chan struct{}        // closed by lose after every pending call got its lost result
	done      chan struct{}        // closed by lose after failed
	wg        sync.WaitGroup       // reader, deadline loop, waiter, stderr pump, undo goroutines
	closeOnce sync.Once

	mu            sync.Mutex
	nextSeq       uint32             // guarded by mu
	pending       map[uint32]*call   // guarded by mu; nil after loss
	head, tail    *call              // guarded by mu; FIFO order of pending calls
	headSince     time.Time          // guarded by mu; when the previous head reply promoted c.head
	frameDeadline time.Time          // guarded by mu; when the frame in transit must be complete; zero between frames
	lost          error              // guarded by mu; set once
	sink          gpuproto.EventSink // guarded by mu
	lostDelivered bool               // guarded by mu: the reader finished with no sink, or called RendererLost
}

// Start starts the renderer at opts.Path, completes the handshake (HELLO,
// then GET_CAPSET for every capset version), and returns a Client. It must
// run before the host lockdown. A failure returns a *StartError, and Start
// has then killed and reaped the process. ctx bounds the start together with
// opts.StartTimeout.
func Start(ctx context.Context, opts Options) (*Client, error) {
	opts = opts.withDefaults()
	if !opts.Mode.Valid() {
		return nil, &StartError{
			Path:     opts.Path,
			ExitCode: -1,
			Err:      fmt.Errorf("unknown renderer mode %d", opts.Mode),
		}
	}
	if !filepath.IsAbs(opts.Path) {
		return nil, &StartError{
			Path:     opts.Path,
			ExitCode: -1,
			Err:      errors.New("renderer path is not absolute"),
		}
	}
	if err := ctx.Err(); err != nil {
		return nil, &StartError{
			Path:     opts.Path,
			ExitCode: -1,
			Err:      err,
		}
	}

	proc, req, rep, errR, err := startProcess(ctx, opts)
	if err != nil {
		return nil, &StartError{
			Path:     opts.Path,
			ExitCode: -1,
			Err:      err,
		}
	}

	c := &Client{
		opts:     opts,
		req:      req,
		rep:      rep,
		proc:     proc,
		capsets:  make(map[capsetKey][]byte),
		writeSem: make(chan struct{}, 1),
		failed:   make(chan struct{}),
		done:     make(chan struct{}),
		nextSeq:  1,
		pending:  make(map[uint32]*call),
	}

	c.wg.Add(4)
	go c.readLoop()
	go c.deadlineLoop()
	go c.waitProcess()
	go func() {
		defer c.wg.Done()
		pumpStderr(errR, opts.Log, proc.tail)
	}()

	failStart := func(cause error) (*Client, error) {
		c.lose(cause, true)
		c.wg.Wait()
		return nil, &StartError{
			Path:     opts.Path,
			ExitCode: exitCode(c.proc),
			Stderr:   c.proc.tail.lines(),
			Err:      cause,
		}
	}

	hctx, cancel := context.WithTimeout(ctx, opts.StartTimeout)
	defer cancel()

	helloPayload := gpuproto.AppendPayload(nil, gpuproto.HelloRequest{
		Version: gpuproto.Version,
		Mode:    opts.Mode,
	})
	helloCall := &call{
		op:      gpuproto.OpHello,
		timeout: opts.StartTimeout,
		done:    make(chan result, 1),
	}
	res, err := c.roundTrip(hctx, helloCall, helloPayload, nil)
	if err != nil {
		return failStart(err)
	}
	info, err := gpuproto.DecodeHello(res.payload)
	if err != nil {
		return failStart(err)
	}
	if info.Version != gpuproto.Version {
		return failStart(fmt.Errorf("HELLO version %d, want %d", info.Version, gpuproto.Version))
	}
	if info.Mode != opts.Mode {
		return failStart(fmt.Errorf("HELLO mode %s, want %s", info.Mode, opts.Mode))
	}
	allowedCapsets := opts.Mode.Capsets()
	primaryCapset := opts.Mode.PrimaryCapset()
	seenCapsets := make(map[uint32]bool, len(info.Caps))
	for _, capInfo := range info.Caps {
		if !slices.Contains(allowedCapsets, capInfo.ID) || seenCapsets[capInfo.ID] {
			return failStart(fmt.Errorf("HELLO capset %d is not a capset of mode %s", capInfo.ID, opts.Mode))
		}
		seenCapsets[capInfo.ID] = true
	}
	if !seenCapsets[primaryCapset] {
		return failStart(fmt.Errorf("HELLO has no capset %d for mode %s", primaryCapset, opts.Mode))
	}
	c.build = info.Build

	for _, capInfo := range info.Caps {
		for version := uint32(0); version <= capInfo.MaxVersion; version++ {
			reqPayload := gpuproto.AppendPayload(nil, gpuproto.GetCapsetRequest{
				ID:      capInfo.ID,
				Version: version,
			})
			cl := &call{
				op:               gpuproto.OpGetCapset,
				expectCapsetSize: capInfo.MaxSize,
				timeout:          opts.StartTimeout,
				done:             make(chan result, 1),
			}
			capRes, err := c.roundTrip(hctx, cl, reqPayload, nil)
			if err != nil {
				return failStart(err)
			}
			if uint32(len(capRes.payload)) != capInfo.MaxSize {
				return failStart(fmt.Errorf("GET_CAPSET (%d, %d) length %d, want %d", capInfo.ID, version, len(capRes.payload), capInfo.MaxSize))
			}
			c.capsets[capsetKey{id: capInfo.ID, version: version}] = append([]byte(nil), capRes.payload...)
		}
	}
	c.mode = info.Mode

	return c, nil
}

func (c *Client) waitProcess() {
	defer c.wg.Done()
	c.proc.wait()
	close(c.proc.exited)
	c.lose(exitCause(c.proc), true)
}

// CreateBlob returns ErrNoBacking. The Windows transport has no descriptor
// for the shared memory of a blob.
func (c *Client) CreateBlob(ctx context.Context, req gpuproto.BlobCreate) (gpuproto.Blob, error) {
	if err := c.lostErr(); err != nil {
		return gpuproto.Blob{}, err
	}
	return gpuproto.Blob{}, ErrNoBacking
}

// CreateResource returns ErrNoBacking. The Windows transport has no descriptor
// for the shared memory of a resource.
func (c *Client) CreateResource(ctx context.Context, req gpuproto.ResourceCreate) (gpuproto.Blob, error) {
	if err := c.lostErr(); err != nil {
		return gpuproto.Blob{}, err
	}
	return gpuproto.Blob{}, ErrNoBacking
}

// Close ends the renderer. It marks the client lost and closes both pipes, so
// the renderer reads end of file. It waits up to KillGrace for the exit. It
// then ends the Job Object, also when the renderer exited, so that no process
// of the renderer keeps running. It then waits for every goroutine of the
// client. Close returns nil and is safe to call more than once. Later calls on
// the client return an error that wraps gpuproto.ErrRendererLost.
func (c *Client) Close() error {
	c.closeOnce.Do(func() {
		c.lose(errClosed, false)
		timer := time.NewTimer(KillGrace)
		select {
		case <-c.proc.exited:
			timer.Stop()
		case <-timer.C:
		}
		c.proc.kill()
		c.wg.Wait()
	})
	return nil
}

// lose marks the client lost with cause, fails every pending call, closes both
// pipes, and kills the process when kill is true. Only the first call has an
// effect. It never calls the sink. The close of a pipe ends a blocked read or
// write, also when a process that the renderer started still holds the other
// end.
func (c *Client) lose(cause error, kill bool) {
	c.mu.Lock()
	if c.lost != nil {
		c.mu.Unlock()
		return
	}
	lostErr := fmt.Errorf("%w: %w", gpuproto.ErrRendererLost, cause)
	c.lost = lostErr
	var notify []*call
	for _, cl := range c.pending {
		if cl.done != nil && !cl.abandoned {
			notify = append(notify, cl)
		}
	}
	c.pending = nil
	c.head = nil
	c.tail = nil
	c.headSince = time.Time{}
	c.frameDeadline = time.Time{}
	c.mu.Unlock()

	// Deliver lost results to all pending callers before closing c.failed so
	// readLoop never invokes RendererLost while a caller is still waiting.
	for _, cl := range notify {
		cl.done <- result{err: lostErr}
	}
	close(c.failed)
	close(c.done)
	if kill {
		c.proc.kill()
	}
	_ = c.req.Close()
	_ = c.rep.Close()
}

// deadlineLoop inspects the FIFO head every deadlineTick. It loses the
// renderer when that head exceeds its budget. The budget of an unwritten head
// bounds its frame write. The budget of a written head bounds its reply.
// A queued call behind the head does not expire until earlier replies arrive.
// The renderer reads a frame only after it answers the frame before it.
// So the write of a follower can block while the head is in its budget.
// Invariant: only the request that the renderer can serve now has a running
// clock. The loop also loses the renderer when a frame stays incomplete past
// RequestTimeout. It exits when c.done closes.
func (c *Client) deadlineLoop() {
	defer c.wg.Done()
	ticker := time.NewTicker(deadlineTick)
	defer ticker.Stop()
	for {
		select {
		case <-c.done:
			return
		case now := <-ticker.C:
			var (
				expired bool
				written bool
				stalled bool
				expSeq  uint32
				expOp   gpuproto.Op
				expTO   time.Duration
			)
			c.mu.Lock()
			if cl := c.head; cl != nil && !cl.deadline.IsZero() && now.After(cl.deadline) {
				expired = true
				expSeq = cl.seq
				expOp = cl.op
				expTO = cl.timeout
				written = !cl.writtenAt.IsZero()
			}
			if !c.frameDeadline.IsZero() && now.After(c.frameDeadline) {
				stalled = true
			}
			c.mu.Unlock()
			if stalled {
				c.lose(fmt.Errorf("%w: incomplete frame within %s", ErrRendererHung, c.opts.RequestTimeout), true)
				return
			}
			if expired && !written {
				c.lose(fmt.Errorf("%w: write of %s seq %d did not finish within %s", ErrRendererHung, expOp, expSeq, expTO), true)
				return
			}
			if expired {
				c.lose(fmt.Errorf("%w: no reply to %s seq %d within %s", ErrRendererHung, expOp, expSeq, expTO), true)
				return
			}
		}
	}
}

// undo runs cleanup for an abandoned request on a new goroutine. The reader
// goroutine must never write to the pipe, because a writer that holds writeSem
// can wait for the reader to drain replies.
func (c *Client) undo(fn func()) {
	c.wg.Add(1)
	go func() {
		defer c.wg.Done()
		fn()
	}()
}

// armFrame starts the frame deadline when the first byte of a frame arrives.
func (c *Client) armFrame() {
	c.mu.Lock()
	if c.frameDeadline.IsZero() && c.lost == nil {
		c.frameDeadline = time.Now().Add(c.opts.RequestTimeout)
	}
	c.mu.Unlock()
}

// clearFrame ends the frame deadline when a whole frame has arrived.
func (c *Client) clearFrame() {
	c.mu.Lock()
	c.frameDeadline = time.Time{}
	c.mu.Unlock()
}

// readExact fills buf from the reply pipe. When startsFrame is true, end of
// file before the first byte is io.EOF; any other end of file is
// io.ErrUnexpectedEOF. The first byte of a frame arms the frame deadline.
func (c *Client) readExact(buf []byte, startsFrame bool) error {
	got := 0
	for got < len(buf) {
		n, err := c.rep.Read(buf[got:])
		if n > 0 {
			got += n
			c.armFrame()
		}
		if err != nil {
			if errors.Is(err, io.EOF) && (got > 0 || !startsFrame) {
				return io.ErrUnexpectedEOF
			}
			return err
		}
	}
	return nil
}

// readLoop reads frames until an error, dispatches replies and events, and
// delivers RendererLost once when it ends.
func (c *Client) readLoop() {
	defer c.wg.Done()
	var hdrBuf [gpuproto.HeaderSize]byte

	for {
		if err := c.readExact(hdrBuf[:], true); err != nil {
			cause := err
			if isPeerCloseErr(err) {
				fallback := err
				if errors.Is(err, io.EOF) {
					fallback = errors.New("renderer closed the connection")
				}
				cause = c.peerExitCause(fallback)
			}
			c.lose(cause, true)
			break
		}

		hdr, err := gpuproto.ParseHeader(hdrBuf[:], gpuproto.FromRenderer)
		if err != nil {
			c.lose(fmt.Errorf("protocol error: %w", err), true)
			break
		}
		if hdr.Flags&gpuproto.FlagFD != 0 {
			c.lose(fmt.Errorf("protocol error: %s has FlagFD, and the Windows transport carries no descriptor", hdr.Op), true)
			break
		}

		var payload []byte
		if hdr.PayloadLen > 0 {
			payload = make([]byte, hdr.PayloadLen)
			if err := c.readExact(payload, false); err != nil {
				cause := fmt.Errorf("read %s payload: %w", hdr.Op, err)
				if isPeerCloseErr(err) {
					cause = c.peerExitCause(cause)
				}
				c.lose(cause, true)
				break
			}
		}
		c.clearFrame()

		if hdr.Flags&gpuproto.FlagEvent != 0 {
			if !c.dispatchEvent(hdr, payload) {
				break
			}
			continue
		}

		if !c.dispatchReply(hdr, payload, nil) {
			break
		}
	}

	<-c.failed
	c.mu.Lock()
	sink := c.sink
	lostErr := c.lost
	c.lostDelivered = true
	c.mu.Unlock()
	if sink != nil {
		sink.RendererLost(lostErr)
	}
}

// isPeerCloseErr reports whether err means that the renderer closed its end of
// a pipe.
func isPeerCloseErr(err error) bool {
	return errors.Is(err, io.EOF) ||
		errors.Is(err, io.ErrUnexpectedEOF) ||
		errors.Is(err, windows.ERROR_BROKEN_PIPE) ||
		errors.Is(err, windows.ERROR_NO_DATA) ||
		errors.Is(err, windows.ERROR_PIPE_NOT_CONNECTED)
}

// peerExitCause waits briefly for the renderer to exit after a pipe end closed.
// The close can race with a self-exit of the renderer. The wait lets the loss
// cause keep the *ExitError.
func (c *Client) peerExitCause(fallback error) error {
	if c.proc == nil || c.lostErr() != nil {
		return fallback
	}
	timer := time.NewTimer(KillGrace)
	defer timer.Stop()
	select {
	case <-c.proc.exited:
		return exitCause(c.proc)
	case <-c.done:
		return fallback
	case <-timer.C:
		return fallback
	}
}

// acquireWriteSem acquires the single-writer token. When ctx is not nil,
// cancellation wakes the waiter before the call enters c.pending.
func (c *Client) acquireWriteSem(ctx context.Context) error {
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return err
		}
		select {
		case c.writeSem <- struct{}{}:
			return nil
		case <-ctx.Done():
			return ctx.Err()
		case <-c.done:
			return c.lostErr()
		}
	}
	select {
	case c.writeSem <- struct{}{}:
		return nil
	case <-c.done:
		return c.lostErr()
	}
}

// writeFrameLocked writes the whole frame while the caller holds writeSem. A
// write error loses the renderer. The write has no deadline of its own: it can
// block while the renderer serves earlier requests, and deadlineLoop bounds it
// from the time that its call is the FIFO head. A loss closes the pipe, which
// ends a blocked write.
func (c *Client) writeFrameLocked(op gpuproto.Op, frame net.Buffers) error {
	if err := c.lostErr(); err != nil {
		return err
	}
	for _, part := range frame {
		if _, err := c.req.Write(part); err != nil {
			cause := fmt.Errorf("write %s: %w", op, err)
			if isPeerCloseErr(err) {
				cause = c.peerExitCause(cause)
			}
			c.lose(cause, true)
			return c.lostErr()
		}
	}
	return nil
}
