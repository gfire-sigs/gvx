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

//go:build (darwin || linux) && !android

package gpurender

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"path/filepath"
	"slices"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
	"z.gfire.dev/gvx/ext/extensions/gpu/gpuproto"
)

// Client is the connection to one renderer process. All methods are safe for
// concurrent use.
type Client struct {
	opts      Options // timeouts filled with defaults
	conn      *net.UnixConn
	raw       syscall.RawConn
	readOOB   []byte // owned exclusively by readLoop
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
	lost          error              // guarded by mu; set once
	sink          gpuproto.EventSink // guarded by mu
	lostDelivered bool               // guarded by mu: the reader finished with no sink, or called RendererLost
	pinned        bool               // guarded by mu: RecvMsgFD was exposed for a permanent seccomp grant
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

	proc, conn, stderrR, err := startProcess(ctx, opts)
	if err != nil {
		return nil, &StartError{
			Path:     opts.Path,
			ExitCode: -1,
			Err:      err,
		}
	}

	raw, err := conn.SyscallConn()
	if err != nil {
		proc.kill()
		_ = proc.wait()
		_ = conn.Close()
		_ = stderrR.Close()
		return nil, &StartError{
			Path:     opts.Path,
			ExitCode: -1,
			Err:      fmt.Errorf("syscallconn: %w", err),
		}
	}

	c := &Client{
		opts:     opts,
		conn:     conn,
		raw:      raw,
		readOOB:  make([]byte, unix.CmsgSpace(maxControlFDs*4)),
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
		pumpStderr(stderrR, opts.Log, proc.tail)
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
			c.capsets[capsetKey{id: capInfo.ID, version: version}] = bytes.Clone(capRes.payload)
		}
	}
	c.mode = info.Mode

	return c, nil
}

func (c *Client) waitProcess() {
	defer c.wg.Done()
	c.proc.wait()
	close(c.proc.exited)
	c.lose(exitCause(c.proc.state), false)
}

// RecvMsgFD returns the socket descriptor on which the client receives
// renderer frames and ancillary descriptors, or -1 when the client has no
// connected socket. The Linux host lockdown pins SYS_RECVMSG to this exact
// descriptor through ExtensionLockdown.RecvMsgFDs; other platforms do not use
// it. The descriptor is owned by the Client. Pin it with PinForLockdown before
// exposing its number so renderer loss keeps the slot reserved.
func (c *Client) RecvMsgFD() int {
	if c == nil || c.raw == nil {
		return -1
	}
	fd := -1
	if err := c.raw.Control(func(f uintptr) { fd = int(f) }); err != nil {
		return -1
	}
	return fd
}

// PinForLockdown reserves a live socket for a seccomp grant. Once pinned,
// renderer loss disconnects the socket but leaves its descriptor open.
func (c *Client) PinForLockdown() bool {
	if c == nil || c.raw == nil {
		return false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.lost != nil && !c.pinned {
		return false
	}
	c.pinned = true
	return true
}

// CreateBlob creates and attaches a blob, then waits for the reply. On
// success the caller owns Blob.Shm.
func (c *Client) CreateBlob(ctx context.Context, req gpuproto.BlobCreate) (gpuproto.Blob, error) {
	if err := c.lostErr(); err != nil {
		return gpuproto.Blob{}, err
	}
	if err := req.Validate(); err != nil {
		return gpuproto.Blob{}, err
	}
	if err := ctx.Err(); err != nil {
		return gpuproto.Blob{}, fmt.Errorf("gpurender: %s: %w", gpuproto.OpBlobCreate, err)
	}
	payload := gpuproto.AppendPayload(nil, gpuproto.BlobCreateRequest{
		ResID:     req.ResID,
		BlobMem:   req.BlobMem,
		BlobFlags: req.BlobFlags,
		BlobID:    req.BlobID,
		Size:      req.Size,
	})
	cl := &call{
		op:       gpuproto.OpBlobCreate,
		ctxID:    req.CtxID,
		expectFD: req.BlobFlags&gpuproto.BlobFlagMappable != 0,
		blob:     req,
		timeout:  c.opts.RequestTimeout,
		done:     make(chan result, 1),
	}
	res, err := c.roundTrip(ctx, cl, payload, nil)
	if err != nil {
		return gpuproto.Blob{}, err
	}
	return gpuproto.Blob{
		Shm:      res.shm,
		HostSize: res.blobReply.HostSize,
	}, nil
}

// CreateResource creates a virgl resource with a shared-memory backing,
// attaches it to req.CtxID, and waits for the reply. On success the caller
// owns Blob.Shm (never nil) and Blob.HostSize is the backing size.
func (c *Client) CreateResource(ctx context.Context, req gpuproto.ResourceCreate) (gpuproto.Blob, error) {
	if err := c.lostErr(); err != nil {
		return gpuproto.Blob{}, err
	}
	if err := req.Validate(); err != nil {
		return gpuproto.Blob{}, err
	}
	if err := ctx.Err(); err != nil {
		return gpuproto.Blob{}, fmt.Errorf("gpurender: %s: %w", gpuproto.OpResCreate, err)
	}
	payload := gpuproto.AppendPayload(nil, req.Request())
	cl := &call{
		op:       gpuproto.OpResCreate,
		ctxID:    req.CtxID,
		expectFD: true,
		res:      req,
		timeout:  c.opts.RequestTimeout,
		done:     make(chan result, 1),
	}
	res, err := c.roundTrip(ctx, cl, payload, nil)
	if err != nil {
		return gpuproto.Blob{}, err
	}
	return gpuproto.Blob{
		Shm:      res.shm,
		HostSize: res.resReply.HostSize,
	}, nil
}

// Transfer copies between the backing and the host resource and waits for
// the reply. The copy is complete when Transfer returns nil.
func (c *Client) Transfer(ctx context.Context, req gpuproto.Transfer) error {
	if err := c.lostErr(); err != nil {
		return err
	}
	if err := req.Validate(); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("gpurender: %s: %w", gpuproto.OpTransfer, err)
	}
	payload := gpuproto.AppendPayload(nil, req.Request())
	cl := &call{
		op:      gpuproto.OpTransfer,
		ctxID:   req.CtxID,
		timeout: c.opts.SubmitTimeout,
		done:    make(chan result, 1),
	}
	_, err := c.roundTrip(ctx, cl, payload, nil)
	return err
}

// UnrefResource sends RES_UNREF (detach, then unref) and returns without
// waiting for the reply.
func (c *Client) UnrefResource(ctxID, resID uint32) error {
	if err := c.requireRequestIDs(gpuproto.OpResUnref, ctxID, resID); err != nil {
		return err
	}
	payload := gpuproto.AppendPayload(nil, gpuproto.ResUnrefRequest{ResID: resID})
	cl := &call{
		op:      gpuproto.OpResUnref,
		ctxID:   ctxID,
		timeout: c.opts.RequestTimeout,
	}
	return c.send(cl, payload, nil)
}

// Close ends the renderer: it marks the client lost, disconnects the socket so
// the renderer reads end of file, waits up to KillGrace for the exit, sends
// SIGKILL after that, reaps the process, and waits for every goroutine of the
// client. It returns nil. Later calls return an error that wraps
// gpuproto.ErrRendererLost. Close is safe to call more than once.
func (c *Client) Close() error {
	c.closeOnce.Do(func() {
		c.lose(errClosed, false)
		// An asynchronous loss may not have disconnected the socket yet.
		c.shutdownRendererSocket()
		timer := time.NewTimer(KillGrace)
		select {
		case <-c.proc.exited:
			timer.Stop()
		case <-timer.C:
			c.proc.kill()
		}
		c.wg.Wait()
		// The reader has discarded any messages still queued on this socket.
		// Once seccomp is active, the disconnected descriptor stays reserved.
		_ = c.conn.Close()
	})
	return nil
}

// lose fails pending calls and disconnects the socket. Only the first call
// has an effect. It never calls the sink.
func (c *Client) lose(cause error, kill bool) {
	c.mu.Lock()
	if c.lost != nil {
		c.mu.Unlock()
		return
	}
	lostErr := fmt.Errorf("%w: %w", gpuproto.ErrRendererLost, cause)
	c.lost = lostErr
	pend := c.pending
	c.pending = nil
	c.head = nil
	c.tail = nil
	c.headSince = time.Time{}
	pinned := c.pinned
	c.mu.Unlock()

	// Deliver lost results to all pending callers before closing c.failed so
	// readLoop never invokes RendererLost while a caller is still waiting.
	for _, cl := range pend {
		if cl.done != nil && !cl.abandoned {
			cl.done <- result{err: lostErr}
		}
	}
	close(c.failed)
	close(c.done)
	if kill {
		c.proc.kill()
	}
	if pinned {
		c.shutdownRendererSocket()
		return
	}
	_ = c.conn.Close()
}

// shutdownRendererSocket wakes blocked reads and writes without freeing the fd.
func (c *Client) shutdownRendererSocket() {
	if c == nil || c.raw == nil {
		return
	}
	_ = c.raw.Control(func(fd uintptr) {
		_ = unix.Shutdown(int(fd), unix.SHUT_RDWR)
	})
}

// drainPinnedRendererSocket discards unread rights before the reader exits.
// A shutdown prevents further sends but does not empty a Linux socket queue.
// With no ancillary buffer, the kernel discards the queued rights itself.
func (c *Client) drainPinnedRendererSocket() {
	c.mu.Lock()
	pinned := c.pinned
	c.mu.Unlock()
	if !pinned {
		return
	}
	c.shutdownRendererSocket()
	_ = c.raw.Control(func(fd uintptr) {
		var discard [4096]byte
		for {
			n, _, _, _, err := unix.Recvmsg(int(fd), discard[:], nil, unix.MSG_DONTWAIT)
			if err == unix.EINTR {
				continue
			}
			if err != nil || n == 0 {
				return
			}
		}
	})
}

// deadlineLoop inspects the FIFO head every deadlineTick and loses the
// renderer when that head exceeds its budget. The budget of an unwritten head
// bounds its frame write, and the budget of a written head bounds its reply.
// Queued calls behind the head do not expire until earlier replies arrive: the
// renderer reads a frame only after it answers the frame before it, so the
// write of a follower can block for as long as the head is in its budget.
// Invariant: only the request that the renderer can serve now has a running
// clock. Disconnecting the socket ends a blocked write. The loop exits when
// c.done closes.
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
			c.mu.Unlock()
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

// undo runs cleanup for an abandoned request on a new goroutine because the
// reader goroutine must never write to the socket (a writer holding writeSem
// can wait for the reader to drain replies).
func (c *Client) undo(fn func()) {
	c.wg.Add(1)
	go func() {
		defer c.wg.Done()
		fn()
	}()
}

// readLoop reads frames until an error, dispatches replies and events, and
// delivers RendererLost once when it ends.
func (c *Client) readLoop() {
	defer c.wg.Done()
	var hdrBuf [gpuproto.HeaderSize]byte

	for {
		deadlineArmed := false
		shm, err := c.readHeader(&hdrBuf, &deadlineArmed)
		if err != nil {
			cause := err
			kill := true
			if isPeerCloseErr(err) {
				fallback := err
				if errors.Is(err, io.EOF) {
					fallback = errors.New("renderer closed the connection")
				}
				cause, kill = c.peerExitCause(fallback)
			}
			c.lose(cause, kill)
			break
		}

		hdr, err := gpuproto.ParseHeader(hdrBuf[:], gpuproto.FromRenderer)
		if err != nil {
			closeHandle(shm)
			c.lose(fmt.Errorf("protocol error: %w", err), true)
			break
		}

		hasFD := shm != nil
		wantFD := hdr.Flags&gpuproto.FlagFD != 0
		if hasFD != wantFD {
			closeHandle(shm)
			c.lose(fmt.Errorf("protocol error: %s FlagFD=%v with descriptor present=%v", hdr.Op, wantFD, hasFD), true)
			break
		}

		var payload []byte
		if hdr.PayloadLen > 0 {
			payload = make([]byte, hdr.PayloadLen)
			if err := c.readPayload(payload, &deadlineArmed); err != nil {
				closeHandle(shm)
				fallback := fmt.Errorf("read %s payload: %w", hdr.Op, err)
				cause, kill := fallback, true
				if isPeerCloseErr(err) {
					cause, kill = c.peerExitCause(fallback)
				}
				c.lose(cause, kill)
				break
			}
		}

		if deadlineArmed {
			if err := c.conn.SetReadDeadline(time.Time{}); err != nil {
				closeHandle(shm)
				c.lose(fmt.Errorf("clear read deadline: %w", err), true)
				break
			}
		}

		if hdr.Flags&gpuproto.FlagEvent != 0 {
			if !c.dispatchEvent(hdr, payload) {
				break
			}
			continue
		}

		if !c.dispatchReply(hdr, payload, shm) {
			break
		}
	}

	<-c.failed
	c.drainPinnedRendererSocket()
	c.mu.Lock()
	sink := c.sink
	lostErr := c.lost
	c.lostDelivered = true
	c.mu.Unlock()
	if sink != nil {
		sink.RendererLost(lostErr)
	}
}

func isPeerCloseErr(err error) bool {
	return errors.Is(err, io.EOF) ||
		errors.Is(err, io.ErrUnexpectedEOF) ||
		errors.Is(err, syscall.EPIPE) ||
		errors.Is(err, syscall.ECONNRESET)
}

// peerExitCause waits briefly for the renderer process to exit when a socket
// peer-close error races with a self-exit such as the memory watchdog, so the
// recorded loss cause preserves *ExitError.
func (c *Client) peerExitCause(fallback error) (cause error, kill bool) {
	if c.proc == nil || c.lostErr() != nil {
		return fallback, true
	}
	timer := time.NewTimer(KillGrace)
	defer timer.Stop()
	select {
	case <-c.proc.exited:
		return exitCause(c.proc.state), false
	case <-c.done:
		return fallback, false
	case <-timer.C:
		return fallback, true
	}
}
