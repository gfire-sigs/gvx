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
	"math/bits"
	"net"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"sync/atomic"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"z.gfire.dev/gvx/ext/extensions/gpu/gpuproto"
	"z.gfire.dev/gvx/pkg/fd"
)

// ErrNoBacking reports that the client has no backing for a resource or a
// blob. A blob never has one. A resource has none when the renderer did not
// grant gpuproto.FeatureCopyTransfer. It wraps errors.ErrUnsupported.
var ErrNoBacking = fmt.Errorf("gpurender: the Windows transport has no shared-memory backing for this request: %w", errors.ErrUnsupported)

// askedFeatures is the set of features that Start asks for in HELLO.
const askedFeatures = gpuproto.FeatureCopyTransfer | gpuproto.FeatureAttachResource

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
	granted   atomic.Uint32        // gpuproto.Features that HELLO granted; set once by Start
	writeSem  chan struct{}        // capacity 1; held while one frame is written
	failed    chan struct{}        // closed by lose after every pending call got its lost result
	done      chan struct{}        // closed by lose after failed
	wg        sync.WaitGroup       // reader, deadline loop, waiter, stderr pump, undo goroutines
	closeOnce sync.Once

	backingMu sync.Mutex
	backings  map[uint32]*backing // guarded by backingMu; by resource ID; nil after loss

	copySem *byteSem // bytes of rows that transfers hold; limit maxCopyInFlight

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
		backings: make(map[uint32]*backing),
		copySem:  newByteSem(maxCopyInFlight),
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

	// The client always asks for the copy feature, because it has no descriptor
	// for a shared-memory backing. It also asks to share resources between
	// contexts. A renderer that does not know the feature grants only the copy
	// feature, and the client then serves no PRIME request.
	helloPayload, err := gpuproto.AppendHelloRequest(nil, opts.Mode, askedFeatures)
	if err != nil {
		return failStart(err)
	}
	helloCall := &call{
		op:         gpuproto.OpHello,
		timeout:    opts.StartTimeout,
		helloGrant: true,
		done:       make(chan result, 1),
	}
	res, err := c.roundTrip(hctx, helloCall, helloPayload, nil)
	if err != nil {
		return failStart(err)
	}
	info, granted, err := gpuproto.DecodeHelloGrant(res.payload)
	if err != nil {
		return failStart(err)
	}
	if info.Version != gpuproto.Version {
		return failStart(fmt.Errorf("HELLO version %d, want %d", info.Version, gpuproto.Version))
	}
	if extra := granted &^ askedFeatures; extra != 0 {
		return failStart(fmt.Errorf("HELLO grants features %#x that the client did not ask for", uint32(extra)))
	}
	if granted&gpuproto.FeatureAttachResource != 0 && granted&gpuproto.FeatureCopyTransfer == 0 {
		return failStart(errors.New("HELLO grants the attach feature without the copy feature"))
	}
	c.granted.Store(uint32(granted))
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

// copyTransfers reports whether the renderer granted gpuproto.FeatureCopyTransfer.
func (c *Client) copyTransfers() bool {
	return gpuproto.Features(c.granted.Load())&gpuproto.FeatureCopyTransfer != 0
}

// SharesResources reports whether the renderer granted gpuproto.FeatureAttachResource
// together with gpuproto.FeatureCopyTransfer. Only then do AttachResource and
// DetachResource work. It does no I/O.
func (c *Client) SharesResources() bool {
	granted := gpuproto.Features(c.granted.Load())
	return granted&gpuproto.FeatureAttachResource != 0 && granted&gpuproto.FeatureCopyTransfer != 0
}

// AttachResource makes the resource resID usable in the context ctxID of the
// renderer and waits for the reply. A resource that the renderer already
// attached to the context stays attached. The resource must exist in the
// client, so a request for an unknown resource returns a *gpuproto.StatusError
// with gpuproto.StatusInvalid and sends nothing. A client without a grant
// returns gpuproto.StatusNotSupported and sends nothing.
//
// A caller that gives up on the reply can not know the result. The client sends
// no undo in that case. The caller sends DetachResource, which the renderer
// serves after the abandoned request, because the renderer reads requests in
// order.
func (c *Client) AttachResource(ctx context.Context, ctxID, resID uint32) error {
	if err := c.lostErr(); err != nil {
		return err
	}
	if err := c.attachRefusal(gpuproto.OpResAttach, ctxID, resID); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("gpurender: %s: %w", gpuproto.OpResAttach, err)
	}
	cl := &call{
		op:      gpuproto.OpResAttach,
		ctxID:   ctxID,
		timeout: c.opts.RequestTimeout,
		done:    make(chan result, 1),
	}
	_, err := c.roundTrip(ctx, cl, gpuproto.AppendPayload(nil, gpuproto.ResAttachRequest{ResID: resID}), nil)
	return err
}

// DetachResource ends the use of the resource resID in the context ctxID of
// the renderer and returns without waiting for the reply. The resource stays.
// It returns the same errors as AttachResource for a request that it does not
// send.
func (c *Client) DetachResource(ctxID, resID uint32) error {
	if err := c.lostErr(); err != nil {
		return err
	}
	if err := c.attachRefusal(gpuproto.OpResDetach, ctxID, resID); err != nil {
		return err
	}
	cl := &call{
		op:      gpuproto.OpResDetach,
		ctxID:   ctxID,
		timeout: c.opts.RequestTimeout,
	}
	return c.send(cl, gpuproto.AppendPayload(nil, gpuproto.ResAttachRequest{ResID: resID}), nil)
}

// attachRefusal returns the error for a request that the client must not
// send. The cases are a zero ID, a missing grant, and an unknown resource.
func (c *Client) attachRefusal(op gpuproto.Op, ctxID, resID uint32) error {
	switch {
	case ctxID == 0 || resID == 0:
		return &gpuproto.StatusError{Op: op, Status: gpuproto.StatusInvalid}
	case !c.SharesResources():
		return &gpuproto.StatusError{Op: op, Status: gpuproto.StatusNotSupported}
	case c.lookupBacking(resID) == nil:
		return &gpuproto.StatusError{Op: op, Status: gpuproto.StatusInvalid}
	}
	return nil
}

// CreateResource makes the backing of a resource and sends RES_CREATE. The
// client owns the section of the backing: it makes a section of
// gpuproto.BackingSize(req.Size) bytes and keeps a view of it. The renderer
// replies with the layout of level 0, which the client keeps with the view. The
// result gives the caller a handle of the section, which the caller must close.
// The caller maps its own view, as the device does. The client unmaps its view
// when UnrefResource, Close, or a loss ends the resource.
//
// CreateResource returns ErrNoBacking when the renderer did not grant
// gpuproto.FeatureCopyTransfer. It returns a *gpuproto.StatusError with
// gpuproto.StatusInvalid, and sends RES_UNREF, when the layout does not fit in
// the backing (gpuproto.NewShape). A reply of another length, and a host size
// other than gpuproto.BackingSize(req.Size), lose the renderer.
func (c *Client) CreateResource(ctx context.Context, req gpuproto.ResourceCreate) (gpuproto.Blob, error) {
	if err := c.lostErr(); err != nil {
		return gpuproto.Blob{}, err
	}
	if !c.copyTransfers() {
		return gpuproto.Blob{}, ErrNoBacking
	}
	if err := req.Validate(); err != nil {
		return gpuproto.Blob{}, err
	}
	if err := ctx.Err(); err != nil {
		return gpuproto.Blob{}, fmt.Errorf("gpurender: %s: %w", gpuproto.OpResCreate, err)
	}
	size := gpuproto.BackingSize(req.Size)
	handle, b, err := newBacking(size)
	if err != nil {
		return gpuproto.Blob{}, fmt.Errorf("gpurender: make the backing of resource %d: %w", req.ResID, err)
	}
	if err := c.addBacking(req.ResID, b); err != nil {
		b.release()
		_ = handle.Close()
		return gpuproto.Blob{}, err
	}
	fail := func(err error) (gpuproto.Blob, error) {
		c.removeBacking(req.ResID, b)
		b.release()
		_ = handle.Close()
		return gpuproto.Blob{}, err
	}

	cl := &call{
		op:        gpuproto.OpResCreate,
		ctxID:     req.CtxID,
		res:       req,
		resLayout: true,
		timeout:   c.opts.RequestTimeout,
		done:      make(chan result, 1),
	}
	res, err := c.roundTrip(ctx, cl, gpuproto.AppendPayload(nil, req.Request()), nil)
	if err != nil {
		return fail(err)
	}
	// The renderer owns no backing, but it bounds each transfer by the size that
	// it reports. A different size is a fault of the renderer.
	if res.resReply.HostSize != size {
		c.lose(fmt.Errorf("protocol error: RES_CREATE host_size %d, want %d", res.resReply.HostSize, size), true)
		return fail(c.lostErr())
	}
	_, layout, err := gpuproto.DecodeResCreateLayout(res.payload)
	if err != nil {
		c.lose(fmt.Errorf("protocol error: %w", err), true)
		return fail(c.lostErr())
	}
	// A layout that does not fit can come from a guest that gave too small a
	// size, so the renderer stays. The client gives the resource back.
	shape, err := gpuproto.NewShape(req, layout)
	if err != nil {
		_ = c.UnrefResource(req.CtxID, req.ResID)
		return fail(err)
	}
	b.setShape(shape)
	return gpuproto.Blob{Shm: handle, HostSize: size}, nil
}

// Transfer copies between the backing and the host resource and waits for the
// reply. The copy is complete when Transfer returns nil.
//
// With gpuproto.FeatureCopyTransfer, Transfer moves the rows of the box through
// the pipes (gpuproto.Shape.TransferRows). Only the box rows move, and no byte
// beside the box is read or written. A transfer to the host sends the rows from
// the view of the client, one after the other. A transfer from the host writes
// each row of the reply into its place in that view. The reply must have the
// bytes of all rows and no more, or the renderer is lost.
//
// Some requests send nothing and return a *gpuproto.StatusError with
// gpuproto.StatusInvalid. They name a resource that the client does not know,
// a level above 0, or a stride from the guest. Or they have a box outside the
// resource, a row past the end of the backing, or rows above
// gpuproto.MaxTransferBytes in total.
//
// A transfer holds the bytes of its rows from the copy until the reply. The
// client holds at most maxCopyInFlight bytes for all transfers, so a caller
// that finds no free bytes waits. The wait ends when ctx ends, with the error of
// ctx, and when the renderer is lost, with the loss error. A transfer whose
// backing a loss released returns the loss error. One whose backing an unref
// released returns gpuproto.StatusInvalid.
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
	cl := &call{
		op:      gpuproto.OpTransfer,
		ctxID:   req.CtxID,
		timeout: c.opts.SubmitTimeout,
		done:    make(chan result, 1),
	}
	var (
		b    *backing
		rows gpuproto.Rows
		tail []byte
	)
	if c.copyTransfers() {
		if b = c.lookupBacking(req.ResID); b == nil {
			return c.gone()
		}
		var err error
		if rows, err = b.transferRows(req); err != nil {
			return err
		}
		// Hold the bytes of the rows from the copy until the reply. The wait ends
		// with ctx and with a loss.
		held := rows.Total()
		if err := c.copySem.acquire(ctx, c.done, held); err != nil {
			if errors.Is(err, errByteSemClosed) {
				return c.gone()
			}
			return fmt.Errorf("gpurender: %s: %w", gpuproto.OpTransfer, err)
		}
		defer c.copySem.release(held)
		if req.Direction == gpuproto.TransferToHost {
			var ok bool
			if tail, ok = b.readRows(rows); !ok {
				return c.gone()
			}
		} else {
			cl.expectData = uint32(held)
		}
	}
	res, err := c.roundTrip(ctx, cl, gpuproto.AppendPayload(nil, req.Request()), tail)
	if err != nil {
		return err
	}
	if b != nil && req.Direction == gpuproto.TransferFromHost && len(res.payload) > 0 {
		if !b.writeRows(rows, res.payload) {
			return c.gone()
		}
	}
	return nil
}

// maxCopyInFlight is the most bytes of rows that the transfers of one client
// hold at one time. Each transfer holds its rows from the copy out of the view
// until the reply. A guest with many threads can start many transfers of 64 MiB,
// so without this bound the sandbox would allocate their sum.
const maxCopyInFlight = 2 * gpuproto.MaxTransferBytes

var (
	// errByteSemClosed reports that the client was lost while a caller waited.
	errByteSemClosed = errors.New("gpurender: the client is lost")
	// errByteSemSize reports a request for more bytes than the limit.
	errByteSemSize = errors.New("gpurender: more bytes than the limit of the semaphore")
)

// byteSem is a semaphore that counts bytes. Callers get bytes in the order of
// their requests, so a large request is not starved by small ones.
type byteSem struct {
	limit uint64

	mu      sync.Mutex
	inUse   uint64
	highest uint64
	queue   []*semWaiter
}

// semWaiter is a caller that waits for n bytes. release closes ready after it
// grants the bytes.
type semWaiter struct {
	n     uint64
	ready chan struct{}
}

func newByteSem(limit uint64) *byteSem {
	return &byteSem{limit: limit}
}

// acquire waits until n bytes are free, and holds them. It returns ctx.Err()
// when ctx ends first, and errByteSemClosed when closed is closed first. Then it
// holds no bytes. It returns errByteSemSize when n is above the limit. A request
// for 0 bytes returns at once. The caller calls release with the same n after a
// nil result.
func (s *byteSem) acquire(ctx context.Context, closed <-chan struct{}, n uint64) error {
	if n == 0 {
		return nil
	}
	if n > s.limit {
		return errByteSemSize
	}
	s.mu.Lock()
	if len(s.queue) == 0 && s.limit-s.inUse >= n {
		s.grantLocked(n)
		s.mu.Unlock()
		return nil
	}
	w := &semWaiter{n: n, ready: make(chan struct{})}
	s.queue = append(s.queue, w)
	s.mu.Unlock()

	select {
	case <-w.ready:
		return nil
	case <-ctx.Done():
		return s.abandon(w, ctx.Err())
	case <-closed:
		return s.abandon(w, errByteSemClosed)
	}
}

// abandon takes w out of the queue and returns err. When release granted the
// bytes first, abandon gives them back.
func (s *byteSem) abandon(w *semWaiter, err error) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i, q := range s.queue {
		if q == w {
			s.queue = slices.Delete(s.queue, i, i+1)
			s.wakeLocked()
			return err
		}
	}
	s.inUse -= w.n
	s.wakeLocked()
	return err
}

// release gives back n bytes that acquire granted.
func (s *byteSem) release(n uint64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.inUse -= min(n, s.inUse)
	s.wakeLocked()
}

func (s *byteSem) grantLocked(n uint64) {
	s.inUse += n
	s.highest = max(s.highest, s.inUse)
}

// wakeLocked grants bytes to the waiters at the head of the queue, in order,
// while they fit.
func (s *byteSem) wakeLocked() {
	for len(s.queue) > 0 && s.limit-s.inUse >= s.queue[0].n {
		w := s.queue[0]
		s.queue = s.queue[1:]
		s.grantLocked(w.n)
		close(w.ready)
	}
}

// used returns the bytes that callers hold now.
func (s *byteSem) used() uint64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.inUse
}

// peak returns the most bytes that callers held at one time.
func (s *byteSem) peak() uint64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.highest
}

// waiting returns the number of callers that wait for bytes.
func (s *byteSem) waiting() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.queue)
}

// gone returns the error of a transfer whose backing is not there. A loss
// releases every backing, so the loss is the cause when there is one. Otherwise
// an unref released the backing, or the resource never existed.
func (c *Client) gone() error {
	if err := c.lostErr(); err != nil {
		return err
	}
	return &gpuproto.StatusError{Op: gpuproto.OpTransfer, Status: gpuproto.StatusInvalid}
}

// UnrefResource sends RES_UNREF (detach, then unref) and returns without
// waiting for the reply. It unmaps the view of the client first, so a later
// Transfer of the resource returns gpuproto.StatusInvalid. With the attach
// feature, ctxID must name the context that made the resource. The renderer
// then removes the resource for every context.
func (c *Client) UnrefResource(ctxID, resID uint32) error {
	if err := c.requireRequestIDs(gpuproto.OpResUnref, ctxID, resID); err != nil {
		return err
	}
	c.dropBacking(resID)
	payload := gpuproto.AppendPayload(nil, gpuproto.ResUnrefRequest{ResID: resID})
	cl := &call{
		op:      gpuproto.OpResUnref,
		ctxID:   ctxID,
		timeout: c.opts.RequestTimeout,
	}
	return c.send(cl, payload, nil)
}

// backing is the view that the client keeps of the section of one resource. The
// client reads it for a transfer to the host and writes it for a transfer from
// the host. The guest and the device map the same section, so their writes
// reach the view without a copy.
type backing struct {
	size uint64 // immutable; the size of the section

	// mu protects the mapping and the shape. A reader or a writer of the bytes
	// holds it for reading, and release and setShape hold it for writing. The
	// bytes can change under a reader, because the guest writes them, but the
	// mapping stays valid.
	mu    sync.RWMutex
	base  uintptr        // zero after release
	view  []byte         // nil after release
	shape gpuproto.Shape // the zero value refuses every transfer, until setShape
}

// newBacking makes an unnamed section of size bytes and maps one view of it.
// The caller owns the handle and the backing. The section has no inherit flag,
// so the renderer cannot get it.
func newBacking(size uint64) (*fd.HostHandle, *backing, error) {
	section, err := windows.CreateFileMapping(windows.InvalidHandle, nil, windows.PAGE_READWRITE, uint32(size>>32), uint32(size), nil)
	if err != nil {
		return nil, nil, fmt.Errorf("CreateFileMapping (%d bytes): %w", size, err)
	}
	addr, err := windows.MapViewOfFile(section, windows.FILE_MAP_READ|windows.FILE_MAP_WRITE, 0, 0, uintptr(size))
	if err != nil {
		_ = windows.CloseHandle(section)
		return nil, nil, fmt.Errorf("MapViewOfFile (%d bytes): %w", size, err)
	}
	handle, err := fd.NewHostHandle(uintptr(section))
	if err != nil {
		_ = windows.UnmapViewOfFile(addr)
		_ = windows.CloseHandle(section)
		return nil, nil, err
	}
	// The Go runtime does not own the memory of a view.
	ptr := *(*unsafe.Pointer)(unsafe.Pointer(&addr))
	return handle, &backing{size: size, base: addr, view: unsafe.Slice((*byte)(ptr), size)}, nil
}

// setShape records the shape that the renderer reported for the resource.
func (b *backing) setShape(s gpuproto.Shape) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.shape = s
}

// transferRows returns the rows of t in this backing.
func (b *backing) transferRows(t gpuproto.Transfer) (gpuproto.Rows, error) {
	b.mu.RLock()
	defer b.mu.RUnlock()
	return b.shape.TransferRows(t)
}

// release unmaps the view. It waits for the readers and writers of the view. It
// is safe to call more than once.
func (b *backing) release() {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.base == 0 {
		return
	}
	_ = windows.UnmapViewOfFile(b.base)
	b.base = 0
	b.view = nil
}

// fits reports whether every row of r lies in the view, and the rows are at
// most gpuproto.MaxTransferBytes in total. Rows only move forward, so it
// verifies the last row. An overflow in any sum or product gives false. The
// caller holds b.mu.
func (b *backing) fits(r gpuproto.Rows) bool {
	if b.view == nil {
		return false
	}
	count, ok := mulFits(r.PerLayer, r.Layers)
	if !ok {
		return false
	}
	if count == 0 {
		return true
	}
	if total, ok := mulFits(count, r.RowBytes); !ok || total > gpuproto.MaxTransferBytes {
		return false
	}
	lastLayer, ok1 := mulFits(r.Layers-1, r.LayerStride)
	lastRow, ok2 := mulFits(r.PerLayer-1, r.Stride)
	end, ok3 := addFits(r.First, lastLayer)
	if ok3 {
		end, ok3 = addFits(end, lastRow)
	}
	if ok3 {
		end, ok3 = addFits(end, r.RowBytes)
	}
	return ok1 && ok2 && ok3 && end <= b.size
}

func mulFits(a, b uint64) (uint64, bool) {
	hi, lo := bits.Mul64(a, b)
	return lo, hi == 0
}

func addFits(a, b uint64) (uint64, bool) {
	sum, carry := bits.Add64(a, b, 0)
	return sum, carry == 0
}

// readRows copies the rows r out of the view, one after the other. It returns
// false after release, and for rows that the view does not hold.
func (b *backing) readRows(r gpuproto.Rows) ([]byte, bool) {
	count, ok := mulFits(r.PerLayer, r.Layers)
	total, ok2 := mulFits(count, r.RowBytes)
	if !ok || !ok2 || total > gpuproto.MaxTransferBytes {
		return nil, false
	}
	out := make([]byte, total)
	b.mu.RLock()
	defer b.mu.RUnlock()
	if !b.fits(r) {
		return nil, false
	}
	for i := range r.Count() {
		off := r.Offset(i)
		copy(out[i*r.RowBytes:(i+1)*r.RowBytes], b.view[off:off+r.RowBytes])
	}
	return out, true
}

// writeRows copies data into the rows r of the view, one row after the other.
// data must have the bytes of all rows and no more. It returns false after
// release, for rows that the view does not hold, and for data of another
// length. It writes nothing when it returns false.
func (b *backing) writeRows(r gpuproto.Rows, data []byte) bool {
	b.mu.RLock()
	defer b.mu.RUnlock()
	if !b.fits(r) || uint64(len(data)) != r.Total() {
		return false
	}
	for i := range r.Count() {
		off := r.Offset(i)
		copy(b.view[off:off+r.RowBytes], data[i*r.RowBytes:(i+1)*r.RowBytes])
	}
	return true
}

// addBacking records b for resID before the client sends RES_CREATE. It returns
// the loss error after a loss, and a *gpuproto.StatusError with
// gpuproto.StatusExists when resID is in use.
func (c *Client) addBacking(resID uint32, b *backing) error {
	c.backingMu.Lock()
	defer c.backingMu.Unlock()
	if c.backings == nil {
		return c.lostErr()
	}
	if _, ok := c.backings[resID]; ok {
		return &gpuproto.StatusError{Op: gpuproto.OpResCreate, Status: gpuproto.StatusExists}
	}
	c.backings[resID] = b
	return nil
}

// removeBacking forgets b when it is still the backing of resID.
func (c *Client) removeBacking(resID uint32, b *backing) {
	c.backingMu.Lock()
	defer c.backingMu.Unlock()
	if c.backings[resID] == b {
		delete(c.backings, resID)
	}
}

func (c *Client) lookupBacking(resID uint32) *backing {
	c.backingMu.Lock()
	defer c.backingMu.Unlock()
	return c.backings[resID]
}

// dropBacking forgets the backing of resID and unmaps its view.
func (c *Client) dropBacking(resID uint32) {
	c.backingMu.Lock()
	b := c.backings[resID]
	delete(c.backings, resID)
	c.backingMu.Unlock()
	if b != nil {
		b.release()
	}
}

// releaseBackings unmaps every view and refuses later backings. It is part of
// every loss, so no path leaves a view mapped.
func (c *Client) releaseBackings() {
	c.backingMu.Lock()
	all := c.backings
	c.backings = nil
	c.backingMu.Unlock()
	for _, b := range all {
		b.release()
	}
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

	// Unmap every view before a caller learns of the loss, so a caller that
	// sees the error also sees no view of the client.
	c.releaseBackings()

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
	cancelPipeIO(c.req)
	cancelPipeIO(c.rep)
	_ = c.req.Close()
	_ = c.rep.Close()
}

// cancelPipeIO cancels any blocked synchronous Read/Write on a Windows
// anonymous pipe handle so Close does not defer CloseHandle until I/O unwinds.
func cancelPipeIO(f *os.File) {
	if f == nil {
		return
	}
	if raw, err := f.SyscallConn(); err == nil {
		_ = raw.Control(func(fd uintptr) {
			_ = windows.CancelIoEx(windows.Handle(fd), nil)
		})
	}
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

		hdr, err := gpuproto.ParseHeaderWith(hdrBuf[:], gpuproto.FromRenderer, gpuproto.Features(c.granted.Load()))
		if err != nil {
			c.lose(fmt.Errorf("protocol error: %w", err), true)
			break
		}
		if hdr.Flags&gpuproto.FlagFD != 0 {
			c.lose(fmt.Errorf("protocol error: %s has FlagFD, and the Windows transport carries no descriptor", hdr.Op), true)
			break
		}
		if err := c.verifyReplyData(hdr); err != nil {
			c.lose(fmt.Errorf("protocol error: %w", err), true)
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

// verifyReplyData compares the data length of a successful TRANSFER reply with
// the length that the call expects. The reader runs it before it allocates the
// payload, because the renderer is untrusted and a reply may be 64 MiB long.
func (c *Client) verifyReplyData(hdr gpuproto.Header) error {
	if hdr.Flags&gpuproto.FlagReply == 0 || hdr.Op != gpuproto.OpTransfer || hdr.Status != gpuproto.StatusOK {
		return nil
	}
	c.mu.Lock()
	cl := c.pending[hdr.Seq]
	c.mu.Unlock()
	if cl == nil {
		return fmt.Errorf("unexpected reply seq %d for %s", hdr.Seq, hdr.Op)
	}
	var want uint32
	if cl.op == gpuproto.OpTransfer {
		want = cl.expectData
	}
	if hdr.PayloadLen != want {
		return fmt.Errorf("%s reply data length %d, want %d", hdr.Op, hdr.PayloadLen, want)
	}
	return nil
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
