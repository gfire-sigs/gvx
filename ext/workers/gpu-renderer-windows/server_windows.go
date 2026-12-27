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

package main

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"maps"
	"runtime"
	"runtime/debug"
	"slices"
	"time"

	"github.com/ironpark/ggfx/virgl"
	"github.com/ironpark/ggfx/virgl/proto"
	"github.com/ironpark/ggfx/virgl/vtest"
	"golang.org/x/sys/windows"
	"z.gfire.dev/gvx/ext/extensions/gpu/gpuproto"
)

const (
	// buildName is the build string of HELLO. It also prefixes each log line.
	buildName = "gvx-gpu-renderer-windows"

	// defaultMaxContexts is the number of guest contexts that the worker serves at one time.
	defaultMaxContexts = 128

	// readBufferBytes is the size of the buffer for the request pipe.
	readBufferBytes = 64 << 10

	// virglCapsetVersion and virgl2CapsetVersion are the highest versions of the two capsets.
	virglCapsetVersion  = 1
	virgl2CapsetVersion = 2
)

var (
	// errProtocol marks a fault of the client protocol. It ends the worker with gpuproto.ExitProtocol.
	errProtocol = errors.New("protocol violation")
	// errInit marks a failure to open the device. It ends the worker with gpuproto.ExitInit.
	errInit = errors.New("device initialization failed")
	// errPeerGone marks a write to a pipe that the client closed. It ends the worker with gpuproto.ExitOK.
	errPeerGone = errors.New("the client closed the reply pipe")
	// errWrite marks any other failure to write a reply. It ends the worker with gpuproto.ExitProtocol.
	errWrite = errors.New("write to the reply pipe failed")
	// errDecoderPanic marks a panic in a call into the decoder. The family is not trusted after a panic,
	// so it ends the worker with gpuproto.ExitProtocol.
	errDecoderPanic = errors.New("the decoder panicked")
	// errDeviceLost marks a device that the GPU removed or reset. It ends the worker with
	// gpuproto.ExitDeviceLost.
	errDeviceLost = errors.New("device lost")
)

// exitCode returns the exit code of the worker for the result of serve.
func exitCode(err error) int {
	switch {
	case errors.Is(err, errDecoderPanic), errors.Is(err, errWrite):
		return gpuproto.ExitProtocol
	case errors.Is(err, errDeviceLost):
		return gpuproto.ExitDeviceLost
	case err == nil, errors.Is(err, errPeerGone):
		return gpuproto.ExitOK
	case errors.Is(err, errInit):
		return gpuproto.ExitInit
	default:
		return gpuproto.ExitProtocol
	}
}

// peerClosed reports whether a write error means that the client closed the read end of the pipe.
func peerClosed(err error) bool {
	return errors.Is(err, windows.ERROR_BROKEN_PIPE) || errors.Is(err, windows.ERROR_NO_DATA)
}

// decoder is the part of the virgl decoder that the server calls. A test wraps it to inject a fault.
// DeviceLost returns nil while the device of the family works, and the reason after the GPU removed or
// reset that device.
type decoder interface {
	Caps() (v1, v2 []byte)
	NewSibling() (decoder, error)
	CreateResource(r vtest.ResourceArgs) error
	UnrefResource(handle uint32) error
	Attach(handle uint32) error
	Detach(handle uint32) error
	Put(t vtest.Transfer, data []byte) error
	Get(t vtest.Transfer) ([]byte, error)
	Submit(words []uint32) error
	DeviceLost() error
	Close()
}

// virglDecoder is a decoder of ggfx.
type virglDecoder struct{ *virgl.Decoder }

// NewSibling returns the decoder for one more guest context of the family.
func (d virglDecoder) NewSibling() (decoder, error) {
	sibling, err := d.Decoder.NewSibling()
	if err != nil {
		return nil, err
	}
	return virglDecoder{sibling}, nil
}

// decoderPanic is the error of a call into the decoder that panicked.
type decoderPanic struct {
	method string
	value  any
	stack  []byte
}

func (p *decoderPanic) Error() string {
	return fmt.Sprintf("decoder panic in %s: %v", p.method, p.value)
}

// call runs fn, which calls into the decoder, and returns its error. A panic of the decoder becomes a
// *decoderPanic. So no input of the client ends the worker with the exit code of a Go panic.
func call(method string, fn func() error) (err error) {
	defer func() {
		if r := recover(); r != nil {
			err = &decoderPanic{method: method, value: r, stack: debug.Stack()}
		}
	}()
	return fn()
}

// asPanic returns the panic in err, or nil.
func asPanic(err error) *decoderPanic {
	var p *decoderPanic
	if errors.As(err, &p) {
		return p
	}
	return nil
}

const (
	// logBurst is the number of lines of one kind that the worker writes in one interval.
	logBurst = 5
	// logInterval is the time after which a kind of line has a new burst.
	logInterval = 10 * time.Second
)

// logLimiter limits the log lines that a guest can cause. It writes the first logBurst lines of each
// kind in each interval. It counts the other lines, and it writes the count when the next interval
// starts for that kind, or at flush.
type logLimiter struct {
	logf  func(format string, args ...any)
	now   func() time.Time
	kinds map[string]*logKind
}

// logKind is the state of one kind of line.
type logKind struct {
	start   time.Time // start of the current interval
	logged  int       // lines written in the current interval
	dropped int       // lines left out and not yet counted in the log
}

func newLogLimiter(logf func(format string, args ...any), now func() time.Time) *logLimiter {
	return &logLimiter{logf: logf, now: now, kinds: make(map[string]*logKind)}
}

// log writes one line of the kind, or counts it when the kind used its burst.
func (l *logLimiter) log(kind, format string, args ...any) {
	k := l.kinds[kind]
	if k == nil {
		k = &logKind{}
		l.kinds[kind] = k
	}
	if now := l.now(); k.start.IsZero() || now.Sub(k.start) >= logInterval {
		l.report(kind, k)
		k.start, k.logged = now, 0
	}
	if k.logged >= logBurst {
		k.dropped++
		return
	}
	k.logged++
	l.logf(format, args...)
}

// report writes the count of the lines that the limiter left out, and resets the count.
func (l *logLimiter) report(kind string, k *logKind) {
	if k.dropped > 0 {
		l.logf("%d %s lines were not logged", k.dropped, kind)
		k.dropped = 0
	}
}

// flush writes the counts that wait. The server calls it when it ends.
func (l *logLimiter) flush() {
	for _, kind := range slices.Sorted(maps.Keys(l.kinds)) {
		l.report(kind, l.kinds[kind])
	}
}

// protocolError wraps a fault of the client protocol.
func protocolError(format string, args ...any) error {
	return fmt.Errorf("%w: %s", errProtocol, fmt.Sprintf(format, args...))
}

// config holds the parts of serve that a test replaces.
type config struct {
	// open makes the root decoder of the family and returns the name of the adapter. The family holds
	// at most maxDecoders open decoders. serve calls open on its own goroutine.
	open func(maxDecoders int) (root decoder, adapter string, err error)
	// maxContexts is the number of guest contexts that the worker serves. Zero selects the default.
	maxContexts int
	// logf writes one log line. Nil discards the line.
	logf func(format string, args ...any)
	// now is the clock of the log limiter. Nil selects time.Now.
	now func() time.Time
	// limit is the limiter of the lines that a guest can cause. The worker shares it with its compiler
	// client. Nil selects a new limiter over logf and now.
	limit *logLimiter
	// beginSubmit and endSubmit bound the cumulative shader compile budget of
	// one SUBMIT call when non-nil.
	beginSubmit func(time.Duration)
	endSubmit   func()
}

// capset is one capability set that the worker serves.
type capset struct {
	id         uint32
	maxVersion uint32
	data       []byte
}

// guestContext is the state of one guest context. A context has its own sibling decoder, which holds
// its objects and the resources that it created or attached. With the attach feature, the root
// decoder holds each resource too.
type guestContext struct {
	id   uint32
	dec  decoder // nil after the context is lost
	lost bool
}

// resource is the record of a resource of the worker. The decoder owns the pixels. The shape tells
// the rows of each transfer. A context reaches the resource only while it is in the attached set,
// as in the decoder.
//
// Without the attach feature, the attached set is the owner alone, and the end of the owner removes
// the resource. With the feature, the resource lives until RES_UNREF, and the record keeps the
// owner even after the context ended. The device never reuses a context ID, so the owner ID names
// one context for the life of the connection.
type resource struct {
	owner    uint32 // the context that created the resource
	shape    gpuproto.Shape
	attached map[uint32]struct{} // the contexts that can use the resource
}

// usableBy reports whether the context is in the attached set.
func (r *resource) usableBy(ctxID uint32) bool {
	_, ok := r.attached[ctxID]
	return ok
}

// server is the state of one connection.
type server struct {
	in          *bufio.Reader
	out         io.Writer
	logf        func(format string, args ...any)
	beginSubmit func(time.Duration)
	endSubmit   func()
	limit       *logLimiter // for the lines that a guest can cause
	root        decoder
	broken      bool // a decoder panicked, so the server makes no more calls into the decoders
	maxContexts int
	capsets     []capset
	ready       bool // a HELLO was accepted
	features    gpuproto.Features
	ctxs        map[uint32]*guestContext
	res         map[uint32]*resource
}

// serve opens the device, reads requests from in, and writes replies and events to out. It returns nil
// when the client closes the request pipe between two frames. It returns an error that wraps errInit,
// errProtocol, errPeerGone, or errDeviceLost otherwise. The caller does not close in or out.
//
// serve calls cfg.open once. After one device opened, serve opens no other device. After each request,
// serve asks the root decoder whether the GPU removed or reset the device. On a loss, it writes one log
// line with the reason. Then it reads no request and writes no reply or event. It closes the decoders and
// returns an error that wraps errDeviceLost. A panic while the decoders close adds errDecoderPanic, and
// exitCode then gives the exit code of a protocol fault.
//
// serve locks its goroutine to its OS thread. It opens the device, serves every request, and closes
// the device on that thread.
func serve(in io.Reader, out io.Writer, cfg config) (err error) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	logf := cfg.logf
	if logf == nil {
		logf = func(string, ...any) {}
	}
	limit := cfg.limit
	if limit == nil {
		now := cfg.now
		if now == nil {
			now = time.Now
		}
		limit = newLogLimiter(logf, now)
	}
	maxContexts := cfg.maxContexts
	if maxContexts <= 0 {
		maxContexts = defaultMaxContexts
	}
	// The root decoder counts as one open decoder of the family.
	root, adapter, err := cfg.open(maxContexts + 1)
	if err != nil {
		return fmt.Errorf("%w: %w", errInit, err)
	}
	s := &server{
		in:          bufio.NewReaderSize(in, readBufferBytes),
		out:         out,
		logf:        logf,
		beginSubmit: cfg.beginSubmit,
		endSubmit:   cfg.endSubmit,
		limit:       limit,
		root:        root,
		maxContexts: maxContexts,
		ctxs:        make(map[uint32]*guestContext),
		res:         make(map[uint32]*resource),
	}
	defer s.limit.flush()
	defer func() {
		// A panic while the decoders close still gives the exit code of a protocol fault.
		if p := s.close(); p != nil {
			s.logf("%v\n%s", p, p.stack)
			err = errors.Join(err, fmt.Errorf("%w: %w", errDecoderPanic, p))
		}
	}()
	if err := s.initCapsets(); err != nil {
		return fmt.Errorf("%w: %w", errInit, err)
	}
	logf("adapter %s", adapter)
	return s.run()
}

// initCapsets reads the capability sets of the decoder.
func (s *server) initCapsets() error {
	var v1, v2 []byte
	if err := call("Caps", func() error { v1, v2 = s.root.Caps(); return nil }); err != nil {
		return err
	}
	s.capsets = []capset{
		{id: gpuproto.CapsetVirgl, maxVersion: virglCapsetVersion, data: v1},
		{id: gpuproto.CapsetVirgl2, maxVersion: virgl2CapsetVersion, data: v2},
	}
	for _, c := range s.capsets {
		if len(c.data) == 0 || len(c.data) > gpuproto.MaxCapsetBytes {
			return fmt.Errorf("capset %d has %d bytes, want 1 to %d", c.id, len(c.data), gpuproto.MaxCapsetBytes)
		}
	}
	return nil
}

// close closes the decoders of every context and then the root decoder. The last close of the family
// closes the device. It returns the panic of a decoder, and then it stops. After an earlier panic it
// makes no call into a decoder, because the family is not trusted any more. The end of the process frees
// the device then.
func (s *server) close() *decoderPanic {
	if s.broken {
		return nil
	}
	for _, c := range s.ctxs {
		if c.dec != nil {
			dec := c.dec
			c.dec = nil
			if p := asPanic(call("Close", func() error { dec.Close(); return nil })); p != nil {
				s.broken = true
				return p
			}
		}
	}
	if p := asPanic(call("Close", func() error { s.root.Close(); return nil })); p != nil {
		s.broken = true
		return p
	}
	return nil
}

// run serves requests until an error, a lost device, or the end of the request pipe. It queries the
// device after each request that dispatch served without an error, so a loss ends the worker before it
// reads the next request.
func (s *server) run() error {
	for {
		hdr, payload, err := s.readRequest()
		if err != nil {
			if errors.Is(err, io.EOF) {
				return nil
			}
			return err
		}
		if err := s.dispatch(hdr, payload); err != nil {
			return err
		}
		if err := s.queryDevice(); err != nil {
			return err
		}
	}
}

// queryDevice asks the root decoder whether the GPU removed or reset the device, for example after a
// timeout detection and recovery of Windows. A lost device does not recover, and each later command
// would fail one context at a time. So the worker writes one log line with the reason and returns an
// error that wraps errDeviceLost. The client then sees one loss of the renderer.
//
// A panic in the query is a panic of the decoder, as in each other call. The reply of the request is out
// already, so the worker writes no frame. It returns an error that wraps errDecoderPanic.
func (s *server) queryDevice() error {
	err := call("DeviceLost", func() error { return s.root.DeviceLost() })
	if p := asPanic(err); p != nil {
		s.broken = true
		s.logf("%v\n%s", p, p.stack)
		return fmt.Errorf("%w: %w", errDecoderPanic, p)
	}
	if err != nil {
		s.logf("the device is lost, so the worker ends: %v", err)
		return fmt.Errorf("%w: %w", errDeviceLost, err)
	}
	return nil
}

// readRequest reads one frame. It returns io.EOF when the pipe ends before the first byte of a frame.
// Every other fault returns an error that wraps errProtocol.
func (s *server) readRequest() (gpuproto.Header, []byte, error) {
	var head [gpuproto.HeaderSize]byte
	if _, err := io.ReadFull(s.in, head[:]); err != nil {
		if errors.Is(err, io.EOF) {
			return gpuproto.Header{}, nil, io.EOF
		}
		return gpuproto.Header{}, nil, protocolError("read a header: %v", err)
	}
	hdr, err := gpuproto.ParseHeaderWith(head[:], gpuproto.ToRenderer, s.features)
	if err != nil {
		return gpuproto.Header{}, nil, protocolError("%v", err)
	}
	switch {
	case !s.ready && hdr.Op != gpuproto.OpHello:
		return gpuproto.Header{}, nil, protocolError("the first request is %s, want HELLO", hdr.Op)
	case s.ready && hdr.Op == gpuproto.OpHello:
		return gpuproto.Header{}, nil, protocolError("duplicate HELLO")
	}
	payload, err := readPayload(s.in, hdr.PayloadLen)
	if err != nil {
		return gpuproto.Header{}, nil, protocolError("read the payload of %s: %v", hdr.Op, err)
	}
	return hdr, payload, nil
}

// readPayload reads n bytes into one buffer. The header already limits n to gpuproto.MaxTransferBytes
// or gpuproto.MaxSubmitBytes, plus the fixed part, so the worker allocates the whole length at once.
func readPayload(r io.Reader, n uint32) ([]byte, error) {
	buf := make([]byte, n)
	if _, err := io.ReadFull(r, buf); err != nil {
		if errors.Is(err, io.EOF) {
			err = io.ErrUnexpectedEOF
		}
		return nil, err
	}
	return buf, nil
}

// dispatch serves one request. A non-nil result ends the worker.
func (s *server) dispatch(hdr gpuproto.Header, payload []byte) error {
	switch hdr.Op {
	case gpuproto.OpHello:
		return s.serveHello(hdr, payload)
	case gpuproto.OpGetCapset:
		return s.serveGetCapset(hdr, payload)
	case gpuproto.OpCtxCreate:
		return s.serveCtxCreate(hdr, payload)
	case gpuproto.OpCtxDestroy:
		return s.serveCtxDestroy(hdr)
	case gpuproto.OpBlobCreate:
		return s.serveBlobCreate(hdr, payload)
	case gpuproto.OpResUnref:
		return s.serveResUnref(hdr, payload)
	case gpuproto.OpSubmit:
		return s.serveSubmit(hdr, payload)
	case gpuproto.OpTestConfine:
		return s.reply(hdr, gpuproto.StatusNotSupported)
	case gpuproto.OpResCreate:
		return s.serveResCreate(hdr, payload)
	case gpuproto.OpTransfer:
		return s.serveTransfer(hdr, payload)
	case gpuproto.OpResAttach:
		return s.serveResAttach(hdr, payload)
	case gpuproto.OpResDetach:
		return s.serveResDetach(hdr, payload)
	}
	return protocolError("unknown request %s", hdr.Op)
}

// attaches reports whether the connection has the attach feature.
func (s *server) attaches() bool {
	return s.features&gpuproto.FeatureAttachResource != 0
}

// write writes the parts to the reply pipe. A write error that means a closed pipe wraps errPeerGone.
// Any other write error wraps errWrite.
func (s *server) write(parts ...[]byte) error {
	for _, p := range parts {
		if len(p) == 0 {
			continue
		}
		if _, err := s.out.Write(p); err != nil {
			if peerClosed(err) {
				return fmt.Errorf("%w: %w", errPeerGone, err)
			}
			return fmt.Errorf("%w: %w", errWrite, err)
		}
	}
	return nil
}

// reply writes the reply of req with a status and an optional payload.
func (s *server) reply(req gpuproto.Header, status gpuproto.Status, payload ...[]byte) error {
	var n int
	for _, p := range payload {
		n += len(p)
	}
	head := gpuproto.AppendHeader(nil, gpuproto.Header{
		Magic:      gpuproto.Magic,
		Op:         req.Op,
		Flags:      gpuproto.FlagReply,
		Seq:        req.Seq,
		CtxID:      req.CtxID,
		PayloadLen: uint32(n),
		Status:     status,
	})
	return s.write(append([][]byte{head}, payload...)...)
}

// event writes one event of a context.
func (s *server) event(op gpuproto.Op, ctxID uint32, payload []byte) error {
	head := gpuproto.AppendHeader(nil, gpuproto.Header{
		Magic:      gpuproto.Magic,
		Op:         op,
		Flags:      gpuproto.FlagEvent,
		CtxID:      ctxID,
		PayloadLen: uint32(len(payload)),
	})
	return s.write(head, payload)
}

// serveHello accepts a client of the virgl mode with the copy feature. It grants the attach feature
// too when the client asks for it. It refuses any other client with an error reply, and the client
// may send HELLO again.
func (s *server) serveHello(hdr gpuproto.Header, payload []byte) error {
	req, err := gpuproto.DecodeHelloRequest(payload)
	if err != nil {
		return protocolError("%v", err)
	}
	switch {
	case req.Version != gpuproto.Version:
		s.logf("HELLO version %d, serving %d", req.Version, gpuproto.Version)
		return s.reply(hdr, gpuproto.StatusNotSupported)
	case req.Mode != gpuproto.ModeVirgl:
		s.logf("HELLO mode %s, serving %s", req.Mode, gpuproto.ModeVirgl)
		return s.reply(hdr, gpuproto.StatusNotSupported)
	case req.Features&gpuproto.FeatureCopyTransfer == 0:
		s.logf("HELLO without the copy feature")
		return s.reply(hdr, gpuproto.StatusNotSupported)
	}
	infos := make([]gpuproto.CapsetInfo, len(s.capsets))
	for i, c := range s.capsets {
		infos[i] = gpuproto.CapsetInfo{ID: c.id, MaxVersion: c.maxVersion, MaxSize: uint32(len(c.data))}
	}
	granted := gpuproto.FeatureCopyTransfer | req.Features&gpuproto.FeatureAttachResource
	body, err := gpuproto.AppendHelloGrant(nil, gpuproto.HelloInfo{Mode: gpuproto.ModeVirgl, Build: buildName, Caps: infos}, granted)
	if err != nil {
		return fmt.Errorf("%w: %w", errInit, err)
	}
	s.ready = true
	s.features = granted
	return s.reply(hdr, gpuproto.StatusOK, body)
}

// serveGetCapset sends one capability set. Every version of a set has the same bytes.
func (s *server) serveGetCapset(hdr gpuproto.Header, payload []byte) error {
	req, err := gpuproto.DecodePayload[gpuproto.GetCapsetRequest](payload)
	if err != nil {
		return protocolError("%v", err)
	}
	for _, c := range s.capsets {
		if c.id == req.ID && req.Version <= c.maxVersion {
			return s.reply(hdr, gpuproto.StatusOK, c.data)
		}
	}
	return s.reply(hdr, gpuproto.StatusInvalid)
}

// serveCtxCreate makes a guest context with a sibling decoder.
func (s *server) serveCtxCreate(hdr gpuproto.Header, payload []byte) error {
	capsetID, _, err := gpuproto.DecodeCtxCreate(payload)
	if err != nil {
		return protocolError("%v", err)
	}
	if !slices.ContainsFunc(s.capsets, func(c capset) bool { return c.id == capsetID }) {
		return s.reply(hdr, gpuproto.StatusInvalid)
	}
	if _, ok := s.ctxs[hdr.CtxID]; ok {
		return s.reply(hdr, gpuproto.StatusExists)
	}
	if len(s.ctxs) >= s.maxContexts {
		return s.reply(hdr, gpuproto.StatusNoSpace)
	}
	var dec decoder
	err = call("NewSibling", func() (e error) { dec, e = s.root.NewSibling(); return e })
	if p := asPanic(err); p != nil {
		return s.endOnPanic(hdr, nil, p)
	}
	if err != nil {
		s.limit.log("context create", "context %d: %v", hdr.CtxID, err)
		return s.reply(hdr, gpuproto.StatusNoSpace)
	}
	s.ctxs[hdr.CtxID] = &guestContext{id: hdr.CtxID, dec: dec}
	return s.reply(hdr, gpuproto.StatusOK)
}

// serveCtxDestroy ends a context. Without the attach feature, it also removes the resources that the
// context made. With the feature, the resources stay until RES_UNREF, and the context only leaves
// their attached sets.
func (s *server) serveCtxDestroy(hdr gpuproto.Header) error {
	c, ok := s.ctxs[hdr.CtxID]
	if !ok {
		return s.reply(hdr, gpuproto.StatusInvalid)
	}
	if p := s.release(c); p != nil {
		return s.endOnPanic(hdr, c, p)
	}
	delete(s.ctxs, c.id)
	return s.reply(hdr, gpuproto.StatusOK)
}

// release closes the decoder of a context. Without the attach feature, the close removes the
// resources that the context created. With the feature, the context only leaves the attached set of
// each resource, and the resources stay until RES_UNREF. It returns the panic of the decoder.
func (s *server) release(c *guestContext) *decoderPanic {
	for id, r := range s.res {
		if !s.attaches() && r.owner == c.id {
			delete(s.res, id)
			continue
		}
		delete(r.attached, c.id)
	}
	if c.dec == nil {
		return nil
	}
	dec := c.dec
	c.dec = nil
	return asPanic(call("Close", func() error { dec.Close(); return nil }))
}

// serveBlobCreate refuses a blob, because the virgl mode has none.
func (s *server) serveBlobCreate(hdr gpuproto.Header, payload []byte) error {
	if _, err := gpuproto.DecodePayload[gpuproto.BlobCreateRequest](payload); err != nil {
		return protocolError("%v", err)
	}
	return s.reply(hdr, gpuproto.StatusNotSupported)
}

// serveResUnref removes a resource. Only the context that created a resource removes it. A request of
// another context gets OK and changes nothing. A request for an unknown resource gets OK, too, as on the
// renderer of macOS.
//
// With the attach feature, the request names the creator even after the creator ended, and the
// removal reaches every context that attached the resource. The root decoder holds each resource, so
// the root removes it for the whole family.
func (s *server) serveResUnref(hdr gpuproto.Header, payload []byte) error {
	req, err := gpuproto.DecodePayload[gpuproto.ResUnrefRequest](payload)
	if err != nil {
		return protocolError("%v", err)
	}
	r, ok := s.res[req.ResID]
	if !ok || r.owner != hdr.CtxID {
		return s.reply(hdr, gpuproto.StatusOK)
	}
	delete(s.res, req.ResID)
	owner := s.ctxs[r.owner]
	switch {
	case s.attaches():
		err := call("UnrefResource", func() error { return s.root.UnrefResource(req.ResID) })
		if p := asPanic(err); p != nil {
			return s.endOnPanic(hdr, owner, p)
		}
		if err != nil {
			s.limit.log("unref", "context %d: unref resource %d: %v", r.owner, req.ResID, err)
		}
	case owner != nil && owner.dec != nil:
		err := call("UnrefResource", func() error { return owner.dec.UnrefResource(req.ResID) })
		if p := asPanic(err); p != nil {
			return s.endOnPanic(hdr, owner, p)
		}
		if err != nil {
			s.limit.log("unref", "context %d: unref resource %d: %v", owner.id, req.ResID, err)
		}
	}
	return s.reply(hdr, gpuproto.StatusOK)
}

// serveResAttach makes a resource usable in one more context. The context must be live and the
// resource must exist. A second request for the same pair gets OK.
func (s *server) serveResAttach(hdr gpuproto.Header, payload []byte) error {
	req, err := gpuproto.DecodePayload[gpuproto.ResAttachRequest](payload)
	if err != nil {
		return protocolError("%v", err)
	}
	if !s.attaches() {
		return protocolError("%s without the attach feature", hdr.Op)
	}
	if req.Reserved != 0 {
		return s.reply(hdr, gpuproto.StatusInvalid)
	}
	c, status := s.liveContext(hdr.CtxID)
	if c == nil {
		return s.reply(hdr, status)
	}
	r, ok := s.res[req.ResID]
	if !ok {
		return s.reply(hdr, gpuproto.StatusInvalid)
	}
	if r.usableBy(c.id) {
		return s.reply(hdr, gpuproto.StatusOK)
	}
	err = call("Attach", func() error { return c.dec.Attach(req.ResID) })
	if p := asPanic(err); p != nil {
		return s.endOnPanic(hdr, c, p)
	}
	if err != nil {
		s.limit.log("attach", "context %d: attach resource %d: %v", c.id, req.ResID, err)
		return s.reply(hdr, gpuproto.StatusIO)
	}
	r.attached[c.id] = struct{}{}
	return s.reply(hdr, gpuproto.StatusOK)
}

// serveResDetach ends the use of a resource in one context. The resource stays. A request that
// names an unknown resource, context, or pair gets OK and changes nothing. The device sends such a
// request after the context or the resource ended.
func (s *server) serveResDetach(hdr gpuproto.Header, payload []byte) error {
	req, err := gpuproto.DecodePayload[gpuproto.ResAttachRequest](payload)
	if err != nil {
		return protocolError("%v", err)
	}
	if !s.attaches() {
		return protocolError("%s without the attach feature", hdr.Op)
	}
	if req.Reserved != 0 {
		return s.reply(hdr, gpuproto.StatusInvalid)
	}
	r, ok := s.res[req.ResID]
	c := s.ctxs[hdr.CtxID]
	if !ok || c == nil || c.dec == nil || !r.usableBy(c.id) {
		return s.reply(hdr, gpuproto.StatusOK)
	}
	err = call("Detach", func() error { return c.dec.Detach(req.ResID) })
	if p := asPanic(err); p != nil {
		return s.endOnPanic(hdr, c, p)
	}
	if err != nil {
		s.limit.log("detach", "context %d: detach resource %d: %v", c.id, req.ResID, err)
		return s.reply(hdr, gpuproto.StatusIO)
	}
	delete(r.attached, c.id)
	return s.reply(hdr, gpuproto.StatusOK)
}

// serveResCreate makes a resource in the decoder of the context. The reply carries the layout of level 0,
// so the client needs no table of formats.
func (s *server) serveResCreate(hdr gpuproto.Header, payload []byte) error {
	req, err := gpuproto.DecodePayload[gpuproto.ResCreateRequest](payload)
	if err != nil {
		return protocolError("%v", err)
	}
	c, status := s.liveContext(hdr.CtxID)
	if c == nil {
		return s.reply(hdr, status)
	}
	create := gpuproto.ResourceCreate{
		CtxID: hdr.CtxID, ResID: req.ResID,
		Target: req.Target, Format: req.Format, Bind: req.Bind,
		Width: req.Width, Height: req.Height, Depth: req.Depth,
		ArraySize: req.ArraySize, LastLevel: req.LastLevel,
		NrSamples: req.NrSamples, Flags: req.Flags,
		Size: req.Size,
	}
	if create.Validate() != nil {
		return s.reply(hdr, gpuproto.StatusInvalid)
	}
	if _, ok := s.res[req.ResID]; ok {
		return s.reply(hdr, gpuproto.StatusExists)
	}
	args := vtest.ResourceArgs{
		Handle: req.ResID, Target: req.Target, Format: req.Format, Bind: req.Bind,
		Width: req.Width, Height: req.Height, Depth: req.Depth,
		ArraySize: req.ArraySize, LastLevel: req.LastLevel, Samples: req.NrSamples,
	}
	var fl virgl.FormatLayout
	err = call("LayoutOf", func() (e error) { fl, e = virgl.LayoutOf(args); return e })
	if p := asPanic(err); p != nil {
		return s.endOnPanic(hdr, c, p)
	}
	if err != nil {
		return s.reply(hdr, gpuproto.StatusInvalid)
	}
	layout := gpuproto.Layout{
		Stride: fl.Stride, LayerStride: fl.LayerStride,
		BlockBytes: fl.BlockBytes, BlockW: fl.BlockWidth, BlockH: fl.BlockHeight,
	}
	// A layout that does not fit in the backing of the guest is a refusal, and it makes no resource.
	shape, err := gpuproto.NewShape(create, layout)
	if err != nil {
		return s.reply(hdr, gpuproto.StatusInvalid)
	}
	// The arguments and the layout are valid and the handle is free, so only a limit or the device refuses.
	err = call("CreateResource", func() error { return c.dec.CreateResource(args) })
	if p := asPanic(err); p != nil {
		return s.endOnPanic(hdr, c, p)
	}
	if err != nil {
		s.limit.log("create", "context %d: create resource %d: %v", c.id, req.ResID, err)
		return s.reply(hdr, gpuproto.StatusNoMemory)
	}
	if s.attaches() {
		// The root decoder holds the resource until RES_UNREF, so it outlives the contexts that use it.
		err = call("Attach", func() error { return s.root.Attach(req.ResID) })
		if p := asPanic(err); p != nil {
			return s.endOnPanic(hdr, c, p)
		}
		if err != nil {
			s.limit.log("create", "context %d: hold resource %d: %v", c.id, req.ResID, err)
			err = call("UnrefResource", func() error { return c.dec.UnrefResource(req.ResID) })
			if p := asPanic(err); p != nil {
				return s.endOnPanic(hdr, c, p)
			}
			return s.reply(hdr, gpuproto.StatusIO)
		}
	}
	s.res[req.ResID] = &resource{owner: c.id, shape: shape, attached: map[uint32]struct{}{c.id: {}}}
	head := gpuproto.ResCreateReply{HostSize: shape.BackingSize(), FDType: gpuproto.FDTypeShm}
	return s.reply(hdr, gpuproto.StatusOK, gpuproto.AppendResCreateLayout(nil, head, layout))
}

// liveContext returns the context with the ID. It returns nil and the status of the refusal for a
// context that does not exist and for a context that is lost.
func (s *server) liveContext(id uint32) (*guestContext, gpuproto.Status) {
	c, ok := s.ctxs[id]
	switch {
	case !ok:
		return nil, gpuproto.StatusInvalid
	case c.lost:
		return nil, gpuproto.StatusIO
	}
	return c, gpuproto.StatusOK
}

// serveTransfer moves the rows of a box between the request or reply and the resource.
func (s *server) serveTransfer(hdr gpuproto.Header, payload []byte) error {
	req, data, err := gpuproto.DecodeTransferData(payload)
	if err != nil {
		return protocolError("%v", err)
	}
	c, status := s.liveContext(hdr.CtxID)
	if c == nil {
		return s.reply(hdr, status)
	}
	t := gpuproto.Transfer{
		CtxID: hdr.CtxID, ResID: req.ResID, Direction: req.Direction,
		Level: req.Level, Stride: req.Stride, LayerStride: req.LayerStride,
		Box:    gpuproto.Box{X: req.BoxX, Y: req.BoxY, Z: req.BoxZ, W: req.BoxW, H: req.BoxH, D: req.BoxD},
		Offset: req.Offset,
	}
	if t.Validate() != nil {
		return s.reply(hdr, gpuproto.StatusInvalid)
	}
	r, ok := s.res[t.ResID]
	if !ok || !r.usableBy(c.id) {
		return s.reply(hdr, gpuproto.StatusInvalid)
	}
	rows, err := r.shape.TransferRows(t)
	if err != nil {
		return s.reply(hdr, gpuproto.StatusInvalid)
	}
	total := rows.Total() // at most gpuproto.MaxTransferBytes, so it fits in 32 bits
	vt := vtest.Transfer{
		Handle: t.ResID,
		X:      t.Box.X, Y: t.Box.Y, Z: t.Box.Z, W: t.Box.W, H: t.Box.H, D: t.Box.D,
		Size: uint32(total),
	}
	if t.Direction == gpuproto.TransferToHost {
		if uint64(len(data)) != total {
			return protocolError("TRANSFER to the host has %d data bytes, the rows have %d", len(data), total)
		}
		if total == 0 {
			return s.reply(hdr, gpuproto.StatusOK)
		}
		err := call("Put", func() error { return c.dec.Put(vt, data) })
		if p := asPanic(err); p != nil {
			return s.endOnPanic(hdr, c, p)
		}
		if err != nil {
			s.limit.log("put", "context %d: put resource %d: %v", c.id, t.ResID, err)
			return s.reply(hdr, gpuproto.StatusIO)
		}
		return s.reply(hdr, gpuproto.StatusOK)
	}
	if len(data) != 0 {
		return protocolError("TRANSFER from the host has %d data bytes, want none", len(data))
	}
	if total == 0 {
		return s.reply(hdr, gpuproto.StatusOK)
	}
	var out []byte
	err = call("Get", func() (e error) { out, e = c.dec.Get(vt); return e })
	if p := asPanic(err); p != nil {
		return s.endOnPanic(hdr, c, p)
	}
	if err != nil || uint64(len(out)) != total {
		s.limit.log("get", "context %d: get resource %d: %d bytes, %v", c.id, t.ResID, len(out), err)
		return s.reply(hdr, gpuproto.StatusIO)
	}
	return s.reply(hdr, gpuproto.StatusOK, out)
}

// serveSubmit runs the commands of the request in the decoder of the context. A decode error ends the
// context. The worker sends CTX_LOST and an error reply. After a good decode, the fence of the request
// signals through FENCE_DONE, because the decode is complete.
func (s *server) serveSubmit(hdr gpuproto.Header, payload []byte) error {
	cmd, fence, err := gpuproto.DecodeSubmit(payload)
	if err != nil {
		return protocolError("%v", err)
	}
	c, status := s.liveContext(hdr.CtxID)
	if c == nil {
		return s.reply(hdr, status)
	}
	if len(cmd) > 0 {
		words, err := proto.Words(cmd)
		if err == nil {
			if s.beginSubmit != nil {
				s.beginSubmit(submitCompileBudget)
				defer s.endSubmit()
			}
			err = call("Submit", func() error { return c.dec.Submit(words) })
		}
		if p := asPanic(err); p != nil {
			return s.endOnPanic(hdr, c, p)
		}
		if err != nil {
			return s.loseContext(hdr, c, err)
		}
	}
	if err := s.reply(hdr, gpuproto.StatusOK); err != nil {
		return err
	}
	if fence == nil {
		return nil
	}
	done := gpuproto.FenceDoneEvent{RingIdx: fence.RingIdx, FenceID: fence.ID}
	return s.event(gpuproto.OpFenceDone, c.id, gpuproto.AppendPayload(nil, done))
}

// loseContext ends a context after a decode error. The context stays in the table until the client
// destroys it, and it refuses new work. The decoder closes at once. Without the attach feature, the
// resources of the context leave the GPU memory then. With the feature, they stay until RES_UNREF,
// and the context only leaves their attached sets.
func (s *server) loseContext(req gpuproto.Header, c *guestContext, cause error) error {
	s.limit.log("context lost", "context %d lost: %v", c.id, cause)
	c.lost = true
	lost := gpuproto.AppendPayload(nil, gpuproto.CtxLostEvent{Reason: gpuproto.CtxLostSubmitFailed})
	if err := s.event(gpuproto.OpCtxLost, c.id, lost); err != nil {
		return err
	}
	if p := s.release(c); p != nil {
		return s.endOnPanic(req, c, p)
	}
	return s.reply(req, gpuproto.StatusIO)
}

// endOnPanic ends the worker after a panic in a call into the decoder. A panic leaves the family in an
// unknown state, for example when a pipeline cache or a count of the family was half changed. So the
// worker writes the stack to the log, and it sends CTX_LOST for the context of the request unless that
// context is lost already. It sends an error reply, and then it returns an error for serve. The worker
// makes no more call into a decoder. The end of the process frees the device.
func (s *server) endOnPanic(req gpuproto.Header, c *guestContext, p *decoderPanic) error {
	s.broken = true
	s.logf("%v\n%s", p, p.stack)
	if c == nil {
		c = s.ctxs[req.CtxID]
	}
	cause := fmt.Errorf("%w: %w", errDecoderPanic, p)
	if req.CtxID != 0 && (c == nil || !c.lost) {
		if c != nil {
			c.lost = true
		}
		lost := gpuproto.AppendPayload(nil, gpuproto.CtxLostEvent{Reason: gpuproto.CtxLostSubmitFailed})
		if err := s.event(gpuproto.OpCtxLost, req.CtxID, lost); err != nil {
			return errors.Join(cause, err)
		}
	}
	if err := s.reply(req, gpuproto.StatusIO); err != nil {
		return errors.Join(cause, err)
	}
	return cause
}
