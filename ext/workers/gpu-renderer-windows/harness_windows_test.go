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
	"encoding/binary"
	"errors"
	"io"
	"math"
	"runtime"
	"sync"
	"testing"
	"time"

	"github.com/ironpark/ggfx/virgl"
	"github.com/ironpark/ggfx/virgl/proto"
	"z.gfire.dev/gvx/ext/extensions/gpu/gpuproto"
)

// waitLong bounds each wait of a test for the server. The first shader compile on WARP is slow.
const waitLong = 60 * time.Second

// frame is one reply or event of the server.
type frame struct {
	hdr     gpuproto.Header
	payload []byte
}

// conn is the client side of one in-memory connection to serve. The server runs in its own
// goroutine, and one reader goroutine collects its frames, so a write of the server never blocks.
type conn struct {
	t        testing.TB
	req      *io.PipeWriter
	frames   chan frame
	readErr  chan error
	serveErr chan error
	served   bool
	serveRes error
	seq      uint32
}

// startServer starts serve over in-memory pipes. The cleanup of the test closes the connection and
// waits for serve, so no goroutine of the server outlives the test.
func startServer(t *testing.T, cfg config) *conn {
	t.Helper()
	if cfg.open == nil {
		cfg.open = openWARP
	}
	if cfg.logf == nil {
		cfg.logf = func(format string, args ...any) { t.Logf("server: "+format, args...) }
	}
	reqR, reqW := io.Pipe()
	repR, repW := io.Pipe()
	c := &conn{
		t:        t,
		req:      reqW,
		frames:   make(chan frame, 4096),
		readErr:  make(chan error, 1),
		serveErr: make(chan error, 1),
	}
	go func() {
		err := serve(reqR, repW, cfg)
		_ = reqR.CloseWithError(io.ErrClosedPipe)
		_ = repW.Close()
		c.serveErr <- err
	}()
	go c.readFrames(repR)
	t.Cleanup(func() {
		_ = c.req.Close()
		c.result()
	})
	return c
}

// readFrames parses the frames of the server. A frame that the client would refuse ends the reader and
// closes the pipe, so the server cannot block on a write.
func (c *conn) readFrames(r *io.PipeReader) {
	defer close(c.frames)
	for {
		f, err := readFrame(r)
		if errors.Is(err, io.EOF) {
			return
		}
		if err != nil {
			c.readErr <- err
			_ = r.CloseWithError(err)
			return
		}
		c.frames <- f
	}
}

// readFrame reads one frame of the server. It parses the header as a client of the copy and the attach
// feature does.
// It returns io.EOF when the stream ends between two frames.
func readFrame(r io.Reader) (frame, error) {
	var head [gpuproto.HeaderSize]byte
	if _, err := io.ReadFull(r, head[:]); err != nil {
		return frame{}, err
	}
	hdr, err := gpuproto.ParseHeaderWith(head[:], gpuproto.FromRenderer, gpuproto.FeatureCopyTransfer|gpuproto.FeatureAttachResource)
	if err != nil {
		return frame{}, err
	}
	payload := make([]byte, hdr.PayloadLen)
	if _, err := io.ReadFull(r, payload); err != nil {
		return frame{}, err
	}
	return frame{hdr: hdr, payload: payload}, nil
}

// result waits for serve and returns its error.
func (c *conn) result() error {
	c.t.Helper()
	if !c.served {
		select {
		case c.serveRes = <-c.serveErr:
			c.served = true
		case <-time.After(waitLong):
			c.t.Fatal("serve did not return")
		}
	}
	return c.serveRes
}

// next returns the next frame of the server. It fails the test when the server sends none in time, and
// when the server ends the connection.
func (c *conn) next() frame {
	c.t.Helper()
	select {
	case f, ok := <-c.frames:
		if !ok {
			select {
			case err := <-c.readErr:
				c.t.Fatalf("the server sent a frame that a client refuses: %v", err)
			default:
			}
			c.t.Fatal("the server ended the connection before the next frame")
		}
		return f
	case <-time.After(waitLong):
		c.t.Fatal("no frame from the server in time")
	}
	return frame{}
}

// write sends raw bytes to the server. It ignores a write error, because a server that ended the
// connection closes the pipe.
func (c *conn) write(b []byte) {
	_, _ = c.req.Write(b)
}

// encode returns the bytes of one request with the next sequence number, and the number. It does not
// write the request.
func (c *conn) encode(op gpuproto.Op, ctxID uint32, parts ...[]byte) ([]byte, uint32) {
	c.seq++
	var total int
	for _, p := range parts {
		total += len(p)
	}
	buf := gpuproto.AppendHeader(nil, gpuproto.Header{
		Magic: gpuproto.Magic, Op: op, Seq: c.seq, CtxID: ctxID, PayloadLen: uint32(total),
	})
	for _, p := range parts {
		buf = append(buf, p...)
	}
	return buf, c.seq
}

// send writes one request with the next sequence number and returns the number.
func (c *conn) send(op gpuproto.Op, ctxID uint32, parts ...[]byte) uint32 {
	c.t.Helper()
	buf, seq := c.encode(op, ctxID, parts...)
	c.write(buf)
	return seq
}

// call sends one request and returns its reply. It also returns the events that came before the reply.
func (c *conn) call(op gpuproto.Op, ctxID uint32, parts ...[]byte) (frame, []frame) {
	c.t.Helper()
	seq := c.send(op, ctxID, parts...)
	var events []frame
	for {
		f := c.next()
		if f.hdr.Flags&gpuproto.FlagEvent != 0 {
			events = append(events, f)
			continue
		}
		if f.hdr.Op != op || f.hdr.Seq != seq || f.hdr.CtxID != ctxID {
			c.t.Fatalf("reply %s seq %d ctx %d, want %s seq %d ctx %d", f.hdr.Op, f.hdr.Seq, f.hdr.CtxID, op, seq, ctxID)
		}
		return f, events
	}
}

// wantStatus fails the test unless the reply has status.
func wantStatus(t testing.TB, f frame, status gpuproto.Status) {
	t.Helper()
	if f.hdr.Status != status {
		t.Fatalf("%s reply has status %s, want %s", f.hdr.Op, f.hdr.Status, status)
	}
}

// hello sends HELLO and returns the reply.
func (c *conn) hello(mode gpuproto.Mode, features gpuproto.Features) frame {
	c.t.Helper()
	payload, err := gpuproto.AppendHelloRequest(nil, mode, features)
	if err != nil {
		c.t.Fatal(err)
	}
	reply, _ := c.call(gpuproto.OpHello, 0, payload)
	return reply
}

// handshake runs HELLO in virgl mode with the copy feature and requires the grant.
func (c *conn) handshake() {
	c.t.Helper()
	reply := c.hello(gpuproto.ModeVirgl, gpuproto.FeatureCopyTransfer)
	wantStatus(c.t, reply, gpuproto.StatusOK)
	if _, granted, err := gpuproto.DecodeHelloGrant(reply.payload); err != nil || granted != gpuproto.FeatureCopyTransfer {
		c.t.Fatalf("HELLO grant = %d, %v, want the copy feature", granted, err)
	}
}

// newContext creates a guest context with the primary capset of the virgl mode.
func (c *conn) newContext(id uint32) {
	c.t.Helper()
	payload, err := gpuproto.AppendCtxCreate(nil, gpuproto.CapsetVirgl2, "test")
	if err != nil {
		c.t.Fatal(err)
	}
	reply, events := c.call(gpuproto.OpCtxCreate, id, payload)
	wantStatus(c.t, reply, gpuproto.StatusOK)
	if len(events) != 0 {
		c.t.Fatalf("CTX_CREATE sent %d events", len(events))
	}
}

// ready starts a server, runs the handshake, and creates the contexts.
func ready(t *testing.T, contexts ...uint32) *conn {
	t.Helper()
	c := startServer(t, config{})
	c.handshake()
	for _, id := range contexts {
		c.newContext(id)
	}
	return c
}

// texRequest returns RES_CREATE of a 2D render target of width x height texels. The size of the
// backing is the size of the texels.
func texRequest(res, format, width, height uint32) gpuproto.ResCreateRequest {
	return gpuproto.ResCreateRequest{
		ResID: res, Target: proto.TargetTexture2D, Format: format,
		Bind:  proto.BindRenderTarget | proto.BindSamplerView,
		Width: width, Height: height, Depth: 1, ArraySize: 1,
		Size: uint64(width) * uint64(height) * 4,
	}
}

// bufRequest returns RES_CREATE of a buffer of width bytes.
func bufRequest(res, width uint32) gpuproto.ResCreateRequest {
	return gpuproto.ResCreateRequest{
		ResID: res, Target: proto.TargetBuffer, Format: proto.FormatR8Unorm,
		Bind: proto.BindVertexBuffer, Width: width, Height: 1, Depth: 1, ArraySize: 1,
		Size: uint64(width),
	}
}

// createResource sends RES_CREATE and returns the reply.
func (c *conn) createResource(ctxID uint32, req gpuproto.ResCreateRequest) frame {
	c.t.Helper()
	reply, _ := c.call(gpuproto.OpResCreate, ctxID, gpuproto.AppendPayload(nil, req))
	return reply
}

// mustCreateResource creates a resource and returns its reply and layout.
func (c *conn) mustCreateResource(ctxID uint32, req gpuproto.ResCreateRequest) (gpuproto.ResCreateReply, gpuproto.Layout) {
	c.t.Helper()
	reply := c.createResource(ctxID, req)
	wantStatus(c.t, reply, gpuproto.StatusOK)
	head, layout, err := gpuproto.DecodeResCreateLayout(reply.payload)
	if err != nil {
		c.t.Fatalf("RES_CREATE reply: %v", err)
	}
	if reply.hdr.Flags&gpuproto.FlagFD != 0 {
		c.t.Fatal("RES_CREATE reply has FlagFD")
	}
	return head, layout
}

// box returns the box of a transfer.
func box(x, y, w, h uint32) gpuproto.Box {
	return gpuproto.Box{X: x, Y: y, W: w, H: h, D: 1}
}

// transfer sends TRANSFER with the rows in data, and returns the reply. A transfer from the host sends
// no data.
func (c *conn) transfer(ctxID, res, direction uint32, b gpuproto.Box, offset uint64, data []byte) frame {
	c.t.Helper()
	req := gpuproto.Transfer{CtxID: ctxID, ResID: res, Direction: direction, Box: b, Offset: offset}.Request()
	reply, _ := c.call(gpuproto.OpTransfer, ctxID, gpuproto.AppendPayload(nil, req), data)
	return reply
}

// putRows sends rows to the host and requires success.
func (c *conn) putRows(ctxID, res uint32, b gpuproto.Box, offset uint64, data []byte) {
	c.t.Helper()
	wantStatus(c.t, c.transfer(ctxID, res, gpuproto.TransferToHost, b, offset, data), gpuproto.StatusOK)
}

// getRows reads rows from the host and requires success.
func (c *conn) getRows(ctxID, res uint32, b gpuproto.Box, offset uint64) []byte {
	c.t.Helper()
	reply := c.transfer(ctxID, res, gpuproto.TransferFromHost, b, offset, nil)
	wantStatus(c.t, reply, gpuproto.StatusOK)
	return reply.payload
}

// submit sends SUBMIT with the words and an optional fence.
func (c *conn) submit(ctxID uint32, words []uint32, fence *gpuproto.Fence) (frame, []frame) {
	c.t.Helper()
	payload, err := gpuproto.AppendSubmit(nil, wordBytes(words), fence)
	if err != nil {
		c.t.Fatal(err)
	}
	return c.call(gpuproto.OpSubmit, ctxID, payload)
}

// unref sends RES_UNREF.
func (c *conn) unref(ctxID, res uint32) frame {
	c.t.Helper()
	reply, _ := c.call(gpuproto.OpResUnref, ctxID, gpuproto.AppendPayload(nil, gpuproto.ResUnrefRequest{ResID: res}))
	return reply
}

// wordBytes returns the little-endian bytes of words.
func wordBytes(words []uint32) []byte {
	b := make([]byte, 0, 4*len(words))
	for _, w := range words {
		b = binary.LittleEndian.AppendUint32(b, w)
	}
	return b
}

// cmdWords returns the words of one virgl command. The header holds cmd, obj, and the count of args.
func cmdWords(cmd, obj uint8, args ...uint32) []uint32 {
	header := uint32(cmd) | uint32(obj)<<8 | uint32(len(args))<<16
	return append([]uint32{header}, args...)
}

// clearTo returns the commands that make a surface with the given handle on the resource, bind it as
// color 0, and clear it. A context needs a new surface handle for each call.
func clearTo(surface, res, format uint32, color [4]float32) []uint32 {
	words := cmdWords(proto.CmdCreateObject, proto.ObjectSurface, surface, res, format, 0, 0)
	words = append(words, cmdWords(proto.CmdSetFramebufferState, 0, 1, 0, surface)...)
	args := []uint32{4} // PIPE_CLEAR_COLOR0
	for _, v := range color {
		args = append(args, math.Float32bits(v))
	}
	return append(words, cmdWords(proto.CmdClear, 0, append(args, 0, 0, 0)...)...)
}

// clearBGRA is the pixel that clearTo gives for (0.2, 0.4, 0.6, 1) on a B8G8R8A8 texture.
var clearBGRA = [4]byte{153, 102, 51, 255}

// adapterOnce reads the name of the WARP adapter one time.
var (
	adapterOnce sync.Once
	adapterName string
	adapterErr  error
)

// warpAdapter returns the name of the WARP adapter. It opens a device on a goroutine of its own, because
// the family of a decoder needs one goroutine that is locked to its thread.
func warpAdapter(t testing.TB) string {
	t.Helper()
	adapterOnce.Do(func() {
		done := make(chan struct{})
		go func() {
			defer close(done)
			runtime.LockOSThread()
			defer runtime.UnlockOSThread()
			root, name, err := openWARP(1)
			if err != nil {
				adapterErr = err
				return
			}
			adapterName = name
			root.Close()
		}()
		<-done
	})
	if adapterErr != nil {
		t.Fatalf("open WARP: %v", adapterErr)
	}
	return adapterName
}

// expectedCaps returns the capability sets that the decoder reports on WARP.
func expectedCaps(t testing.TB) (v1, v2 []byte) {
	t.Helper()
	return virgl.Caps(warpAdapter(t))
}

// wantServe fails the test unless serve ends with an error that wraps want.
func (c *conn) wantServe(want error) {
	c.t.Helper()
	err := c.result()
	if !errors.Is(err, want) {
		c.t.Fatalf("serve ended with %v, want an error that wraps %v", err, want)
	}
}

// openWARP opens a device on the WARP adapter. The in-memory tests of the worker draw on WARP, so their
// pixels and capsets do not depend on the GPU of the host.
func openWARP(maxDecoders int) (decoder, string, error) {
	return openDevice(true, maxDecoders, nil)
}

// failingOpen is an open function whose device never opens.
func failingOpen(int) (decoder, string, error) {
	return nil, "", errors.New("no device in this test")
}
