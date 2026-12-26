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
	"errors"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ironpark/ggfx/virgl/proto"
	"z.gfire.dev/gvx/ext/extensions/gpu/gpuproto"
)

// countOpens returns an open function that adds 1 to opens for each call. It opens the faulty decoders
// of f on WARP.
func countOpens(f *faults, opens *atomic.Int32) func(int) (decoder, string, error) {
	open := openFaulty(f)
	return func(n int) (decoder, string, error) {
		opens.Add(1)
		return open(n)
	}
}

// putRequest returns the bytes of a TRANSFER of one texel to the resource, and its sequence number.
func (c *conn) putRequest(ctxID, res uint32) ([]byte, uint32) {
	req := gpuproto.Transfer{CtxID: ctxID, ResID: res, Direction: gpuproto.TransferToHost, Box: box(0, 0, 1, 1)}.Request()
	return c.encode(gpuproto.OpTransfer, ctxID, gpuproto.AppendPayload(nil, req), []byte{1, 2, 3, 4})
}

// sendTwoPuts writes two TRANSFER requests in one write, so the server has the second request in its
// buffer when it serves the first. It returns the sequence number of the first request.
func (c *conn) sendTwoPuts(ctxID, res uint32) uint32 {
	c.t.Helper()
	first, seq := c.putRequest(ctxID, res)
	second, _ := c.putRequest(ctxID, res)
	c.write(append(first, second...))
	return seq
}

// wantPutReply fails the test unless the next frame is the OK reply of the TRANSFER with seq.
func (c *conn) wantPutReply(ctxID, seq uint32) {
	c.t.Helper()
	f := c.next()
	if f.hdr.Flags&gpuproto.FlagReply == 0 || f.hdr.Op != gpuproto.OpTransfer || f.hdr.Seq != seq || f.hdr.CtxID != ctxID {
		c.t.Fatalf("frame %s seq %d ctx %d flags %#x, want the reply of TRANSFER seq %d ctx %d", f.hdr.Op, f.hdr.Seq, f.hdr.CtxID, f.hdr.Flags, seq, ctxID)
	}
	wantStatus(c.t, f, gpuproto.StatusOK)
}

// wantNoMoreFrames fails the test unless the server ends the connection without another frame.
func (c *conn) wantNoMoreFrames() {
	c.t.Helper()
	select {
	case f, ok := <-c.frames:
		if ok {
			c.t.Fatalf("the server wrote %s seq %d ctx %d flags %#x, want no frame", f.hdr.Op, f.hdr.Seq, f.hdr.CtxID, f.hdr.Flags)
		}
		select {
		case err := <-c.readErr:
			c.t.Fatalf("the server sent a frame that a client refuses: %v", err)
		default:
		}
	case <-time.After(waitLong):
		c.t.Fatal("the server did not end the connection")
	}
}

// TestDeviceLossEndsTheWorkerOnce makes the device report a loss after a request that succeeded. The
// worker writes the reply of that request and nothing after it. It does not serve the next request,
// which is already in its buffer. It writes one log line with the reason, closes the decoders, and ends
// with the exit code of a lost device. It opens the device once.
func TestDeviceLossEndsTheWorkerOnce(t *testing.T) {
	const reason = "injected failure in DeviceLost"
	f := &faults{}
	var logs lineLog
	var opens atomic.Int32
	c := startServer(t, config{open: countOpens(f, &opens), logf: logs.logf})
	c.handshake()
	c.newContext(1)
	c.mustCreateResource(1, texRequest(1, proto.FormatB8G8R8A8Unorm, 8, 8))

	f.armFailureAfter("Put", "DeviceLost")
	seq := c.sendTwoPuts(1, 1)
	c.wantPutReply(1, seq)
	c.wantNoMoreFrames()

	err := c.result()
	if !errors.Is(err, errDeviceLost) || errors.Is(err, errDecoderPanic) {
		t.Fatalf("serve ended with %v, want an error that wraps errDeviceLost and not errDecoderPanic", err)
	}
	if !strings.Contains(err.Error(), reason) {
		t.Fatalf("serve ended with %q, want the reason %q", err, reason)
	}
	if code := exitCode(err); code != gpuproto.ExitDeviceLost {
		t.Fatalf("exit code = %d, want %d", code, gpuproto.ExitDeviceLost)
	}
	if n := logs.count(reason); n != 1 {
		t.Fatalf("%d log lines give the reason %q, want 1; log %q", n, reason, logs.all())
	}
	if n := opens.Load(); n != 1 {
		t.Fatalf("the worker opened the device %d times, want 1", n)
	}
	if n := f.calls("Put"); n != 1 {
		t.Fatalf("the worker served %d puts, want 1", n)
	}
	// The decoder of context 1 and the root close, and the last close of the family closes the device.
	if n := f.calls("Close"); n != 2 {
		t.Fatalf("the worker closed %d decoders, want 2", n)
	}
}

// TestDeviceLossEndsTheWorkerAfterTheRequest sends one TRANSFER and no further request. The query after
// that request reports the loss, so the worker ends at once. A query before the next request would wait
// for a request that never comes.
func TestDeviceLossEndsTheWorkerAfterTheRequest(t *testing.T) {
	f := &faults{}
	var logs lineLog
	c := startServer(t, config{open: openFaulty(f), logf: logs.logf})
	c.handshake()
	c.newContext(1)
	c.mustCreateResource(1, texRequest(1, proto.FormatB8G8R8A8Unorm, 8, 8))

	f.armFailureAfter("Put", "DeviceLost")
	put, seq := c.putRequest(1, 1)
	c.write(put)
	c.wantPutReply(1, seq)
	c.wantNoMoreFrames()
	if err := c.result(); !errors.Is(err, errDeviceLost) {
		t.Fatalf("serve ended with %v, want an error that wraps errDeviceLost", err)
	}
}

// TestPanicInTheDeviceQueryIsAProtocolFault makes the query of the device panic after a request that
// succeeded. The reply of the request is out already. The worker writes nothing more, makes no more call
// into a decoder, and ends with the exit code of a protocol fault.
func TestPanicInTheDeviceQueryIsAProtocolFault(t *testing.T) {
	f := &faults{}
	var logs lineLog
	c := startServer(t, config{open: openFaulty(f), logf: logs.logf})
	c.handshake()
	c.newContext(1)
	c.mustCreateResource(1, texRequest(1, proto.FormatB8G8R8A8Unorm, 8, 8))

	f.armPanicAfter("Put", "DeviceLost")
	seq := c.sendTwoPuts(1, 1)
	c.wantPutReply(1, seq)
	c.wantNoMoreFrames()

	err := c.result()
	if !errors.Is(err, errDecoderPanic) || errors.Is(err, errDeviceLost) {
		t.Fatalf("serve ended with %v, want an error that wraps errDecoderPanic and not errDeviceLost", err)
	}
	if code := exitCode(err); code != gpuproto.ExitProtocol {
		t.Fatalf("exit code = %d, want %d", code, gpuproto.ExitProtocol)
	}
	if n := f.panicCount(); n != 1 {
		t.Fatalf("the decoder panicked %d times, want 1", n)
	}
	if calls := f.callsAfterThePanic(); len(calls) != 0 {
		t.Fatalf("the server called the decoder after the panic: %v", calls)
	}
	stack := strings.Join(logs.all(), "\n")
	for _, want := range []string{"injected fault in DeviceLost", "goroutine", "faultDecoder"} {
		if !strings.Contains(stack, want) {
			t.Fatalf("the log has no %q after the panic:\n%s", want, stack)
		}
	}
}
