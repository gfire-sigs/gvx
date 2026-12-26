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
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/ironpark/ggfx/virgl/proto"
	"z.gfire.dev/gvx/ext/extensions/gpu/gpuproto"
)

const bothFeatures = gpuproto.FeatureCopyTransfer | gpuproto.FeatureAttachResource

// handshakeAttach runs HELLO in virgl mode with both features and requires both grants.
func (c *conn) handshakeAttach() {
	c.t.Helper()
	reply := c.hello(gpuproto.ModeVirgl, bothFeatures)
	wantStatus(c.t, reply, gpuproto.StatusOK)
	if _, granted, err := gpuproto.DecodeHelloGrant(reply.payload); err != nil || granted != bothFeatures {
		c.t.Fatalf("HELLO grant = %d, %v, want both features", granted, err)
	}
}

// readyAttach starts a server, runs the handshake with both features, and creates the contexts.
func readyAttach(t *testing.T, contexts ...uint32) *conn {
	t.Helper()
	c := startServer(t, config{})
	c.handshakeAttach()
	for _, id := range contexts {
		c.newContext(id)
	}
	return c
}

// attachRes sends RES_ATTACH and returns the reply.
func (c *conn) attachRes(ctxID, res uint32) frame {
	c.t.Helper()
	reply, _ := c.call(gpuproto.OpResAttach, ctxID, gpuproto.AppendPayload(nil, gpuproto.ResAttachRequest{ResID: res}))
	return reply
}

// detachRes sends RES_DETACH and returns the reply.
func (c *conn) detachRes(ctxID, res uint32) frame {
	c.t.Helper()
	reply, _ := c.call(gpuproto.OpResDetach, ctxID, gpuproto.AppendPayload(nil, gpuproto.ResAttachRequest{ResID: res}))
	return reply
}

// wantNoAccess requires that the context has no access to the resource: both directions of a
// transfer give EINVAL.
func (c *conn) wantNoAccess(ctxID, res uint32) {
	c.t.Helper()
	wantStatus(c.t, c.transfer(ctxID, res, gpuproto.TransferFromHost, box(0, 0, 1, 1), 0, nil), gpuproto.StatusInvalid)
	wantStatus(c.t, c.transfer(ctxID, res, gpuproto.TransferToHost, box(0, 0, 1, 1), 0, []byte{1, 2, 3, 4}), gpuproto.StatusInvalid)
}

// wantPixel requires that the pixel (3, 3) of the 8 by 8 texture is want when the context reads it.
func (c *conn) wantPixel(ctxID, res uint32, want []byte) {
	c.t.Helper()
	if got := c.getRows(ctxID, res, box(3, 3, 1, 1), 3*32+12); !bytes.Equal(got, want) {
		c.t.Fatalf("pixel of resource %d in context %d = % x, want % x", res, ctxID, got, want)
	}
}

func TestHandshakeGrantsTheAttachFeature(t *testing.T) {
	c := startServer(t, config{})
	// The attach feature without the copy feature is not enough. The client may ask again.
	wantStatus(t, c.hello(gpuproto.ModeVirgl, gpuproto.FeatureAttachResource), gpuproto.StatusNotSupported)
	reply := c.hello(gpuproto.ModeVirgl, bothFeatures)
	wantStatus(t, reply, gpuproto.StatusOK)
	_, granted, err := gpuproto.DecodeHelloGrant(reply.payload)
	if err != nil || granted != bothFeatures {
		t.Fatalf("granted = %#x, %v, want both features", uint32(granted), err)
	}
	c.newContext(1)
	c.mustCreateResource(1, bufRequest(1, 16))
	c.wantNoAccess(2, 1)
}

func TestAttachNeedsTheFeature(t *testing.T) {
	for _, op := range []gpuproto.Op{gpuproto.OpResAttach, gpuproto.OpResDetach} {
		t.Run(op.String(), func(t *testing.T) {
			c := ready(t, 1) // the copy feature only
			c.mustCreateResource(1, bufRequest(1, 16))
			c.send(op, 1, gpuproto.AppendPayload(nil, gpuproto.ResAttachRequest{ResID: 1}))
			c.wantServe(errProtocol)
		})
	}
}

// TestAttachLetsAnotherContextDrawTheResource verifies the imports. Context 2 draws a resource of
// context 1 after the attach request. After the detach request, the resource is an unknown handle.
func TestAttachLetsAnotherContextDrawTheResource(t *testing.T) {
	c := readyAttach(t, 1, 2, 3)
	c.mustCreateResource(1, texRequest(1, proto.FormatB8G8R8A8Unorm, 8, 8))

	// Before the attach request, the resource is an unknown handle to context 2.
	c.wantNoAccess(2, 1)

	wantStatus(t, c.attachRes(2, 1), gpuproto.StatusOK)
	reply, events := c.submit(2, clearTo(1, 1, proto.FormatB8G8R8A8Unorm, [4]float32{0.2, 0.4, 0.6, 1}), nil)
	wantStatus(t, reply, gpuproto.StatusOK)
	if len(events) != 0 {
		t.Fatalf("the draw of context 2 sent %d events", len(events))
	}
	// The two contexts see the same texture.
	c.wantPixel(2, 1, clearBGRA[:])
	c.wantPixel(1, 1, clearBGRA[:])
	// A second request changes nothing.
	wantStatus(t, c.attachRes(2, 1), gpuproto.StatusOK)
	c.wantPixel(2, 1, clearBGRA[:])

	// After the detach request, the resource is an unknown handle to context 2 again, also in a command.
	wantStatus(t, c.detachRes(2, 1), gpuproto.StatusOK)
	c.wantNoAccess(2, 1)
	reply, events = c.submit(2, clearTo(2, 1, proto.FormatB8G8R8A8Unorm, [4]float32{0, 1, 0, 1}), nil)
	wantStatus(t, reply, gpuproto.StatusIO)
	if len(events) != 1 || events[0].hdr.Op != gpuproto.OpCtxLost || events[0].hdr.CtxID != 2 {
		t.Fatalf("events = %+v, want one CTX_LOST of context 2", events)
	}
	// Context 1 still has the resource and its pixels, and a context that never attached has no access.
	c.wantPixel(1, 1, clearBGRA[:])
	reply, events = c.submit(3, clearTo(1, 1, proto.FormatB8G8R8A8Unorm, [4]float32{0, 1, 0, 1}), nil)
	wantStatus(t, reply, gpuproto.StatusIO)
	if len(events) != 1 || events[0].hdr.Op != gpuproto.OpCtxLost || events[0].hdr.CtxID != 3 {
		t.Fatalf("events = %+v, want one CTX_LOST of context 3", events)
	}
	c.wantPixel(1, 1, clearBGRA[:])
}

func TestAttachRefusals(t *testing.T) {
	c := readyAttach(t, 1, 2, 3)
	c.mustCreateResource(1, bufRequest(1, 16))
	reply, _ := c.submit(3, cmdWords(99, 0), nil)
	wantStatus(t, reply, gpuproto.StatusIO) // context 3 is lost now

	wantStatus(t, c.attachRes(2, 77), gpuproto.StatusInvalid) // no such resource
	wantStatus(t, c.attachRes(9, 1), gpuproto.StatusInvalid)  // no such context
	wantStatus(t, c.attachRes(3, 1), gpuproto.StatusIO)       // a lost context
	wantStatus(t, c.attachRes(2, 0), gpuproto.StatusInvalid)  // resource 0 does not exist
	reserved, _ := c.call(gpuproto.OpResAttach, 2, gpuproto.AppendPayload(nil, gpuproto.ResAttachRequest{ResID: 1, Reserved: 5}))
	wantStatus(t, reserved, gpuproto.StatusInvalid)

	// No refusal gave context 2 the resource, and the worker serves on.
	c.wantNoAccess(2, 1)
	wantStatus(t, c.attachRes(2, 1), gpuproto.StatusOK)
	c.putRows(2, 1, box(0, 0, 16, 1), 0, bytes.Repeat([]byte{4}, 16))
}

func TestDetachChangesNothingForUnknownTargets(t *testing.T) {
	c := readyAttach(t, 1, 2)
	c.mustCreateResource(1, bufRequest(1, 16))
	c.putRows(1, 1, box(0, 0, 16, 1), 0, bytes.Repeat([]byte{6}, 16))

	// A detach that names no held resource gets OK and changes nothing, as RES_UNREF of an unknown
	// resource does. The cases are a context without the resource, an unknown resource, and an unknown
	// context.
	wantStatus(t, c.detachRes(2, 1), gpuproto.StatusOK)
	wantStatus(t, c.detachRes(1, 77), gpuproto.StatusOK)
	wantStatus(t, c.detachRes(9, 1), gpuproto.StatusOK)
	reserved, _ := c.call(gpuproto.OpResDetach, 1, gpuproto.AppendPayload(nil, gpuproto.ResAttachRequest{ResID: 1, Reserved: 5}))
	wantStatus(t, reserved, gpuproto.StatusInvalid)
	if got := c.getRows(1, 1, box(0, 0, 16, 1), 0); !bytes.Equal(got, bytes.Repeat([]byte{6}, 16)) {
		t.Fatal("the resource changed after detach requests that name nothing")
	}
	// A repeated detach is harmless too.
	wantStatus(t, c.attachRes(2, 1), gpuproto.StatusOK)
	wantStatus(t, c.detachRes(2, 1), gpuproto.StatusOK)
	wantStatus(t, c.detachRes(2, 1), gpuproto.StatusOK)
	c.wantNoAccess(2, 1)
}

// TestResourceStaysWhileNoContextHoldsIt verifies that a resource lives until RES_UNREF. The creator
// detaches, and a later context attaches and reads the bytes that the creator wrote.
func TestResourceStaysWhileNoContextHoldsIt(t *testing.T) {
	c := readyAttach(t, 1, 2)
	c.mustCreateResource(1, texRequest(1, proto.FormatB8G8R8A8Unorm, 8, 8))
	reply, _ := c.submit(1, clearTo(1, 1, proto.FormatB8G8R8A8Unorm, [4]float32{0.2, 0.4, 0.6, 1}), nil)
	wantStatus(t, reply, gpuproto.StatusOK)

	wantStatus(t, c.detachRes(1, 1), gpuproto.StatusOK)
	c.wantNoAccess(1, 1)
	c.wantNoAccess(2, 1)

	wantStatus(t, c.attachRes(2, 1), gpuproto.StatusOK)
	c.wantPixel(2, 1, clearBGRA[:])
	// The creator can attach it again, too.
	wantStatus(t, c.attachRes(1, 1), gpuproto.StatusOK)
	c.wantPixel(1, 1, clearBGRA[:])
}

// TestResourceOutlivesItsContext verifies that the end of the creating context does not remove a
// resource. Only RES_UNREF does, and it names the context that made the resource, also after the
// context ended.
func TestResourceOutlivesItsContext(t *testing.T) {
	c := readyAttach(t, 1, 2)
	c.mustCreateResource(1, texRequest(1, proto.FormatB8G8R8A8Unorm, 8, 8))
	reply, _ := c.submit(1, clearTo(1, 1, proto.FormatB8G8R8A8Unorm, [4]float32{0.2, 0.4, 0.6, 1}), nil)
	wantStatus(t, reply, gpuproto.StatusOK)
	wantStatus(t, c.attachRes(2, 1), gpuproto.StatusOK)

	destroyed, _ := c.call(gpuproto.OpCtxDestroy, 1)
	wantStatus(t, destroyed, gpuproto.StatusOK)
	c.wantPixel(2, 1, clearBGRA[:])
	// The ID of the resource is taken, and the destroyed context has no access.
	wantStatus(t, c.createResource(2, bufRequest(1, 16)), gpuproto.StatusExists)
	wantStatus(t, c.transfer(1, 1, gpuproto.TransferFromHost, box(0, 0, 1, 1), 0, nil), gpuproto.StatusInvalid)

	// A request of a context that did not make the resource removes nothing.
	wantStatus(t, c.unref(2, 1), gpuproto.StatusOK)
	c.wantPixel(2, 1, clearBGRA[:])

	// The creator ID removes it for every context, though the context is gone.
	wantStatus(t, c.unref(1, 1), gpuproto.StatusOK)
	c.wantNoAccess(2, 1)
	wantStatus(t, c.attachRes(2, 1), gpuproto.StatusInvalid)
	// The ID is free again.
	c.mustCreateResource(2, bufRequest(1, 16))
	c.putRows(2, 1, box(0, 0, 16, 1), 0, bytes.Repeat([]byte{3}, 16))
}

func TestUnrefRemovesTheResourceForEveryContext(t *testing.T) {
	c := readyAttach(t, 1, 2, 3)
	c.mustCreateResource(1, bufRequest(1, 16))
	wantStatus(t, c.attachRes(2, 1), gpuproto.StatusOK)
	wantStatus(t, c.attachRes(3, 1), gpuproto.StatusOK)
	c.putRows(3, 1, box(0, 0, 16, 1), 0, bytes.Repeat([]byte{8}, 16))

	wantStatus(t, c.unref(1, 1), gpuproto.StatusOK)
	for _, id := range []uint32{1, 2, 3} {
		c.wantNoAccess(id, 1)
	}
	// A new resource with the same ID is a new object. No old attachment reaches it.
	c.mustCreateResource(1, bufRequest(1, 32))
	c.wantNoAccess(2, 1)
	c.wantNoAccess(3, 1)
	c.putRows(1, 1, box(0, 0, 32, 1), 0, bytes.Repeat([]byte{5}, 32))
}

// TestLostContextKeepsItsResources verifies that a context that a refused command lost leaves its
// resources to the contexts that attached them.
func TestLostContextKeepsItsResources(t *testing.T) {
	c := readyAttach(t, 1, 2)
	c.mustCreateResource(1, texRequest(1, proto.FormatB8G8R8A8Unorm, 8, 8))
	reply, _ := c.submit(1, clearTo(1, 1, proto.FormatB8G8R8A8Unorm, [4]float32{0.2, 0.4, 0.6, 1}), nil)
	wantStatus(t, reply, gpuproto.StatusOK)
	wantStatus(t, c.attachRes(2, 1), gpuproto.StatusOK)

	reply, events := c.submit(1, cmdWords(99, 0), nil)
	wantStatus(t, reply, gpuproto.StatusIO)
	if len(events) != 1 || events[0].hdr.Op != gpuproto.OpCtxLost || events[0].hdr.CtxID != 1 {
		t.Fatalf("events = %+v, want one CTX_LOST of context 1", events)
	}
	c.wantPixel(2, 1, clearBGRA[:])
	// The lost context has no access, and it gets the status of a lost context.
	wantStatus(t, c.transfer(1, 1, gpuproto.TransferFromHost, box(0, 0, 1, 1), 0, nil), gpuproto.StatusIO)
	// The device sends the detach request of the lost context later, and the worker accepts it.
	wantStatus(t, c.detachRes(1, 1), gpuproto.StatusOK)
	c.wantPixel(2, 1, clearBGRA[:])
	wantStatus(t, c.unref(1, 1), gpuproto.StatusOK)
	c.wantNoAccess(2, 1)
}

// TestDestroyRemovesTheResourcesOfTheContextWithoutTheAttachFeature keeps the rule of a connection
// without the attach feature. The context owns its resources, and its end removes them.
func TestDestroyRemovesTheResourcesOfTheContextWithoutTheAttachFeature(t *testing.T) {
	c := ready(t, 1) // the copy feature only
	c.mustCreateResource(1, bufRequest(1, 16))
	destroyed, _ := c.call(gpuproto.OpCtxDestroy, 1)
	wantStatus(t, destroyed, gpuproto.StatusOK)
	c.newContext(2)
	// The resource of context 1 is gone, so the ID is free.
	c.mustCreateResource(2, bufRequest(1, 16))
}

// TestPanicInAttachAndDetachEndsTheWorker makes the attach and detach calls of the decoder panic.
func TestPanicInAttachAndDetachEndsTheWorker(t *testing.T) {
	for _, tc := range []struct {
		method string
		ctxID  uint32 // the context of the request
		run    func(c *conn) (frame, []frame)
	}{
		{"Attach", 3, func(c *conn) (frame, []frame) {
			return c.call(gpuproto.OpResAttach, 3, gpuproto.AppendPayload(nil, gpuproto.ResAttachRequest{ResID: 1}))
		}},
		{"Detach", 2, func(c *conn) (frame, []frame) {
			return c.call(gpuproto.OpResDetach, 2, gpuproto.AppendPayload(nil, gpuproto.ResAttachRequest{ResID: 1}))
		}},
	} {
		t.Run(tc.method, func(t *testing.T) {
			f := &faults{}
			var logs lineLog
			c := startServer(t, config{open: openFaulty(f), logf: logs.logf})
			c.handshakeAttach()
			c.newContext(1)
			c.newContext(2)
			c.newContext(3)
			c.mustCreateResource(1, texRequest(1, proto.FormatB8G8R8A8Unorm, 8, 8))
			wantStatus(t, c.attachRes(2, 1), gpuproto.StatusOK)

			f.armPanic(tc.method)
			reply, events := tc.run(c)
			wantStatus(t, reply, gpuproto.StatusIO)
			if len(events) != 1 || events[0].hdr.Op != gpuproto.OpCtxLost || events[0].hdr.CtxID != tc.ctxID {
				t.Fatalf("events = %+v, want one CTX_LOST of context %d", events, tc.ctxID)
			}
			err := c.result()
			if !errors.Is(err, errDecoderPanic) || exitCode(err) != gpuproto.ExitProtocol {
				t.Fatalf("serve ended with %v (exit code %d), want errDecoderPanic and exit code %d", err, exitCode(err), gpuproto.ExitProtocol)
			}
			if calls := f.callsAfterThePanic(); len(calls) != 0 {
				t.Fatalf("the server called the decoder after the panic: %v", calls)
			}
			if !strings.Contains(strings.Join(logs.all(), "\n"), "injected fault in "+tc.method) {
				t.Fatalf("the log has no stack of the panic:\n%s", strings.Join(logs.all(), "\n"))
			}
		})
	}
}

// TestRefusedAttachAndDetachOfTheDecoderGiveStatuses verifies the statuses for errors that are not panics.
func TestRefusedAttachAndDetachOfTheDecoderGiveStatuses(t *testing.T) {
	f := &faults{}
	var logs lineLog
	c := startServer(t, config{open: openFaulty(f), logf: logs.logf})
	c.handshakeAttach()
	c.newContext(1)
	c.newContext(2)
	c.mustCreateResource(1, bufRequest(1, 16))

	f.armFailure("Attach")
	wantStatus(t, c.attachRes(2, 1), gpuproto.StatusIO)
	c.wantNoAccess(2, 1)
	wantStatus(t, c.attachRes(2, 1), gpuproto.StatusOK)
	f.armFailure("Detach")
	wantStatus(t, c.detachRes(2, 1), gpuproto.StatusIO)
	if f.panicCount() != 0 {
		t.Fatal("an error made the decoder panic")
	}
	// The worker serves on.
	c.putRows(1, 1, box(0, 0, 16, 1), 0, bytes.Repeat([]byte{1}, 16))
}

// TestCreateOfAResourceThatTheRootCannotPinIsRefused verifies that a resource whose pin fails does not stay.
func TestCreateOfAResourceThatTheRootCannotPinIsRefused(t *testing.T) {
	f := &faults{}
	var logs lineLog
	c := startServer(t, config{open: openFaulty(f), logf: logs.logf})
	c.handshakeAttach()
	c.newContext(1)
	f.armFailure("Attach") // the first call of Attach is the pin of the new resource
	wantStatus(t, c.createResource(1, bufRequest(1, 16)), gpuproto.StatusIO)
	// Nothing of the refused resource stays: the ID is free.
	c.mustCreateResource(1, bufRequest(1, 16))
	c.putRows(1, 1, box(0, 0, 16, 1), 0, bytes.Repeat([]byte{2}, 16))
}

// TestRealClientSharesAResourceBetweenContexts runs the attach and detach requests through the real
// client and the real program. The client of the sandbox asks for the feature, and the program
// grants it.
func TestRealClientSharesAResourceBetweenContexts(t *testing.T) {
	c, sp, err := startRealClient(t, gpuproto.ModeVirgl)
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	pid := c.PID()
	if !c.SharesResources() {
		t.Fatal("the client reports no attach grant of the program")
	}
	sink := newEventSink()
	c.SetEventSink(sink)
	ctx := context.Background()
	for _, id := range []uint32{1, 2} {
		if err := c.CreateContext(ctx, id, gpuproto.CapsetVirgl2, "test"); err != nil {
			t.Fatalf("CreateContext(%d): %v", id, err)
		}
	}
	view := mapResource(t, c, 1, 1, 64, 64)
	whole := gpuproto.Box{W: 64, H: 64, D: 1}
	transfer := func(ctxID, direction uint32) error {
		return c.Transfer(ctx, gpuproto.Transfer{CtxID: ctxID, ResID: 1, Direction: direction, Box: whole})
	}
	wantInvalid := func(err error) {
		t.Helper()
		var se *gpuproto.StatusError
		if !errors.As(err, &se) || se.Status != gpuproto.StatusInvalid {
			t.Fatalf("error = %v, want a refusal with %s", err, gpuproto.StatusInvalid)
		}
	}

	// Context 2 has no access to the resource of context 1.
	wantInvalid(transfer(2, gpuproto.TransferFromHost))

	if err := c.AttachResource(ctx, 2, 1); err != nil {
		t.Fatalf("AttachResource: %v", err)
	}
	cmd := wordBytes(clearTo(1, 1, proto.FormatB8G8R8A8Unorm, [4]float32{0.2, 0.4, 0.6, 1}))
	if err := c.Submit(2, cmd, &gpuproto.Fence{RingIdx: 0, ID: 41}); err != nil {
		t.Fatalf("Submit by context 2: %v", err)
	}
	sink.waitFence(t, 41)
	if err := transfer(2, gpuproto.TransferFromHost); err != nil {
		t.Fatalf("Transfer by context 2 after the attach request: %v", err)
	}
	for p := 0; p < len(view); p += 4 {
		if !bytes.Equal(view[p:p+4], clearBGRA[:]) {
			t.Fatalf("pixel %d is % x, want % x", p/4, view[p:p+4], clearBGRA[:])
		}
	}

	// The detach request does not wait for a reply, and the worker reads requests in order.
	if err := c.DetachResource(2, 1); err != nil {
		t.Fatalf("DetachResource: %v", err)
	}
	wantInvalid(transfer(2, gpuproto.TransferFromHost))
	if err := transfer(1, gpuproto.TransferFromHost); err != nil {
		t.Fatalf("Transfer by context 1 after the detach of context 2: %v", err)
	}

	if err := c.UnrefResource(1, 1); err != nil {
		t.Fatalf("UnrefResource: %v", err)
	}
	if err := c.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	sp.waitExit(pid)
}
