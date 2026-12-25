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
	"errors"
	"os"
	"runtime"
	"sync"
	"testing"

	"github.com/ironpark/ggfx/virgl/proto"
	"golang.org/x/sys/windows"
	"z.gfire.dev/gvx/ext/extensions/gpu/gpuproto"
)

func TestHandshakeGrantsTheCopyFeature(t *testing.T) {
	c := startServer(t, config{})
	reply := c.hello(gpuproto.ModeVirgl, gpuproto.FeatureCopyTransfer)
	wantStatus(t, reply, gpuproto.StatusOK)
	info, granted, err := gpuproto.DecodeHelloGrant(reply.payload)
	if err != nil {
		t.Fatalf("HELLO reply: %v", err)
	}
	if granted != gpuproto.FeatureCopyTransfer {
		t.Fatalf("granted features = %#x, want the copy feature", uint32(granted))
	}
	if info.Version != gpuproto.Version || info.Mode != gpuproto.ModeVirgl || info.Build == "" {
		t.Fatalf("HELLO info = %+v, want version %d, mode virgl, and a build string", info, gpuproto.Version)
	}
	v1, v2 := expectedCaps(t)
	want := []gpuproto.CapsetInfo{
		{ID: gpuproto.CapsetVirgl, MaxVersion: 1, MaxSize: uint32(len(v1))},
		{ID: gpuproto.CapsetVirgl2, MaxVersion: 2, MaxSize: uint32(len(v2))},
	}
	if len(info.Caps) != len(want) || info.Caps[0] != want[0] || info.Caps[1] != want[1] {
		t.Fatalf("capsets = %+v, want %+v", info.Caps, want)
	}
}

func TestGetCapsetServesTheCapsOfTheDecoder(t *testing.T) {
	c := startServer(t, config{})
	c.handshake()
	v1, v2 := expectedCaps(t)
	cases := []struct {
		id, version uint32
		want        []byte // nil means the server refuses
	}{
		{gpuproto.CapsetVirgl, 0, v1},
		{gpuproto.CapsetVirgl, 1, v1},
		{gpuproto.CapsetVirgl2, 0, v2},
		{gpuproto.CapsetVirgl2, 2, v2},
		{gpuproto.CapsetVirgl, 2, nil},
		{gpuproto.CapsetVirgl2, 3, nil},
		{gpuproto.CapsetVenus, 0, nil},
		{0, 0, nil},
	}
	for _, tc := range cases {
		reply, _ := c.call(gpuproto.OpGetCapset, 0, gpuproto.AppendPayload(nil, gpuproto.GetCapsetRequest{ID: tc.id, Version: tc.version}))
		if tc.want == nil {
			wantStatus(t, reply, gpuproto.StatusInvalid)
			continue
		}
		wantStatus(t, reply, gpuproto.StatusOK)
		if !bytes.Equal(reply.payload, tc.want) {
			t.Fatalf("capset %d version %d differs from the caps of the decoder", tc.id, tc.version)
		}
	}
}

func TestHelloRefusals(t *testing.T) {
	c := startServer(t, config{})
	// A client without the copy feature, another mode, and another version each get an error.
	wantStatus(t, c.hello(gpuproto.ModeVirgl, 0), gpuproto.StatusNotSupported)
	wantStatus(t, c.hello(gpuproto.ModeVenus, gpuproto.FeatureCopyTransfer), gpuproto.StatusNotSupported)
	bad := gpuproto.AppendPayload(nil, gpuproto.HelloRequest{Version: gpuproto.Version + 1, Mode: gpuproto.ModeVirgl})
	bad = append(bad, 1, 0, 0, 0)
	reply, _ := c.call(gpuproto.OpHello, 0, bad)
	wantStatus(t, reply, gpuproto.StatusNotSupported)
	// A refusal does not end the connection, and a good HELLO still works.
	c.handshake()
}

func TestRequestsBeforeAGoodHelloEndTheServer(t *testing.T) {
	c := startServer(t, config{})
	wantStatus(t, c.hello(gpuproto.ModeVirgl, 0), gpuproto.StatusNotSupported)
	c.send(gpuproto.OpGetCapset, 0, gpuproto.AppendPayload(nil, gpuproto.GetCapsetRequest{ID: gpuproto.CapsetVirgl}))
	c.wantServe(errProtocol)
}

func TestContexts(t *testing.T) {
	c := startServer(t, config{maxContexts: 2})
	c.handshake()
	create := func(id, capset uint32) gpuproto.Status {
		t.Helper()
		payload, err := gpuproto.AppendCtxCreate(nil, capset, "name")
		if err != nil {
			t.Fatal(err)
		}
		reply, _ := c.call(gpuproto.OpCtxCreate, id, payload)
		return reply.hdr.Status
	}
	destroy := func(id uint32) gpuproto.Status {
		t.Helper()
		reply, _ := c.call(gpuproto.OpCtxDestroy, id)
		return reply.hdr.Status
	}
	steps := []struct {
		what string
		got  gpuproto.Status
		want gpuproto.Status
	}{
		{"create 1", create(1, gpuproto.CapsetVirgl2), gpuproto.StatusOK},
		{"create 1 again", create(1, gpuproto.CapsetVirgl2), gpuproto.StatusExists},
		{"create 2 with venus", create(2, gpuproto.CapsetVenus), gpuproto.StatusInvalid},
		{"create 2 with virgl", create(2, gpuproto.CapsetVirgl), gpuproto.StatusOK},
		{"create 3 over the limit", create(3, gpuproto.CapsetVirgl2), gpuproto.StatusNoSpace},
		{"destroy 3", destroy(3), gpuproto.StatusInvalid},
		{"destroy 1", destroy(1), gpuproto.StatusOK},
		{"destroy 1 again", destroy(1), gpuproto.StatusInvalid},
		{"create 3 after a destroy", create(3, gpuproto.CapsetVirgl2), gpuproto.StatusOK},
		{"create 1 after a destroy", create(1, gpuproto.CapsetVirgl2), gpuproto.StatusNoSpace},
	}
	for _, s := range steps {
		if s.got != s.want {
			t.Fatalf("%s: status %s, want %s", s.what, s.got, s.want)
		}
	}
}

func TestRequestsOfAnUnknownContextGetAnError(t *testing.T) {
	c := ready(t)
	reply := c.createResource(7, texRequest(1, proto.FormatB8G8R8A8Unorm, 8, 8))
	wantStatus(t, reply, gpuproto.StatusInvalid)
	wantStatus(t, c.transfer(7, 1, gpuproto.TransferFromHost, box(0, 0, 1, 1), 0, nil), gpuproto.StatusInvalid)
	reply, _ = c.submit(7, nil, nil)
	wantStatus(t, reply, gpuproto.StatusInvalid)
	blob, _ := c.call(gpuproto.OpBlobCreate, 7, gpuproto.AppendPayload(nil, gpuproto.BlobCreateRequest{ResID: 1, BlobMem: gpuproto.BlobMemHost3D, Size: 4096}))
	wantStatus(t, blob, gpuproto.StatusNotSupported)
	// RES_UNREF is idempotent, as on the C renderer.
	wantStatus(t, c.unref(7, 1), gpuproto.StatusOK)
	confine, _ := c.call(gpuproto.OpTestConfine, 0)
	wantStatus(t, confine, gpuproto.StatusNotSupported)
}

func TestResourceLayoutAndRows(t *testing.T) {
	c := ready(t, 1)
	head, layout := c.mustCreateResource(1, texRequest(1, proto.FormatB8G8R8A8Unorm, 64, 64))
	if head.HostSize != 16384 || head.FDType != gpuproto.FDTypeShm || head.Reserved != 0 {
		t.Fatalf("RES_CREATE reply = %+v, want host size 16384 and fd type %d", head, gpuproto.FDTypeShm)
	}
	wantLayout := gpuproto.Layout{Stride: 256, LayerStride: 16384, BlockBytes: 4, BlockW: 1, BlockH: 1}
	if layout != wantLayout {
		t.Fatalf("layout = %+v, want %+v", layout, wantLayout)
	}

	// The whole texture goes to the host and comes back byte for byte.
	pixels := make([]byte, 64*64*4)
	for i := range pixels {
		pixels[i] = byte(i*7 + i>>8)
	}
	whole := box(0, 0, 64, 64)
	c.putRows(1, 1, whole, 0, pixels)
	if got := c.getRows(1, 1, whole, 0); !bytes.Equal(got, pixels) {
		t.Fatal("the texture that came back differs from the texture that went to the host")
	}

	// A box moves only its own rows. The rows of one box have the width of the box, and no byte beside it.
	patch := bytes.Repeat([]byte{0xa5, 0x5a, 0xc3, 0x3c}, 16*6)
	c.putRows(1, 1, box(8, 4, 16, 6), 4*256+8*4, patch)
	want := bytes.Clone(pixels)
	for row := range 6 {
		copy(want[(4+row)*256+8*4:], patch[row*64:(row+1)*64])
	}
	if got := c.getRows(1, 1, whole, 0); !bytes.Equal(got, want) {
		t.Fatal("a box changed bytes outside its rows")
	}
	if got := c.getRows(1, 1, box(8, 4, 16, 6), 4*256+8*4); !bytes.Equal(got, patch) {
		t.Fatal("the rows of the box differ from the rows that went to the host")
	}
}

func TestBufferLayoutAndRows(t *testing.T) {
	c := ready(t, 1)
	_, layout := c.mustCreateResource(1, bufRequest(1, 100))
	if want := (gpuproto.Layout{Stride: 100, LayerStride: 100, BlockBytes: 1, BlockW: 1, BlockH: 1}); layout != want {
		t.Fatalf("layout = %+v, want %+v", layout, want)
	}
	data := make([]byte, 100)
	for i := range data {
		data[i] = byte(i + 1)
	}
	c.putRows(1, 1, box(0, 0, 100, 1), 0, data)
	if got := c.getRows(1, 1, box(10, 0, 20, 1), 10); !bytes.Equal(got, data[10:30]) {
		t.Fatalf("buffer bytes 10 to 30 = %v, want %v", got, data[10:30])
	}
	c.putRows(1, 1, box(50, 0, 4, 1), 50, []byte{9, 9, 9, 9})
	got := c.getRows(1, 1, box(48, 0, 8, 1), 48)
	if want := []byte{49, 50, 9, 9, 9, 9, 55, 56}; !bytes.Equal(got, want) {
		t.Fatalf("buffer bytes 48 to 56 = %v, want %v", got, want)
	}
}

func TestResourceRefusals(t *testing.T) {
	c := ready(t, 1)
	big := texRequest(1, proto.FormatB8G8R8A8Unorm, 128, 128)
	big.Size = 100 // the layout needs 65536 bytes, and the backing has 16384
	wantStatus(t, c.createResource(1, big), gpuproto.StatusInvalid)
	// The refusal made no resource, so the same ID works now.
	c.mustCreateResource(1, texRequest(1, proto.FormatB8G8R8A8Unorm, 8, 8))
	wantStatus(t, c.createResource(1, texRequest(1, proto.FormatB8G8R8A8Unorm, 8, 8)), gpuproto.StatusExists)

	bad := []gpuproto.ResCreateRequest{
		{ResID: 0, Target: proto.TargetBuffer, Format: proto.FormatR8Unorm, Width: 4, Height: 1, Depth: 1, ArraySize: 1, Size: 4},
		{ResID: 2, Target: proto.TargetBuffer, Format: proto.FormatR8Unorm, Width: 4, Height: 1, Depth: 1, ArraySize: 1, Size: 0},
		{ResID: 2, Target: proto.TargetBuffer, Format: proto.FormatR8Unorm, Width: 4, Height: 1, Depth: 1, ArraySize: 1, Size: gpuproto.MaxBlobBytes + 1},
		{ResID: 2, Target: 99, Format: proto.FormatB8G8R8A8Unorm, Width: 4, Height: 4, Depth: 1, ArraySize: 1, Size: 64},
		{ResID: 2, Target: proto.TargetTexture2D, Format: 9999, Width: 4, Height: 4, Depth: 1, ArraySize: 1, Size: 64},
		{ResID: 2, Target: proto.TargetTexture2D, Format: proto.FormatB8G8R8A8Unorm, Width: 100000, Height: 4, Depth: 1, ArraySize: 1, Size: 64},
		{ResID: 2, Target: proto.TargetTexture2D, Format: proto.FormatB8G8R8A8Unorm, Width: 4, Height: 4, Depth: 1, ArraySize: 1, LastLevel: 3, Size: 64},
	}
	for i, req := range bad {
		if status := c.createResource(1, req).hdr.Status; status != gpuproto.StatusInvalid {
			t.Fatalf("bad request %d (%+v): status %s, want %s", i, req, status, gpuproto.StatusInvalid)
		}
	}
}

func TestTransferRefusals(t *testing.T) {
	c := ready(t, 1)
	c.mustCreateResource(1, texRequest(1, proto.FormatB8G8R8A8Unorm, 16, 16))
	c.mustCreateResource(1, texRequest(2, proto.FormatZ32Float, 16, 16))
	row := bytes.Repeat([]byte{1}, 16*4)

	// The shape of the resource refuses each request, and the context stays alive.
	cases := []struct {
		what string
		got  frame
	}{
		{"unknown resource", c.transfer(1, 9, gpuproto.TransferFromHost, box(0, 0, 1, 1), 0, nil)},
		{"box outside the resource", c.transfer(1, 1, gpuproto.TransferFromHost, box(10, 0, 8, 1), 40, nil)},
		{"offset past the backing", c.transfer(1, 1, gpuproto.TransferFromHost, box(0, 0, 1, 1), 1<<20, nil)},
		{"row past the backing", c.transfer(1, 1, gpuproto.TransferFromHost, box(0, 15, 16, 1), 16376, nil)},
		{"depth record", c.transfer(1, 2, gpuproto.TransferFromHost, box(0, 0, 4, 4), 0, nil)},
	}
	for _, tc := range cases {
		if tc.got.hdr.Status == gpuproto.StatusOK {
			t.Fatalf("%s: the server accepted the transfer", tc.what)
		}
		if len(tc.got.payload) != 0 {
			t.Fatalf("%s: the refusal has %d payload bytes", tc.what, len(tc.got.payload))
		}
	}
	// A level above 0 and a stride from the guest are refused.
	withLevel := gpuproto.Transfer{CtxID: 1, ResID: 1, Direction: gpuproto.TransferFromHost, Level: 1, Box: box(0, 0, 1, 1)}.Request()
	reply, _ := c.call(gpuproto.OpTransfer, 1, gpuproto.AppendPayload(nil, withLevel))
	wantStatus(t, reply, gpuproto.StatusInvalid)
	withStride := gpuproto.Transfer{CtxID: 1, ResID: 1, Direction: gpuproto.TransferFromHost, Stride: 64, Box: box(0, 0, 1, 2)}.Request()
	reply, _ = c.call(gpuproto.OpTransfer, 1, gpuproto.AppendPayload(nil, withStride))
	wantStatus(t, reply, gpuproto.StatusInvalid)
	badDir := gpuproto.TransferRequest{ResID: 1, Direction: 9, BoxW: 1, BoxH: 1, BoxD: 1}
	reply, _ = c.call(gpuproto.OpTransfer, 1, gpuproto.AppendPayload(nil, badDir))
	wantStatus(t, reply, gpuproto.StatusInvalid)

	// An empty box moves no byte and gives no error.
	wantStatus(t, c.transfer(1, 1, gpuproto.TransferToHost, box(0, 0, 0, 4), 0, nil), gpuproto.StatusOK)
	wantStatus(t, c.transfer(1, 1, gpuproto.TransferFromHost, box(0, 0, 4, 0), 0, nil), gpuproto.StatusOK)

	// The context still serves a good transfer.
	c.putRows(1, 1, box(0, 0, 16, 1), 0, row)
	if got := c.getRows(1, 1, box(0, 0, 16, 1), 0); !bytes.Equal(got, row) {
		t.Fatal("the row that came back differs from the row that went to the host")
	}
}

func TestUnrefRemovesTheResource(t *testing.T) {
	c := ready(t, 1)
	c.mustCreateResource(1, texRequest(1, proto.FormatB8G8R8A8Unorm, 8, 8))
	wantStatus(t, c.unref(1, 1), gpuproto.StatusOK)
	wantStatus(t, c.transfer(1, 1, gpuproto.TransferFromHost, box(0, 0, 1, 1), 0, nil), gpuproto.StatusInvalid)
	wantStatus(t, c.unref(1, 1), gpuproto.StatusOK)
	// The ID is free again, and the new resource starts with its own shape.
	c.mustCreateResource(1, bufRequest(1, 32))
	c.putRows(1, 1, box(0, 0, 32, 1), 0, bytes.Repeat([]byte{7}, 32))
}

func TestSubmitSignalsTheFenceAfterTheDecode(t *testing.T) {
	c := ready(t, 1)
	c.mustCreateResource(1, texRequest(1, proto.FormatB8G8R8A8Unorm, 64, 64))
	first := clearTo(1, 1, proto.FormatB8G8R8A8Unorm, [4]float32{0.2, 0.4, 0.6, 1})

	reply, events := c.submit(1, first, &gpuproto.Fence{RingIdx: 2, ID: 77})
	wantStatus(t, reply, gpuproto.StatusOK)
	if len(events) != 0 {
		t.Fatalf("%d events before the reply, want none", len(events))
	}
	event := c.next()
	if event.hdr.Op != gpuproto.OpFenceDone || event.hdr.Flags != gpuproto.FlagEvent || event.hdr.Seq != 0 || event.hdr.CtxID != 1 {
		t.Fatalf("event header = %+v, want FENCE_DONE for context 1", event.hdr)
	}
	done, err := gpuproto.DecodePayload[gpuproto.FenceDoneEvent](event.payload)
	if err != nil || done.RingIdx != 2 || done.FenceID != 77 {
		t.Fatalf("FENCE_DONE = %+v, %v, want ring 2 and fence 77", done, err)
	}
	// The decode is complete when the fence signals, so the texture shows the clear.
	got := c.getRows(1, 1, box(0, 0, 64, 64), 0)
	for p := 0; p < len(got); p += 4 {
		if !bytes.Equal(got[p:p+4], clearBGRA[:]) {
			t.Fatalf("pixel %d is % x after the fence, want % x", p/4, got[p:p+4], clearBGRA[:])
		}
	}

	// A submit without a fence sends no event, and a fence with no commands signals at once.
	reply, events = c.submit(1, clearTo(2, 1, proto.FormatB8G8R8A8Unorm, [4]float32{0.2, 0.4, 0.6, 1}), nil)
	wantStatus(t, reply, gpuproto.StatusOK)
	if len(events) != 0 {
		t.Fatalf("a submit without a fence sent %d events", len(events))
	}
	reply, events = c.submit(1, nil, &gpuproto.Fence{RingIdx: 0, ID: 78})
	wantStatus(t, reply, gpuproto.StatusOK)
	if len(events) != 0 {
		t.Fatalf("an empty submit sent %d events before its reply", len(events))
	}
	if event = c.next(); event.hdr.Op != gpuproto.OpFenceDone {
		t.Fatalf("event %s after an empty submit with a fence, want FENCE_DONE", event.hdr.Op)
	}
}

func TestRefusedCommandEndsOnlyItsContext(t *testing.T) {
	c := ready(t, 1, 2)
	c.mustCreateResource(1, texRequest(1, proto.FormatB8G8R8A8Unorm, 8, 8))
	c.mustCreateResource(1, texRequest(3, proto.FormatB8G8R8A8Unorm, 8, 8))
	c.mustCreateResource(2, texRequest(2, proto.FormatB8G8R8A8Unorm, 8, 8))

	// Command 99 does not exist, so the decoder refuses it.
	reply, events := c.submit(1, cmdWords(99, 0), &gpuproto.Fence{RingIdx: 0, ID: 5})
	wantStatus(t, reply, gpuproto.StatusIO)
	if len(events) != 1 || events[0].hdr.Op != gpuproto.OpCtxLost || events[0].hdr.CtxID != 1 || events[0].hdr.Flags != gpuproto.FlagEvent {
		t.Fatalf("events before the reply = %+v, want one CTX_LOST of context 1", events)
	}
	lost, err := gpuproto.DecodePayload[gpuproto.CtxLostEvent](events[0].payload)
	if err != nil || lost.Reason != gpuproto.CtxLostSubmitFailed {
		t.Fatalf("CTX_LOST = %+v, %v, want the reason %d", lost, err, gpuproto.CtxLostSubmitFailed)
	}

	// The lost context refuses new work and signals no fence.
	reply, events = c.submit(1, nil, &gpuproto.Fence{RingIdx: 0, ID: 6})
	wantStatus(t, reply, gpuproto.StatusIO)
	if len(events) != 0 {
		t.Fatalf("a lost context sent %d events", len(events))
	}
	wantStatus(t, c.createResource(1, bufRequest(3, 16)), gpuproto.StatusIO)
	wantStatus(t, c.transfer(1, 1, gpuproto.TransferFromHost, box(0, 0, 1, 1), 0, nil), gpuproto.StatusIO)

	// The other context continues.
	reply, events = c.submit(2, clearTo(1, 2, proto.FormatB8G8R8A8Unorm, [4]float32{0.2, 0.4, 0.6, 1}), &gpuproto.Fence{RingIdx: 1, ID: 7})
	wantStatus(t, reply, gpuproto.StatusOK)
	if len(events) != 0 {
		t.Fatalf("context 2 sent %d events before its reply", len(events))
	}
	if event := c.next(); event.hdr.Op != gpuproto.OpFenceDone || event.hdr.CtxID != 2 {
		t.Fatalf("event %+v, want FENCE_DONE of context 2", event.hdr)
	}
	if got := c.getRows(2, 2, box(0, 0, 1, 1), 0); !bytes.Equal(got, clearBGRA[:]) {
		t.Fatalf("pixel of context 2 = % x, want % x", got, clearBGRA[:])
	}

	// A resource of the lost context can still be removed. The other resource goes with the context. After
	// the destroy, the ID of the context and the IDs of its resources are free.
	wantStatus(t, c.unref(1, 1), gpuproto.StatusOK)
	reply, _ = c.call(gpuproto.OpCtxDestroy, 1)
	wantStatus(t, reply, gpuproto.StatusOK)
	c.newContext(1)
	c.mustCreateResource(1, texRequest(1, proto.FormatB8G8R8A8Unorm, 8, 8))
	c.mustCreateResource(1, texRequest(3, proto.FormatB8G8R8A8Unorm, 8, 8))
}

func TestDestroyRemovesTheResourcesOfTheContext(t *testing.T) {
	c := ready(t, 1)
	c.mustCreateResource(1, texRequest(1, proto.FormatB8G8R8A8Unorm, 8, 8))
	c.putRows(1, 1, box(0, 0, 8, 8), 0, bytes.Repeat([]byte{9}, 8*8*4))
	reply, _ := c.call(gpuproto.OpCtxDestroy, 1)
	wantStatus(t, reply, gpuproto.StatusOK)

	// The new context is empty. It can use the ID of the old resource, with another shape.
	c.newContext(1)
	wantStatus(t, c.transfer(1, 1, gpuproto.TransferFromHost, box(0, 0, 1, 1), 0, nil), gpuproto.StatusInvalid)
	c.mustCreateResource(1, bufRequest(1, 16))
	c.putRows(1, 1, box(0, 0, 16, 1), 0, bytes.Repeat([]byte{3}, 16))
}

func TestTwoContextsKeepTheirResources(t *testing.T) {
	c := ready(t, 1, 2)
	c.mustCreateResource(1, texRequest(1, proto.FormatB8G8R8A8Unorm, 8, 8))
	c.mustCreateResource(2, texRequest(2, proto.FormatR8G8B8A8Unorm, 8, 8))

	// Each context draws on its own resource, with the same object handle 1 in each.
	reply, _ := c.submit(1, clearTo(1, 1, proto.FormatB8G8R8A8Unorm, [4]float32{0.2, 0.4, 0.6, 1}), nil)
	wantStatus(t, reply, gpuproto.StatusOK)
	reply, _ = c.submit(2, clearTo(1, 2, proto.FormatR8G8B8A8Unorm, [4]float32{1, 0, 0, 1}), nil)
	wantStatus(t, reply, gpuproto.StatusOK)
	if got := c.getRows(1, 1, box(3, 3, 1, 1), 3*32+12); !bytes.Equal(got, clearBGRA[:]) {
		t.Fatalf("pixel of context 1 = % x, want % x", got, clearBGRA[:])
	}
	if got := c.getRows(2, 2, box(3, 3, 1, 1), 3*32+12); !bytes.Equal(got, []byte{255, 0, 0, 255}) {
		t.Fatalf("pixel of context 2 = % x, want ff 00 00 ff", got)
	}

	// Context 2 cannot reach the resource of context 1 in a transfer.
	wantStatus(t, c.transfer(2, 1, gpuproto.TransferFromHost, box(0, 0, 1, 1), 0, nil), gpuproto.StatusInvalid)
	wantStatus(t, c.transfer(2, 1, gpuproto.TransferToHost, box(0, 0, 1, 1), 0, []byte{1, 2, 3, 4}), gpuproto.StatusInvalid)
	// It cannot reach it in a command either. The command ends context 2 and leaves context 1 alone.
	reply, events := c.submit(2, clearTo(5, 1, proto.FormatB8G8R8A8Unorm, [4]float32{0, 1, 0, 1}), nil)
	wantStatus(t, reply, gpuproto.StatusIO)
	if len(events) != 1 || events[0].hdr.Op != gpuproto.OpCtxLost || events[0].hdr.CtxID != 2 {
		t.Fatalf("events = %+v, want one CTX_LOST of context 2", events)
	}
	if got := c.getRows(1, 1, box(3, 3, 1, 1), 3*32+12); !bytes.Equal(got, clearBGRA[:]) {
		t.Fatalf("pixel of context 1 after the refusal = % x, want % x", got, clearBGRA[:])
	}
	reply, events = c.submit(1, clearTo(2, 1, proto.FormatB8G8R8A8Unorm, [4]float32{0, 0, 0, 1}), nil)
	wantStatus(t, reply, gpuproto.StatusOK)
	if len(events) != 0 {
		t.Fatalf("context 1 sent %d events", len(events))
	}
}

func TestEndOfFileBetweenFramesEndsTheServerCleanly(t *testing.T) {
	c := ready(t, 1)
	_ = c.req.Close()
	if err := c.result(); err != nil {
		t.Fatalf("serve ended with %v, want nil", err)
	}
	if code := exitCode(nil); code != gpuproto.ExitOK {
		t.Fatalf("exit code of a clean end = %d, want %d", code, gpuproto.ExitOK)
	}
}

func TestBadInputEndsTheServer(t *testing.T) {
	header := func(h gpuproto.Header) []byte {
		h.Magic = gpuproto.Magic
		return gpuproto.AppendHeader(nil, h)
	}
	cases := []struct {
		name  string
		hello bool // run the handshake first
		bytes func() []byte
	}{
		{"request before HELLO", false, func() []byte {
			return header(gpuproto.Header{Op: gpuproto.OpGetCapset, Seq: 1, PayloadLen: 8})
		}},
		{"bad magic", true, func() []byte {
			b := header(gpuproto.Header{Op: gpuproto.OpCtxDestroy, Seq: 9, CtxID: 1})
			b[0] ^= 0xff
			return b
		}},
		{"unknown op", true, func() []byte { return header(gpuproto.Header{Op: 99, Seq: 9, CtxID: 1}) }},
		{"a reply as a request", true, func() []byte {
			return header(gpuproto.Header{Op: gpuproto.OpCtxDestroy, Seq: 9, CtxID: 1, Flags: gpuproto.FlagReply})
		}},
		{"seq 0", true, func() []byte { return header(gpuproto.Header{Op: gpuproto.OpCtxDestroy, CtxID: 1}) }},
		{"context ID 0 for a context request", true, func() []byte {
			return header(gpuproto.Header{Op: gpuproto.OpCtxDestroy, Seq: 9})
		}},
		{"context ID for HELLO", false, func() []byte {
			return header(gpuproto.Header{Op: gpuproto.OpHello, Seq: 9, CtxID: 1})
		}},
		{"payload above the maximum", true, func() []byte {
			return header(gpuproto.Header{Op: gpuproto.OpGetCapset, Seq: 9, PayloadLen: 9})
		}},
		{"short GET_CAPSET", true, func() []byte {
			return append(header(gpuproto.Header{Op: gpuproto.OpGetCapset, Seq: 9, PayloadLen: 4}), 1, 0, 0, 0)
		}},
		{"short HELLO", false, func() []byte {
			return append(header(gpuproto.Header{Op: gpuproto.OpHello, Seq: 9, PayloadLen: 3}), 1, 0, 0)
		}},
		{"duplicate HELLO", true, func() []byte {
			p, _ := gpuproto.AppendHelloRequest(nil, gpuproto.ModeVirgl, gpuproto.FeatureCopyTransfer)
			return append(header(gpuproto.Header{Op: gpuproto.OpHello, Seq: 9, PayloadLen: uint32(len(p))}), p...)
		}},
		{"CTX_CREATE with a wrong name length", true, func() []byte {
			p := gpuproto.AppendPayload(nil, gpuproto.CtxCreateRequest{CapsetID: 2, NameLen: 5})
			return append(header(gpuproto.Header{Op: gpuproto.OpCtxCreate, Seq: 9, CtxID: 3, PayloadLen: uint32(len(p))}), p...)
		}},
		{"short RES_CREATE", true, func() []byte {
			return append(header(gpuproto.Header{Op: gpuproto.OpResCreate, Seq: 9, CtxID: 1, PayloadLen: 4}), 1, 0, 0, 0)
		}},
		{"short RES_UNREF", true, func() []byte {
			return append(header(gpuproto.Header{Op: gpuproto.OpResUnref, Seq: 9, CtxID: 1, PayloadLen: 4}), 1, 0, 0, 0)
		}},
		{"BLOB_CREATE of a wrong size", true, func() []byte {
			return append(header(gpuproto.Header{Op: gpuproto.OpBlobCreate, Seq: 9, CtxID: 1, PayloadLen: 4}), 1, 0, 0, 0)
		}},
		{"SUBMIT with a command length that the payload does not hold", true, func() []byte {
			p := gpuproto.AppendPayload(nil, gpuproto.SubmitRequest{CmdLen: 8})
			p = append(p, 1, 0, 0, 0)
			return append(header(gpuproto.Header{Op: gpuproto.OpSubmit, Seq: 9, CtxID: 1, PayloadLen: uint32(len(p))}), p...)
		}},
		{"SUBMIT with a command length that is not a word multiple", true, func() []byte {
			p := gpuproto.AppendPayload(nil, gpuproto.SubmitRequest{CmdLen: 3})
			p = append(p, 1, 0, 0)
			return append(header(gpuproto.Header{Op: gpuproto.OpSubmit, Seq: 9, CtxID: 1, PayloadLen: uint32(len(p))}), p...)
		}},
		{"SUBMIT with an unknown flag", true, func() []byte {
			p := gpuproto.AppendPayload(nil, gpuproto.SubmitRequest{Flags: 2})
			return append(header(gpuproto.Header{Op: gpuproto.OpSubmit, Seq: 9, CtxID: 1, PayloadLen: uint32(len(p))}), p...)
		}},
		{"SUBMIT with a fence on a ring above the limit", true, func() []byte {
			p := gpuproto.AppendPayload(nil, gpuproto.SubmitRequest{Flags: gpuproto.SubmitFlagFence, RingIdx: gpuproto.MaxRings, FenceID: 1})
			return append(header(gpuproto.Header{Op: gpuproto.OpSubmit, Seq: 9, CtxID: 1, PayloadLen: uint32(len(p))}), p...)
		}},
		{"SUBMIT with fence ID 0", true, func() []byte {
			p := gpuproto.AppendPayload(nil, gpuproto.SubmitRequest{Flags: gpuproto.SubmitFlagFence})
			return append(header(gpuproto.Header{Op: gpuproto.OpSubmit, Seq: 9, CtxID: 1, PayloadLen: uint32(len(p))}), p...)
		}},
		{"TRANSFER shorter than its fixed part", true, func() []byte {
			return append(header(gpuproto.Header{Op: gpuproto.OpTransfer, Seq: 9, CtxID: 1, PayloadLen: 4}), 1, 0, 0, 0)
		}},
		{"TRANSFER to the host with too few bytes", true, func() []byte {
			p := gpuproto.AppendPayload(nil, gpuproto.Transfer{CtxID: 1, ResID: 1, Direction: gpuproto.TransferToHost, Box: box(0, 0, 4, 1)}.Request())
			p = append(p, make([]byte, 15)...) // the box has 16 bytes
			return append(header(gpuproto.Header{Op: gpuproto.OpTransfer, Seq: 9, CtxID: 1, PayloadLen: uint32(len(p))}), p...)
		}},
		{"TRANSFER from the host with data", true, func() []byte {
			p := gpuproto.AppendPayload(nil, gpuproto.Transfer{CtxID: 1, ResID: 1, Direction: gpuproto.TransferFromHost, Box: box(0, 0, 4, 1)}.Request())
			p = append(p, make([]byte, 16)...)
			return append(header(gpuproto.Header{Op: gpuproto.OpTransfer, Seq: 9, CtxID: 1, PayloadLen: uint32(len(p))}), p...)
		}},
		{"TRANSFER of an empty box with data", true, func() []byte {
			p := gpuproto.AppendPayload(nil, gpuproto.Transfer{CtxID: 1, ResID: 1, Direction: gpuproto.TransferToHost, Box: box(0, 0, 0, 1)}.Request())
			p = append(p, 1)
			return append(header(gpuproto.Header{Op: gpuproto.OpTransfer, Seq: 9, CtxID: 1, PayloadLen: uint32(len(p))}), p...)
		}},
		{"TEST_CONFINE with a payload", true, func() []byte {
			return append(header(gpuproto.Header{Op: gpuproto.OpTestConfine, Seq: 9, PayloadLen: 1}), 1)
		}},
		{"header cut short", true, func() []byte { return header(gpuproto.Header{Op: gpuproto.OpCtxDestroy, Seq: 9, CtxID: 1})[:10] }},
		{"payload cut short", true, func() []byte {
			b := header(gpuproto.Header{Op: gpuproto.OpGetCapset, Seq: 9, PayloadLen: 8})
			return append(b, 1, 0, 0, 0)
		}},
		{"large payload cut short", true, func() []byte {
			// The header names 3 MiB, and 2 MiB follow. The worker reads in chunks of 1 MiB.
			b := header(gpuproto.Header{Op: gpuproto.OpSubmit, Seq: 9, CtxID: 1, PayloadLen: 3 << 20})
			return append(b, make([]byte, 2<<20)...)
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := startServer(t, config{})
			if tc.hello {
				c.handshake()
				c.newContext(1)
				c.mustCreateResource(1, texRequest(1, proto.FormatB8G8R8A8Unorm, 8, 8))
			}
			c.write(tc.bytes())
			_ = c.req.Close() // the frames that are cut short end with the end of file
			c.wantServe(errProtocol)
			if code := exitCode(c.result()); code != gpuproto.ExitProtocol {
				t.Fatalf("exit code = %d, want %d", code, gpuproto.ExitProtocol)
			}
		})
	}
}

func TestExitCodes(t *testing.T) {
	cases := []struct {
		err  error
		want int
	}{
		{nil, gpuproto.ExitOK},
		{errProtocol, gpuproto.ExitProtocol},
		{errors.Join(errProtocol, errors.New("detail")), gpuproto.ExitProtocol},
		{errInit, gpuproto.ExitInit},
		{errPeerGone, gpuproto.ExitOK},
		{errDeviceLost, gpuproto.ExitDeviceLost},
		{errors.Join(errDeviceLost, errors.New("the device is removed")), gpuproto.ExitDeviceLost},
		// A panic while the decoders close after a loss stays a protocol fault.
		{errors.Join(errDeviceLost, errDecoderPanic), gpuproto.ExitProtocol},
	}
	for _, tc := range cases {
		if got := exitCode(tc.err); got != tc.want {
			t.Errorf("exitCode(%v) = %d, want %d", tc.err, got, tc.want)
		}
	}
}

func TestServeReportsAnInitFailure(t *testing.T) {
	cfg := config{open: failingOpen}
	c := startServer(t, cfg)
	c.wantServe(errInit)
	if code := exitCode(c.result()); code != gpuproto.ExitInit {
		t.Fatalf("exit code = %d, want %d", code, gpuproto.ExitInit)
	}
}

// TestServeStaysOnOneThread verifies that the goroutine of serve keeps its OS thread. The Direct3D 11
// device needs one thread. Each round trip parks the goroutine, and busy goroutines make the scheduler
// move an unlocked goroutine to another thread.
func TestServeStaysOnOneThread(t *testing.T) {
	var (
		mu  sync.Mutex
		ids []uint32
	)
	note := func() {
		mu.Lock()
		defer mu.Unlock()
		ids = append(ids, windows.GetCurrentThreadId())
	}
	cfg := config{
		open: func(n int) (decoder, string, error) {
			note()
			return openWARP(n)
		},
		logf: func(string, ...any) { note() },
	}
	stop := make(chan struct{})
	var busy sync.WaitGroup
	for range 4 {
		busy.Add(1)
		go func() {
			defer busy.Done()
			for {
				select {
				case <-stop:
					return
				default:
					runtime.Gosched()
				}
			}
		}()
	}
	defer func() {
		close(stop)
		busy.Wait()
	}()

	c := startServer(t, cfg)
	for range 300 {
		// Each refusal logs one line on the goroutine of serve.
		wantStatus(t, c.hello(gpuproto.ModeVirgl, 0), gpuproto.StatusNotSupported)
	}
	_ = c.req.Close()
	if err := c.result(); err != nil {
		t.Fatalf("serve: %v", err)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(ids) < 300 {
		t.Fatalf("serve called the hooks %d times, want at least 300", len(ids))
	}
	for i, id := range ids {
		if id != ids[0] {
			t.Fatalf("call %d ran on thread %d, but the device opened on thread %d", i, id, ids[0])
		}
	}
}

func TestResUnrefOfAnotherContextChangesNothing(t *testing.T) {
	c := ready(t, 1, 2)
	c.mustCreateResource(1, texRequest(1, proto.FormatB8G8R8A8Unorm, 8, 8))
	c.putRows(1, 1, box(0, 0, 8, 8), 0, bytes.Repeat([]byte{7}, 8*8*4))

	// Only the context that made a resource removes it. The request of another context gets OK and does nothing.
	wantStatus(t, c.unref(2, 1), gpuproto.StatusOK)
	if got := c.getRows(1, 1, box(0, 0, 8, 8), 0); !bytes.Equal(got, bytes.Repeat([]byte{7}, 8*8*4)) {
		t.Fatal("the resource changed after a RES_UNREF of another context")
	}
	wantStatus(t, c.createResource(2, texRequest(1, proto.FormatB8G8R8A8Unorm, 8, 8)), gpuproto.StatusExists)
	wantStatus(t, c.unref(1, 1), gpuproto.StatusOK)
	wantStatus(t, c.transfer(1, 1, gpuproto.TransferFromHost, box(0, 0, 1, 1), 0, nil), gpuproto.StatusInvalid)
}

func TestReadPayloadAllocatesTheLengthOnce(t *testing.T) {
	const n = 8 << 20
	data := make([]byte, n)
	r := bytes.NewReader(data)
	var got []byte
	allocs := testing.AllocsPerRun(3, func() {
		r.Reset(data)
		var err error
		if got, err = readPayload(r, n); err != nil {
			t.Fatal(err)
		}
	})
	if allocs != 1 || len(got) != n || cap(got) != n {
		t.Fatalf("readPayload made %v allocations and a buffer of %d bytes with capacity %d, want 1 allocation of exactly %d bytes", allocs, len(got), cap(got), n)
	}
}

// failingWriter is a reply pipe whose writes fail.
type failingWriter struct{ err error }

func (w failingWriter) Write([]byte) (int, error) { return 0, w.err }

func TestWriteErrorsGiveTheExitCodeOfTheirCause(t *testing.T) {
	hello, err := gpuproto.AppendHelloRequest(nil, gpuproto.ModeVirgl, gpuproto.FeatureCopyTransfer)
	if err != nil {
		t.Fatal(err)
	}
	request := gpuproto.AppendHeader(nil, gpuproto.Header{Magic: gpuproto.Magic, Op: gpuproto.OpHello, Seq: 1, PayloadLen: uint32(len(hello))})
	request = append(request, hello...)
	cases := []struct {
		name string
		err  error
		want int
	}{
		{"broken pipe", &os.PathError{Op: "write", Path: "replies", Err: windows.ERROR_BROKEN_PIPE}, gpuproto.ExitOK},
		{"no data", &os.PathError{Op: "write", Path: "replies", Err: windows.ERROR_NO_DATA}, gpuproto.ExitOK},
		{"access denied", &os.PathError{Op: "write", Path: "replies", Err: windows.ERROR_ACCESS_DENIED}, gpuproto.ExitProtocol},
		{"other error", errors.New("the disk is full"), gpuproto.ExitProtocol},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := serve(bytes.NewReader(request), failingWriter{tc.err}, config{open: openWARP})
			if err == nil || !errors.Is(err, tc.err) {
				t.Fatalf("serve = %v, want an error that wraps the write error %v", err, tc.err)
			}
			if got := exitCode(err); got != tc.want {
				t.Fatalf("exit code = %d, want %d", got, tc.want)
			}
		})
	}
}
