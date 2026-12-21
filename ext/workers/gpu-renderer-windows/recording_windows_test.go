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
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"

	"github.com/ironpark/ggfx/virgl/proto"
	"z.gfire.dev/gvx/ext/extensions/gpu/gpuproto"
)

// recordings are the Mesa streams of the decoder, relative to the directory of the module of ggfx.
var recordings = []string{
	"virgl/testdata/clear.stream",
	"virgl/testdata/triangle.stream",
	"virgl/testdata/limited/clear.stream",
	"virgl/testdata/limited/triangle.stream",
	"virgl/testdata/limited/scene.stream",
}

var (
	ggfxOnce sync.Once
	ggfxPath string
	ggfxErr  error
)

// ggfxDir returns the directory of the module of ggfx. It asks the go command, so it works for a local
// replace and for a version in the module cache. The module is outside the workspace of ext, so the
// command runs with GOWORK=off.
func ggfxDir(t testing.TB) string {
	t.Helper()
	ggfxOnce.Do(func() {
		goTool, err := exec.LookPath("go")
		if err != nil {
			goTool = filepath.Join(runtime.GOROOT(), "bin", "go")
		}
		cmd := exec.Command(goTool, "list", "-m", "-f", "{{.Dir}}", "github.com/ironpark/ggfx")
		cmd.Env = append(os.Environ(), "GOWORK=off")
		out, err := cmd.Output()
		if err != nil {
			var exit *exec.ExitError
			if errors.As(err, &exit) {
				err = fmt.Errorf("%w: %s", err, exit.Stderr)
			}
			ggfxErr = err
			return
		}
		ggfxPath = strings.TrimSpace(string(out))
	})
	if ggfxErr != nil {
		t.Fatalf("find the module of ggfx: %v", ggfxErr)
	}
	return ggfxPath
}

// vtest message IDs of the recordings.
const (
	vtestGetCaps      = proto.MsgGetCaps
	vtestResCreate    = proto.MsgResourceCreate
	vtestResUnref     = proto.MsgResourceUnref
	vtestTransferGet  = proto.MsgTransferGet
	vtestTransferPut  = proto.MsgTransferPut
	vtestSubmit       = proto.MsgSubmitCmd
	vtestBusyWait     = proto.MsgResourceBusyWait
	vtestCreateRender = proto.MsgCreateRenderer
	vtestGetCaps2     = proto.MsgGetCaps2

	vtestHeaderBytes = 8
	vtestWordBytes   = 4
)

// vtestWords returns the words of a client message after its header.
func vtestWords(t testing.TB, body []byte, n int) []uint32 {
	t.Helper()
	if len(body) < n*vtestWordBytes {
		t.Fatalf("a message of %d bytes does not hold %d words", len(body), n)
	}
	out := make([]uint32, n)
	for i := range out {
		out[i] = binary.LittleEndian.Uint32(body[vtestWordBytes*i:])
	}
	return out
}

// replayTarget is the worker that a replay talks to. One implementation sends frames over in-memory
// pipes. The other uses the client of the sandbox, with the worker as a confined child process.
type replayTarget interface {
	newContext(id uint32)
	// capsetSize returns the bytes of the capset that the worker serves.
	capsetSize(id, version uint32) int
	createResource(ctxID uint32, req gpuproto.ResCreateRequest)
	unref(ctxID, res uint32)
	// put sends the rows of a box to the host. Each row has rowBytes bytes, and the rows are stride bytes
	// apart in the backing. The data holds the rows one after the other.
	put(ctxID, res uint32, b gpuproto.Box, offset, rowBytes, stride uint64, data []byte)
	// get reads the rows of a box from the host, in the layout of put.
	get(ctxID, res uint32, b gpuproto.Box, offset, rowBytes, stride uint64) []byte
	// submit runs the commands with a fence and returns when the fence is signaled.
	submit(ctxID uint32, cmd []byte, fenceID uint64)
}

// connTarget is a replayTarget over the in-memory connection of a test.
type connTarget struct{ c *conn }

func (g connTarget) newContext(id uint32) { g.c.newContext(id) }

func (g connTarget) capsetSize(id, version uint32) int {
	reply, _ := g.c.call(gpuproto.OpGetCapset, 0, gpuproto.AppendPayload(nil, gpuproto.GetCapsetRequest{ID: id, Version: version}))
	wantStatus(g.c.t, reply, gpuproto.StatusOK)
	return len(reply.payload)
}

func (g connTarget) createResource(ctxID uint32, req gpuproto.ResCreateRequest) {
	g.c.mustCreateResource(ctxID, req)
}

func (g connTarget) unref(ctxID, res uint32) {
	wantStatus(g.c.t, g.c.unref(ctxID, res), gpuproto.StatusOK)
}

func (g connTarget) put(ctxID, res uint32, b gpuproto.Box, offset, _, _ uint64, data []byte) {
	g.c.putRows(ctxID, res, b, offset, data)
}

func (g connTarget) get(ctxID, res uint32, b gpuproto.Box, offset, _, _ uint64) []byte {
	return g.c.getRows(ctxID, res, b, offset)
}

func (g connTarget) submit(ctxID uint32, cmd []byte, fenceID uint64) {
	t := g.c.t
	t.Helper()
	reply, events := g.c.submitBytes(ctxID, cmd, &gpuproto.Fence{RingIdx: 0, ID: fenceID})
	wantStatus(t, reply, gpuproto.StatusOK)
	if len(events) != 0 {
		t.Fatalf("%d events before the reply", len(events))
	}
	event := g.c.next()
	done, err := gpuproto.DecodePayload[gpuproto.FenceDoneEvent](event.payload)
	if event.hdr.Op != gpuproto.OpFenceDone || err != nil || done.FenceID != fenceID {
		t.Fatalf("event %+v %+v, want the fence %d", event.hdr, done, fenceID)
	}
}

// replayRecording sends the client messages of a recording to the target. Each message becomes one
// request of the worker. Each TRANSFER_GET must give the pixels of the recording, with the tolerance of
// the decoder tests. The recording must make a context, a submit, and a read.
func replayRecording(t *testing.T, target replayTarget, path string) {
	t.Helper()
	msgs, err := proto.ReadStream(path)
	if err != nil {
		t.Fatal(err)
	}
	var (
		targets  = map[uint32]uint32{} // resource ID to its target
		widths   = map[uint32]uint32{}
		gets     int
		submits  int
		fenceID  uint64
		contexts bool
	)
	const ctxID = 1
	for i, m := range msgs {
		if m.Server {
			continue
		}
		if len(m.Data) < vtestHeaderBytes {
			t.Fatalf("message %d has %d bytes", i, len(m.Data))
		}
		id := binary.LittleEndian.Uint32(m.Data[4:])
		body := m.Data[vtestHeaderBytes:]
		switch id {
		case vtestCreateRender:
			target.newContext(ctxID)
			contexts = true
		case vtestGetCaps, vtestGetCaps2:
			capset, version, size := uint32(gpuproto.CapsetVirgl), uint32(1), 308
			if id == vtestGetCaps2 {
				capset, version, size = gpuproto.CapsetVirgl2, 2, 1384
			}
			if got := target.capsetSize(capset, version); got != size {
				t.Fatalf("message %d: capset %d has %d bytes, the recording has %d", i, capset, got, size)
			}
		case vtestResCreate:
			w := vtestWords(t, body, 10)
			req := gpuproto.ResCreateRequest{
				ResID: w[0], Target: w[1], Format: w[2], Bind: w[3], Width: w[4], Height: w[5],
				Depth: w[6], ArraySize: w[7], LastLevel: w[8], NrSamples: w[9], Size: uint64(w[4]),
			}
			if req.Target != proto.TargetBuffer {
				req.Size = uint64(w[4]) * uint64(w[5]) * 4
			}
			target.createResource(ctxID, req)
			targets[req.ResID], widths[req.ResID] = req.Target, req.Width
		case vtestResUnref:
			target.unref(ctxID, vtestWords(t, body, 1)[0])
		case vtestTransferPut, vtestTransferGet:
			w := vtestWords(t, body, 11)
			res, stride, x, y, bw, bh, size := w[0], w[2], w[4], w[5], w[7], w[8], w[10]
			bx := gpuproto.Box{X: x, Y: y, Z: w[6], W: bw, H: bh, D: w[9]}
			texel, offset, rowStride := uint64(4), uint64(y)*uint64(widths[res])*4+uint64(x)*4, uint64(widths[res])*4
			if targets[res] == proto.TargetBuffer {
				texel, offset, rowStride = 1, uint64(x), uint64(widths[res])
			}
			rowBytes := uint64(bw) * texel
			if id == vtestTransferPut {
				// The recording lays rows by the stride of the guest. The worker takes rows without
				// padding, so the test packs them.
				src := body[11*vtestWordBytes:]
				if stride == 0 || bh <= 1 {
					stride = uint32(rowBytes)
				}
				var packed []byte
				for row := range uint64(bh) {
					start := row * uint64(stride)
					if start+rowBytes > uint64(len(src)) {
						t.Fatalf("message %d: row %d is outside the %d bytes of the transfer (size %d)", i, row, len(src), size)
					}
					packed = append(packed, src[start:start+rowBytes]...)
				}
				target.put(ctxID, res, bx, offset, rowBytes, rowStride, packed)
				continue
			}
			got := target.get(ctxID, res, bx, offset, rowBytes, rowStride)
			want := recordedReply(t, msgs, i)
			if len(got) != len(want) {
				t.Fatalf("message %d: %d bytes came back, the recording has %d", i, len(got), len(want))
			}
			for j := range want {
				if d := int(got[j]) - int(want[j]); d < -2 || d > 2 {
					t.Errorf("message %d byte %d: got %d, want %d with a tolerance of 2", i, j, got[j], want[j])
					break
				}
			}
			gets++
		case vtestSubmit:
			fenceID++
			target.submit(ctxID, body, fenceID)
			submits++
		case vtestBusyWait:
		default:
			t.Fatalf("message %d has the vtest ID %d, which the replay does not know", i, id)
		}
	}
	if !contexts || gets == 0 || submits == 0 {
		t.Fatalf("the replay made %d contexts, %d submits, and %d reads, want some of each", btoi(contexts), submits, gets)
	}
}

// TestRecordingsReplayThroughSubmit replays each Mesa recording through the protocol of the worker over
// in-memory pipes.
func TestRecordingsReplayThroughSubmit(t *testing.T) {
	root := ggfxDir(t)
	for _, rel := range recordings {
		t.Run(rel, func(t *testing.T) {
			replayRecording(t, connTarget{ready(t)}, filepath.Join(root, filepath.FromSlash(rel)))
		})
	}
}

func btoi(b bool) int {
	if b {
		return 1
	}
	return 0
}

// recordedReply returns the bytes that the server of the recording sent for the message at index i.
func recordedReply(t testing.TB, msgs []proto.Message, i int) []byte {
	t.Helper()
	for _, m := range msgs[i+1:] {
		if m.Server {
			return m.Data
		}
		break
	}
	t.Fatalf("message %d has no recorded reply", i)
	return nil
}

// submitBytes sends SUBMIT with command bytes.
func (c *conn) submitBytes(ctxID uint32, cmd []byte, fence *gpuproto.Fence) (frame, []frame) {
	c.t.Helper()
	payload, err := gpuproto.AppendSubmit(nil, cmd, fence)
	if err != nil {
		c.t.Fatal(err)
	}
	return c.call(gpuproto.OpSubmit, ctxID, payload)
}
