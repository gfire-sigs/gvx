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

	"github.com/ironpark/ggfx/virgl"
	"github.com/ironpark/ggfx/virgl/proto"
	"github.com/ironpark/ggfx/virgl/vtest"
	"z.gfire.dev/gvx/ext/extensions/gpu/gpuproto"
)

// pixelTolerance returns the largest difference of each byte of the texel at (x, y) of a resource
// between a TRANSFER_GET reply and the recording.
type pixelTolerance func(x, y uint32) int

// uniformTolerance gives each texel the tolerance tol.
func uniformTolerance(tol int) pixelTolerance { return func(_, _ uint32) int { return tol } }

// textureSceneTolerance is the rule of TestTextureStream of the decoder. The texture scene has cells of
// 16 x 16 pixels. A texel of the four linear cells may differ by 2, and every other texel must be equal.
func textureSceneTolerance(x, y uint32) int {
	switch [2]uint32{x / 16, y / 16} {
	case [2]uint32{1, 0}, [2]uint32{3, 1}, [2]uint32{2, 2}, [2]uint32{0, 3}:
		return 2
	}
	return 0
}

// arithTolerance is the rule of TestArithStream of the decoder. Row 2 of the 16 x 16 cells holds POW,
// EX2, and DIV, and a texel there may differ by 2. Every other texel must be equal.
func arithTolerance(_, y uint32) int {
	if y/16 == 2 {
		return 2
	}
	return 0
}

// linesTolerance is the rule of TestLinesStream of the decoder. One line in row 6 changes its color from
// red to blue, and a byte of its texels may differ by 1. Every other texel must be equal.
func linesTolerance(x, y uint32) int {
	if y == 6 && x >= 50 {
		return 1
	}
	return 0
}

// recording is a Mesa stream of the decoder with the pixel rule of the decoder test that replays it.
type recording struct {
	path string // relative to the directory of the module of ggfx
	tol  pixelTolerance
}

// limitedTriangle is the triangle of the capsets of the decoder. TestDrawStream allows 2.
var limitedTriangle = recording{"virgl/testdata/limited/triangle.stream", uniformTolerance(2)}

// recordings are the Mesa streams of the decoder. The comment of each entry names its decoder test.
var recordings = []recording{
	{"virgl/testdata/clear.stream", uniformTolerance(2)},         // TestDrawFirstRecordings
	{"virgl/testdata/triangle.stream", uniformTolerance(2)},      // TestDrawFirstRecordings
	{"virgl/testdata/limited/clear.stream", uniformTolerance(1)}, // TestClearStream
	limitedTriangle, // TestDrawStream
	{"virgl/testdata/limited/scene.stream", uniformTolerance(2)},      // TestDrawScene
	{"virgl/testdata/limited/texture.stream", textureSceneTolerance},  // TestTextureStream
	{"virgl/testdata/limited/arith.stream", arithTolerance},           // TestArithStream
	{"virgl/testdata/limited/integer.stream", uniformTolerance(0)},    // TestIntegerStream
	{"virgl/testdata/limited/kill.stream", uniformTolerance(0)},       // TestKillStream
	{"virgl/testdata/limited/branch.stream", uniformTolerance(0)},     // TestBranchStream
	{"virgl/testdata/limited/loop.stream", uniformTolerance(0)},       // TestLoopStream
	{"virgl/testdata/limited/deriv.stream", uniformTolerance(0)},      // TestDerivStream
	{"virgl/testdata/limited/stencil.stream", uniformTolerance(0)},    // TestDepthStencilStreams
	{"virgl/testdata/limited/depth.stream", uniformTolerance(0)},      // TestDepthStencilStreams
	{"virgl/testdata/limited/dsclear.stream", uniformTolerance(0)},    // TestDepthStencilStreams
	{"virgl/testdata/limited/dsafields.stream", uniformTolerance(0)},  // TestDepthStencilStreams
	{"virgl/testdata/limited/stencilref.stream", uniformTolerance(0)}, // TestDepthStencilStreams
	{"virgl/testdata/limited/depthtex.stream", uniformTolerance(0)},   // TestDepthStencilStreams
	{"virgl/testdata/limited/offset.stream", uniformTolerance(0)},     // TestDepthStencilStreams
	{"virgl/testdata/limited/copysub.stream", uniformTolerance(0)},    // TestBlitStreams
	{"virgl/testdata/limited/copyimg.stream", uniformTolerance(0)},    // TestBlitStreams
	{"virgl/testdata/limited/copyrgb.stream", uniformTolerance(0)},    // TestBlitStreams
	{"virgl/testdata/limited/copypb.stream", uniformTolerance(0)},     // TestBlitStreams
	{"virgl/testdata/limited/constattr.stream", uniformTolerance(0)},  // TestConstattrStream
	{"virgl/testdata/limited/ushort2.stream", uniformTolerance(0)},    // TestUshort2Stream
	{"virgl/testdata/limited/instanced.stream", uniformTolerance(0)},  // TestInstancedStream
	{"virgl/testdata/limited/lines.stream", linesTolerance},           // TestLinesStream
}

// xFormat reports whether a resource of the virgl format f has an X byte. The decoder reads that byte as
// 255, and virgl_test_server returns the stored byte, so a replay does not compare it with the recording.
func xFormat(f uint32) bool {
	return f == proto.FormatB8G8R8X8Unorm || f == proto.FormatR8G8B8X8Unorm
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
// the decoder test of the recording. The X byte of a resource of an X format must be 255, and the replay
// does not compare it with the recording. The recording must make a context, a submit, and a read. The
// size, the rows, and the texel bytes of each resource come from virgl.LayoutOf, as in the worker.
func replayRecording(t *testing.T, target replayTarget, r recording) {
	t.Helper()
	msgs, err := proto.ReadStream(filepath.Join(ggfxDir(t), filepath.FromSlash(r.path)))
	if err != nil {
		t.Fatal(err)
	}
	var (
		layouts  = map[uint32]virgl.FormatLayout{} // resource ID to the layout of level 0
		xbytes   = map[uint32]bool{}               // resource IDs of the X formats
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
				Depth: w[6], ArraySize: w[7], LastLevel: w[8], NrSamples: w[9],
			}
			lay, err := virgl.LayoutOf(vtest.ResourceArgs{
				Handle: req.ResID, Target: req.Target, Format: req.Format, Bind: req.Bind,
				Width: req.Width, Height: req.Height, Depth: req.Depth,
				ArraySize: req.ArraySize, LastLevel: req.LastLevel, Samples: req.NrSamples,
			})
			if err != nil {
				t.Fatalf("message %d: layout of resource %d: %v", i, req.ResID, err)
			}
			req.Size = uint64(lay.LayerStride)
			target.createResource(ctxID, req)
			layouts[req.ResID] = lay
			xbytes[req.ResID] = xFormat(req.Format)
		case vtestResUnref:
			target.unref(ctxID, vtestWords(t, body, 1)[0])
		case vtestTransferPut, vtestTransferGet:
			w := vtestWords(t, body, 11)
			res, stride, x, y, bw, bh, size := w[0], w[2], w[4], w[5], w[7], w[8], w[10]
			bx := gpuproto.Box{X: x, Y: y, Z: w[6], W: bw, H: bh, D: w[9]}
			lay, ok := layouts[res]
			if !ok {
				t.Fatalf("message %d: transfer of resource %d, which the recording did not create", i, res)
			}
			texel, rowStride := uint64(lay.BlockBytes), uint64(lay.Stride)
			offset := uint64(y)*rowStride + uint64(x)*texel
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
			for j := range uint64(len(want)) {
				tx, ty := x+uint32(j%rowBytes/texel), y+uint32(j/rowBytes)
				if xbytes[res] && j%texel == 3 {
					if got[j] != 255 {
						t.Errorf("message %d byte %d of texel (%d, %d): got the X byte %d, want 255", i, j, tx, ty, got[j])
						break
					}
					continue
				}
				tol := r.tol(tx, ty)
				if d := int(got[j]) - int(want[j]); d < -tol || d > tol {
					t.Errorf("message %d byte %d of texel (%d, %d): got %d, want %d with a tolerance of %d",
						i, j, tx, ty, got[j], want[j], tol)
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
// in-memory pipes. Each worker has its own compiler client, and each compile of the device goes to the
// compiler process.
func TestRecordingsReplayThroughSubmit(t *testing.T) {
	var requests int
	for _, r := range recordings {
		t.Run(r.path, func(t *testing.T) {
			cl, _ := newTestCompiler(t, "worker", nil)
			c := startServer(t, config{open: func(n int) (decoder, string, error) { return openDevice(true, n, cl.compile) }})
			c.handshake()
			replayRecording(t, connTarget{c}, r)
			_, n := cl.compilerCounts()
			requests += n
		})
	}
	if requests == 0 {
		t.Fatal("no compile of the replays went to the compiler process")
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
