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

package gpuproto

import (
	"encoding/binary"
	"errors"
	"fmt"
	"math/bits"

	"z.gfire.dev/gvx/pkg/fd"
)

// ErrRendererLost identifies a dead, hung, or protocol-breaking renderer
// process; every client error wraps it after renderer loss. The device maps
// it to EIO.
var ErrRendererLost = errors.New("gpuproto: GPU renderer lost")

// StatusError reports a request that the renderer refused with a non-zero
// status.
type StatusError struct {
	Op     Op
	Status Status
}

// Error returns "gpuproto: renderer refused <OP>: <ERRNO>".
func (e *StatusError) Error() string {
	return fmt.Sprintf("gpuproto: renderer refused %s: %s", e.Op, e.Status)
}

// Errno returns the Linux errno number of e.Status as a positive value (22
// for StatusInvalid).
func (e *StatusError) Errno() uint32 {
	return e.Status.Errno()
}

// BlobCreate is the input of BLOB_CREATE. BlobMem is BlobMemHost3D on day
// one. BlobMem and BlobFlags carry the virtio-gpu uAPI values unchanged.
type BlobCreate struct {
	CtxID, ResID       uint32
	BlobMem, BlobFlags uint32
	BlobID             uint64
	// Size is the guest-requested size in bytes.
	Size uint64
}

const knownBlobFlags = BlobFlagMappable | BlobFlagShareable | BlobFlagCrossDevice

// Validate rejects a request that the renderer would refuse: zero IDs, a
// BlobMem other than BlobMemHost3D, unknown flag bits, and a Size of 0 or
// above MaxBlobBytes. The error is a *StatusError with StatusInvalid.
func (b BlobCreate) Validate() error {
	if b.CtxID == 0 ||
		b.ResID == 0 ||
		b.BlobMem != BlobMemHost3D ||
		b.BlobFlags&^knownBlobFlags != 0 ||
		b.Size == 0 ||
		b.Size > MaxBlobBytes {
		return &StatusError{Op: OpBlobCreate, Status: StatusInvalid}
	}
	return nil
}

// Blob is the result of BLOB_CREATE or RES_CREATE. The caller owns Shm and
// must Close it. Shm is nil and HostSize is 0 when the blob is not mappable.
type Blob struct {
	// Shm is the POSIX shared-memory descriptor received with SCM_RIGHTS,
	// opened read-write, with close-on-exec set. With FeatureCopyTransfer on
	// Windows, it is the handle of a pagefile section that the client made. The
	// renderer never holds that section.
	Shm *fd.HostHandle
	// HostSize is the size that the renderer reported. It is a multiple of
	// HostBlobAlign and at least the requested size. The device verifies it
	// with fstat.
	HostSize uint64
}

// Box is the 3D region of struct drm_virtgpu_3d_box and struct virgl_box.
type Box struct {
	X, Y, Z, W, H, D uint32
}

// ResourceCreate is the input of RES_CREATE. The GL fields carry the guest
// values of struct drm_virtgpu_resource_create unchanged; vrend validates them.
type ResourceCreate struct {
	CtxID, ResID         uint32
	Target, Format, Bind uint32
	Width, Height, Depth uint32
	ArraySize, LastLevel uint32
	NrSamples, Flags     uint32
	// Size is the backing size in bytes, 1..MaxBlobBytes.
	Size uint64
}

// Validate returns a *StatusError (OpResCreate, StatusInvalid) for a zero
// CtxID or ResID, or a Size of 0 or above MaxBlobBytes.
func (r ResourceCreate) Validate() error {
	if r.CtxID == 0 || r.ResID == 0 || r.Size == 0 || r.Size > MaxBlobBytes {
		return &StatusError{Op: OpResCreate, Status: StatusInvalid}
	}
	return nil
}

// Request returns the wire payload of r.
func (r ResourceCreate) Request() ResCreateRequest {
	return ResCreateRequest{
		ResID:     r.ResID,
		Target:    r.Target,
		Format:    r.Format,
		Bind:      r.Bind,
		Width:     r.Width,
		Height:    r.Height,
		Depth:     r.Depth,
		ArraySize: r.ArraySize,
		LastLevel: r.LastLevel,
		NrSamples: r.NrSamples,
		Flags:     r.Flags,
		Size:      r.Size,
	}
}

// Transfer is the input of TRANSFER. Offset is the offset in the backing of the
// first byte of the box, as the guest gives it. Box.X, Box.Y, and Box.Z place
// the box in the resource and do not add to Offset. With FeatureCopyTransfer,
// Stride and LayerStride must be 0, so the layout of the resource applies, and
// Level must be 0. Shape.TransferRows gives the rows of the transfer.
type Transfer struct {
	CtxID, ResID        uint32
	Direction           uint32 // TransferToHost or TransferFromHost
	Level               uint32
	Stride, LayerStride uint32
	Box                 Box
	Offset              uint64
}

// Validate returns a *StatusError (OpTransfer, StatusInvalid) for a zero
// CtxID or ResID, or a Direction other than TransferToHost and
// TransferFromHost.
func (t Transfer) Validate() error {
	if t.CtxID == 0 || t.ResID == 0 || (t.Direction != TransferToHost && t.Direction != TransferFromHost) {
		return &StatusError{Op: OpTransfer, Status: StatusInvalid}
	}
	return nil
}

// Request returns the wire payload of t.
func (t Transfer) Request() TransferRequest {
	return TransferRequest{
		ResID:       t.ResID,
		Direction:   t.Direction,
		Level:       t.Level,
		Stride:      t.Stride,
		LayerStride: t.LayerStride,
		BoxX:        t.Box.X,
		BoxY:        t.Box.Y,
		BoxZ:        t.Box.Z,
		BoxW:        t.Box.W,
		BoxH:        t.Box.H,
		BoxD:        t.Box.D,
		Offset:      t.Offset,
	}
}

// BackingSize returns the size of the backing of a resource of size bytes with
// FeatureCopyTransfer: size rounded up to HostBlobAlign. It returns 0 for a
// size of 0 and when the rounding overflows. The client makes a backing of
// this size, and the renderer uses it to bound the rows of a transfer.
func BackingSize(size uint64) uint64 {
	if size == 0 {
		return 0
	}
	rounded := (size + HostBlobAlign - 1) &^ (HostBlobAlign - 1)
	if rounded < size {
		return 0
	}
	return rounded
}

// Layout is the layout of level 0 of a resource in its backing. With
// FeatureCopyTransfer, the renderer computes it from the format and ends the
// RES_CREATE reply with it, so the client needs no table of formats. A
// resource is a grid of blocks. A block is one pixel for an uncompressed format
// and BlockW by BlockH pixels for a compressed one. All five numbers are
// non-zero.
//
// The layout is the linear layout of the backing of the guest. It holds the rows
// that the guest sees when it gives a stride of 0 in a transfer. It is not the
// pitch of the texture on the host GPU. The client copies bytes by this layout.
// A renderer that reports a padded pitch of the host makes the client copy the
// wrong bytes.
type Layout struct {
	Stride      uint32 // bytes from one row of blocks to the next
	LayerStride uint32 // bytes from one layer to the next; unused for one layer
	BlockBytes  uint32 // bytes of one block
	BlockW      uint32 // pixels of a block in x
	BlockH      uint32 // pixels of a block in y
}

// layoutBytes is the encoded size of Layout: five little-endian words.
const layoutBytes = 20

// AppendResCreateLayout appends the RES_CREATE reply payload of a connection
// with FeatureCopyTransfer: the ResCreateReply, then the Layout. The reply has
// no FlagFD. Its FDType must be FDTypeShm, though no descriptor follows. Its
// HostSize must be BackingSize(Size) of the request exactly. The client loses
// a renderer that sends another FDType or HostSize.
func AppendResCreateLayout(dst []byte, reply ResCreateReply, l Layout) []byte {
	dst = AppendPayload(dst, reply)
	for _, v := range []uint32{l.Stride, l.LayerStride, l.BlockBytes, l.BlockW, l.BlockH} {
		dst = binary.LittleEndian.AppendUint32(dst, v)
	}
	return dst
}

// DecodeResCreateLayout decodes a RES_CREATE reply payload with the layout. The
// length of b must be exactly that of ResCreateReply and 20 bytes more. It does
// not validate the layout; NewShape does.
func DecodeResCreateLayout(b []byte) (ResCreateReply, Layout, error) {
	fixed := PayloadSize[ResCreateReply]()
	if len(b) != fixed+layoutBytes {
		return ResCreateReply{}, Layout{}, fmt.Errorf("%w: RES_CREATE reply with layout has length %d, want %d", ErrMalformed, len(b), fixed+layoutBytes)
	}
	reply, err := DecodePayload[ResCreateReply](b[:fixed])
	if err != nil {
		return ResCreateReply{}, Layout{}, err
	}
	word := func(i int) uint32 { return binary.LittleEndian.Uint32(b[fixed+4*i:]) }
	return reply, Layout{Stride: word(0), LayerStride: word(1), BlockBytes: word(2), BlockW: word(3), BlockH: word(4)}, nil
}

// Shape is what the client and the renderer both know about one resource with
// FeatureCopyTransfer: its extent, its layout, and the size of its backing.
// The client verifies every transfer against it, and the renderer uses the same
// rows to size the data of a transfer.
type Shape struct {
	width, height uint64 // pixels of level 0, at least 1
	layers        uint64 // depth times array size, at least 1
	layout        Layout
	backing       uint64
}

func shapeError(op Op, format string, args ...any) error {
	return fmt.Errorf("gpuproto: %s: %w", fmt.Sprintf(format, args...), &StatusError{Op: op, Status: StatusInvalid})
}

func mulFits(a, b uint64) (uint64, bool) {
	hi, lo := bits.Mul64(a, b)
	return lo, hi == 0
}

func addFits(a, b uint64) (uint64, bool) {
	sum, carry := bits.Add64(a, b, 0)
	return sum, carry == 0
}

// ceilDiv returns a / b rounded up. b must not be 0.
func ceilDiv(a, b uint64) uint64 {
	return a/b + min(a%b, 1)
}

// NewShape returns the shape of the resource that r creates, with the layout l.
// A width, a height, a depth, or an array size of 0 counts as 1. NewShape
// returns a *StatusError (OpResCreate, StatusInvalid) when the layout does not
// fit in the backing of BackingSize(r.Size) bytes. These layouts do not fit.
// One has a zero number. One has a stride below the bytes of a full row of
// blocks. One has a layer stride below the bytes of a layer, with two layers or
// more. One ends past the backing. An overflow in any sum or product has the
// same result.
func NewShape(r ResourceCreate, l Layout) (Shape, error) {
	backing := BackingSize(r.Size)
	if backing == 0 {
		return Shape{}, shapeError(OpResCreate, "resource of size %d has no backing", r.Size)
	}
	if l.Stride == 0 || l.BlockBytes == 0 || l.BlockW == 0 || l.BlockH == 0 {
		return Shape{}, shapeError(OpResCreate, "layout %+v has a zero number", l)
	}
	s := Shape{
		width:   max(uint64(r.Width), 1),
		height:  max(uint64(r.Height), 1),
		layers:  max(uint64(r.Depth), 1) * max(uint64(r.ArraySize), 1), // below 2^64
		layout:  l,
		backing: backing,
	}
	rowBytes, ok := mulFits(ceilDiv(s.width, uint64(l.BlockW)), uint64(l.BlockBytes))
	if !ok || rowBytes > uint64(l.Stride) {
		return Shape{}, shapeError(OpResCreate, "stride %d is below a row of %d blocks of %d bytes", l.Stride, ceilDiv(s.width, uint64(l.BlockW)), l.BlockBytes)
	}
	lead, ok := mulFits(ceilDiv(s.height, uint64(l.BlockH))-1, uint64(l.Stride))
	if !ok {
		return Shape{}, shapeError(OpResCreate, "rows of stride %d overflow", l.Stride)
	}
	extent, ok := addFits(lead, rowBytes) // bytes from the start of a layer to the end of its last row
	if !ok {
		return Shape{}, shapeError(OpResCreate, "a layer of stride %d overflows", l.Stride)
	}
	total := extent
	if s.layers > 1 {
		if uint64(l.LayerStride) < extent {
			return Shape{}, shapeError(OpResCreate, "layer stride %d is below a layer of %d bytes", l.LayerStride, extent)
		}
		span, ok := mulFits(s.layers-1, uint64(l.LayerStride))
		if !ok {
			return Shape{}, shapeError(OpResCreate, "layers of stride %d overflow", l.LayerStride)
		}
		if total, ok = addFits(span, extent); !ok {
			return Shape{}, shapeError(OpResCreate, "layers of stride %d overflow", l.LayerStride)
		}
	}
	if total > backing {
		return Shape{}, shapeError(OpResCreate, "layout %+v needs %d bytes, and the backing has %d", l, total, backing)
	}
	return s, nil
}

// BackingSize returns the size of the backing of the resource of s.
func (s Shape) BackingSize() uint64 {
	return s.backing
}

// Rows is the list of the rows that one transfer moves. A row is the bytes of
// the box in one row of blocks. Row i of the box is in layer i / PerLayer. It
// starts at the offset First + (i / PerLayer) * LayerStride + (i % PerLayer) *
// Stride of the backing. The data of a transfer is the rows one after the
// other, each of RowBytes bytes, so it has Total bytes. The zero value has no
// rows.
type Rows struct {
	First       uint64 // offset of the first byte of the first row
	Stride      uint64
	LayerStride uint64
	RowBytes    uint64
	PerLayer    uint64 // rows of blocks of the box in each layer
	Layers      uint64 // layers of the box
}

// Count returns the number of rows.
func (r Rows) Count() uint64 {
	return r.PerLayer * r.Layers
}

// Total returns the bytes of all rows. It is the length of the data.
func (r Rows) Total() uint64 {
	return r.Count() * r.RowBytes
}

// Offset returns the offset in the backing of row i, for i below Count.
func (r Rows) Offset(i uint64) uint64 {
	if r.PerLayer == 0 {
		return r.First
	}
	return r.First + (i/r.PerLayer)*r.LayerStride + (i%r.PerLayer)*r.Stride
}

// end returns the offset in the backing after the last byte of the rows. It
// reports false when a sum or a product overflows. There must be at least one
// row.
func (r Rows) end() (uint64, bool) {
	// Rows only move forward, so the end of the last row is the end of all rows.
	lastLayer, okLayer := mulFits(r.Layers-1, r.LayerStride)
	lastRow, okRow := mulFits(r.PerLayer-1, r.Stride)
	end, okEnd := addFits(r.First, lastLayer)
	if okEnd {
		end, okEnd = addFits(end, lastRow)
	}
	if okEnd {
		end, okEnd = addFits(end, r.RowBytes)
	}
	return end, okLayer && okRow && okEnd
}

// TransferRows returns the rows that t moves in the resource of s. The layout
// of the resource applies, so t.Stride and t.LayerStride must be 0.
//
// t.Offset is the offset in the backing of the first byte of the box, as the
// guest gives it. That byte belongs to block (X / BlockW, Y / BlockH) of layer
// Z. The box origin X, Y, and Z places the box in the resource, and it does not
// add to the offset. The box covers the blocks that hold its pixels. The rows
// are the bytes of those blocks, so no byte beside the box is part of a row. A
// box with a width, a height, or a depth of 0 has no rows.
//
// TransferRows returns a *StatusError (OpTransfer, StatusInvalid) and no rows
// in these cases. The level is above 0. The guest gives a stride. The box is
// outside the resource. The offset is at or past the end of the backing. A row
// ends past the end of the backing. The rows are more than MaxTransferBytes in
// total. An overflow in any sum or product has the same result.
func (s Shape) TransferRows(t Transfer) (Rows, error) {
	if err := s.validateTransfer(t); err != nil {
		return Rows{}, err
	}
	if t.Box.W == 0 || t.Box.H == 0 || t.Box.D == 0 {
		return Rows{}, nil
	}
	rows, err := s.boxRows(t)
	if err != nil {
		return Rows{}, err
	}
	if end, ok := rows.end(); !ok || end > s.backing {
		return Rows{}, shapeError(OpTransfer, "the rows from offset %d end past the backing of %d bytes", t.Offset, s.backing)
	}
	return rows, nil
}

// validateTransfer refuses a transfer that names a level or a stride, that
// starts past the backing, or that has its box outside the resource.
func (s Shape) validateTransfer(t Transfer) error {
	if t.Level != 0 {
		return shapeError(OpTransfer, "level %d, and only level 0 has a layout", t.Level)
	}
	if t.Stride != 0 || t.LayerStride != 0 {
		return shapeError(OpTransfer, "stride %d and layer stride %d, and the layout of the resource applies", t.Stride, t.LayerStride)
	}
	if t.Offset >= s.backing {
		return shapeError(OpTransfer, "offset %d is not below the backing of %d bytes", t.Offset, s.backing)
	}
	x, y, z := uint64(t.Box.X), uint64(t.Box.Y), uint64(t.Box.Z)
	w, h, d := uint64(t.Box.W), uint64(t.Box.H), uint64(t.Box.D)
	// Each number is below 2^32, so the sums cannot overflow.
	if x+w > s.width || y+h > s.height || z+d > s.layers {
		return shapeError(OpTransfer, "box %+v is outside the resource of %d by %d by %d", t.Box, s.width, s.height, s.layers)
	}
	return nil
}

// boxRows returns the rows of the blocks that the box of t covers. It refuses
// more than MaxTransferBytes in total. The box must be inside the resource, and
// none of its three sizes is 0. The rows can end past the backing.
func (s Shape) boxRows(t Transfer) (Rows, error) {
	x, y := uint64(t.Box.X), uint64(t.Box.Y)
	w, h, d := uint64(t.Box.W), uint64(t.Box.H), uint64(t.Box.D)
	l := s.layout
	blocksX := ceilDiv(x+w, uint64(l.BlockW)) - x/uint64(l.BlockW)
	blocksY := ceilDiv(y+h, uint64(l.BlockH)) - y/uint64(l.BlockH)
	rowBytes, ok := mulFits(blocksX, uint64(l.BlockBytes))
	if !ok {
		return Rows{}, shapeError(OpTransfer, "row of %d blocks of %d bytes overflows", blocksX, l.BlockBytes)
	}
	count, ok := mulFits(blocksY, d)
	if !ok {
		return Rows{}, shapeError(OpTransfer, "%d rows in %d layers overflow", blocksY, d)
	}
	if total, ok := mulFits(count, rowBytes); !ok || total > MaxTransferBytes {
		return Rows{}, shapeError(OpTransfer, "%d rows of %d bytes are above %d bytes", count, rowBytes, MaxTransferBytes)
	}
	return Rows{First: t.Offset, Stride: uint64(l.Stride), LayerStride: uint64(l.LayerStride), RowBytes: rowBytes, PerLayer: blocksY, Layers: d}, nil
}

// DecodeTransferData splits the payload of a TRANSFER request with
// FeatureCopyTransfer into its fixed part and its data. The data is a subslice
// of b. It is at most MaxTransferBytes long. A payload shorter than the fixed
// part, or with more data, returns an error that wraps ErrMalformed.
func DecodeTransferData(b []byte) (TransferRequest, []byte, error) {
	fixed := PayloadSize[TransferRequest]()
	if len(b) < fixed {
		return TransferRequest{}, nil, fmt.Errorf("%w: TRANSFER payload length %d below %d", ErrMalformed, len(b), fixed)
	}
	if len(b)-fixed > MaxTransferBytes {
		return TransferRequest{}, nil, fmt.Errorf("%w: TRANSFER data length %d exceeds max %d", ErrMalformed, len(b)-fixed, MaxTransferBytes)
	}
	req, err := DecodePayload[TransferRequest](b[:fixed])
	if err != nil {
		return TransferRequest{}, nil, err
	}
	return req, b[fixed:], nil
}

// HelloRequestInfo is the decoded HELLO request.
type HelloRequestInfo struct {
	Version  uint32
	Mode     Mode
	Features Features
}

// AppendHelloRequest appends a HELLO request payload for mode. The payload is
// the HelloRequest of the darwin client, followed by one little-endian word of
// features when features is not 0. A bit outside KnownFeatures returns an
// error that wraps ErrMalformed.
func AppendHelloRequest(dst []byte, mode Mode, features Features) ([]byte, error) {
	if unknown := features &^ KnownFeatures; unknown != 0 {
		return nil, fmt.Errorf("%w: HELLO request has unknown features %#x", ErrMalformed, uint32(unknown))
	}
	dst = AppendPayload(dst, HelloRequest{Version: Version, Mode: mode})
	if features != 0 {
		dst = binary.LittleEndian.AppendUint32(dst, uint32(features))
	}
	return dst, nil
}

// DecodeHelloRequest decodes a HELLO request payload. The length of b must be
// that of HelloRequest, or 4 bytes more for the features word. The result has
// only the bits of KnownFeatures. It drops the other bits, so that a client
// with a newer feature still negotiates, and the renderer grants a subset. It
// does not validate Version or Mode.
func DecodeHelloRequest(b []byte) (HelloRequestInfo, error) {
	fixed := PayloadSize[HelloRequest]()
	var features Features
	switch len(b) {
	case fixed:
	case fixed + helloFeatureBytes:
		features = Features(binary.LittleEndian.Uint32(b[fixed:])) & KnownFeatures
		b = b[:fixed]
	default:
		return HelloRequestInfo{}, fmt.Errorf("%w: HELLO request length %d, want %d or %d", ErrMalformed, len(b), fixed, fixed+helloFeatureBytes)
	}
	req, err := DecodePayload[HelloRequest](b)
	if err != nil {
		return HelloRequestInfo{}, err
	}
	return HelloRequestInfo{Version: req.Version, Mode: req.Mode, Features: features}, nil
}

// AppendHelloGrant appends a HELLO reply payload that grants the features
// granted. The payload is the one of AppendHello, followed by one little-endian
// word of features when granted is not 0. A bit outside KnownFeatures returns
// an error that wraps ErrMalformed.
func AppendHelloGrant(dst []byte, info HelloInfo, granted Features) ([]byte, error) {
	if unknown := granted &^ KnownFeatures; unknown != 0 {
		return nil, fmt.Errorf("%w: HELLO reply grants unknown features %#x", ErrMalformed, uint32(unknown))
	}
	dst, err := AppendHello(dst, info)
	if err != nil {
		return nil, err
	}
	if granted != 0 {
		dst = binary.LittleEndian.AppendUint32(dst, uint32(granted))
	}
	return dst, nil
}

// DecodeHelloGrant decodes a HELLO reply payload and the features that it
// grants. A reply of the length that DecodeHello accepts grants nothing. A reply
// with one more word grants that word. A bit outside KnownFeatures, and any
// other length, returns an error that wraps ErrMalformed. The caller verifies
// that the grant is a subset of the request.
func DecodeHelloGrant(b []byte) (HelloInfo, Features, error) {
	prefixLen := PayloadSize[HelloReply]()
	capLen := PayloadSize[CapsetInfo]()
	var granted Features
	// The capsets are a multiple of capLen, so the extra word is the only way
	// to leave a remainder of helloFeatureBytes.
	if rest := len(b) - prefixLen; rest >= helloFeatureBytes && rest%capLen == helloFeatureBytes {
		granted = Features(binary.LittleEndian.Uint32(b[len(b)-helloFeatureBytes:]))
		b = b[:len(b)-helloFeatureBytes]
	}
	if unknown := granted &^ KnownFeatures; unknown != 0 {
		return HelloInfo{}, 0, fmt.Errorf("%w: HELLO reply grants unknown features %#x", ErrMalformed, uint32(unknown))
	}
	info, err := DecodeHello(b)
	if err != nil {
		return HelloInfo{}, 0, err
	}
	return info, granted, nil
}

// Fence asks the renderer to signal FENCE_DONE after the commands of the
// same SUBMIT retire on ring RingIdx.
type Fence struct {
	RingIdx uint32
	// The device allocates ID. It is never 0 and unique in a sandbox.
	ID uint64
}

// Validate rejects ID 0 and RingIdx >= MaxRings with a *StatusError that
// has Op OpSubmit and StatusInvalid.
func (f Fence) Validate() error {
	if f.ID == 0 || f.RingIdx >= MaxRings {
		return &StatusError{Op: OpSubmit, Status: StatusInvalid}
	}
	return nil
}

// EventSink receives renderer events. A client calls it from one goroutine
// in stream order, except for the case that SetEventSink documents. An
// implementation must not block and must not call a renderer method that
// waits for a reply.
type EventSink interface {
	// FenceDone reports that the fence (ctxID, ringIdx, fenceID) retired.
	FenceDone(ctxID, ringIdx uint32, fenceID uint64)
	// ContextLost reports that ctxID can no longer run commands. It can
	// arrive more than once for one context; an implementation ignores a
	// repeat.
	ContextLost(ctxID uint32)
	// The client calls RendererLost once. Before the call, the client fails
	// every pending call with ErrRendererLost. After it, the client delivers
	// no event.
	RendererLost(err error)
}
