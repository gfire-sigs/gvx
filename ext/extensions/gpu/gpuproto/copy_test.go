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

package gpuproto_test

import (
	"bytes"
	"errors"
	"testing"

	"z.gfire.dev/gvx/ext/extensions/gpu/gpuproto"
)

func wantInvalid(t *testing.T, err error, op gpuproto.Op) {
	t.Helper()
	var se *gpuproto.StatusError
	if !errors.As(err, &se) || se.Op != op || se.Status != gpuproto.StatusInvalid {
		t.Fatalf("error = %v, want *StatusError (%s, EINVAL)", err, op)
	}
}

func TestHelloRequestCarriesFeaturesInATrailingWord(t *testing.T) {
	plain, err := gpuproto.AppendHelloRequest(nil, gpuproto.ModeVirgl, 0)
	if err != nil {
		t.Fatalf("AppendHelloRequest(no features): %v", err)
	}
	// A request without a feature is the request of the darwin client.
	wantPlain := gpuproto.AppendPayload(nil, gpuproto.HelloRequest{Version: gpuproto.Version, Mode: gpuproto.ModeVirgl})
	if !bytes.Equal(plain, wantPlain) {
		t.Fatalf("request without features = % x, want % x", plain, wantPlain)
	}
	got, err := gpuproto.DecodeHelloRequest(plain)
	if err != nil {
		t.Fatalf("DecodeHelloRequest(plain): %v", err)
	}
	if got.Version != gpuproto.Version || got.Mode != gpuproto.ModeVirgl || got.Features != 0 {
		t.Fatalf("DecodeHelloRequest(plain) = %+v", got)
	}

	asked, err := gpuproto.AppendHelloRequest(nil, gpuproto.ModeVirgl, gpuproto.FeatureCopyTransfer)
	if err != nil {
		t.Fatalf("AppendHelloRequest(copy): %v", err)
	}
	if len(asked) != len(plain)+4 || !bytes.Equal(asked[:len(plain)], plain) {
		t.Fatalf("request with the feature = % x, want the plain request and one word", asked)
	}
	got, err = gpuproto.DecodeHelloRequest(asked)
	if err != nil {
		t.Fatalf("DecodeHelloRequest(copy): %v", err)
	}
	if got.Mode != gpuproto.ModeVirgl || got.Features != gpuproto.FeatureCopyTransfer {
		t.Fatalf("DecodeHelloRequest(copy) = %+v", got)
	}

	// The strict decoder of the darwin path refuses the longer request.
	if _, err := gpuproto.DecodePayload[gpuproto.HelloRequest](asked); !errors.Is(err, gpuproto.ErrMalformed) {
		t.Fatalf("DecodePayload[HelloRequest](with word) = %v, want ErrMalformed", err)
	}
}

func TestHelloRequestRefusesBadLengthsAndMasksUnknownFeatures(t *testing.T) {
	asked, err := gpuproto.AppendHelloRequest(nil, gpuproto.ModeVirgl, gpuproto.FeatureCopyTransfer)
	if err != nil {
		t.Fatalf("AppendHelloRequest: %v", err)
	}
	for _, n := range []int{0, 4, 7, 9, 10, 11, 13, 16} {
		raw := make([]byte, n)
		copy(raw, asked)
		if _, err := gpuproto.DecodeHelloRequest(raw); !errors.Is(err, gpuproto.ErrMalformed) {
			t.Errorf("DecodeHelloRequest(%d bytes) = %v, want ErrMalformed", n, err)
		}
	}
	// The decoder masks a feature that this package does not know. Then a
	// renderer grants a subset, and a later client with a new feature negotiates.
	unknown := append([]byte(nil), asked...)
	unknown[len(unknown)-4] |= 0x80
	got, err := gpuproto.DecodeHelloRequest(unknown)
	if err != nil || got.Features != gpuproto.FeatureCopyTransfer {
		t.Errorf("DecodeHelloRequest(known and unknown bits) = %+v, %v, want only the known feature", got, err)
	}
	only := append([]byte(nil), asked...)
	only[len(only)-4] = 0x80
	got, err = gpuproto.DecodeHelloRequest(only)
	if err != nil || got.Features != 0 || got.Mode != gpuproto.ModeVirgl {
		t.Errorf("DecodeHelloRequest(unknown bit only) = %+v, %v, want no feature", got, err)
	}
	if _, err := gpuproto.AppendHelloRequest(nil, gpuproto.ModeVirgl, gpuproto.KnownFeatures<<1); !errors.Is(err, gpuproto.ErrMalformed) {
		t.Errorf("AppendHelloRequest(unknown bit) = %v, want ErrMalformed", err)
	}
}

func TestHelloGrantCarriesFeaturesInATrailingWord(t *testing.T) {
	info := gpuproto.HelloInfo{
		Mode:  gpuproto.ModeVirgl,
		Build: "grant-test",
		Caps: []gpuproto.CapsetInfo{
			{ID: gpuproto.CapsetVirgl, MaxVersion: 1, MaxSize: 16},
			{ID: gpuproto.CapsetVirgl2, MaxVersion: 2, MaxSize: 32},
		},
	}
	plain, err := gpuproto.AppendHello(nil, info)
	if err != nil {
		t.Fatalf("AppendHello: %v", err)
	}
	requireReplyWithoutGrant(t, info, plain)

	withGrant, err := gpuproto.AppendHelloGrant(nil, info, gpuproto.FeatureCopyTransfer)
	if err != nil {
		t.Fatalf("AppendHelloGrant(copy): %v", err)
	}
	if len(withGrant) != len(plain)+4 || !bytes.Equal(withGrant[:len(plain)], plain) {
		t.Fatalf("reply with a grant = % x, want the plain reply and one word", withGrant)
	}
	gotInfo, granted, err := gpuproto.DecodeHelloGrant(withGrant)
	if err != nil {
		t.Fatalf("DecodeHelloGrant(copy): %v", err)
	}
	if granted != gpuproto.FeatureCopyTransfer || gotInfo.Mode != gpuproto.ModeVirgl || len(gotInfo.Caps) != 2 || gotInfo.Caps[1].MaxSize != 32 {
		t.Fatalf("DecodeHelloGrant(copy) = %+v, %v", gotInfo, granted)
	}
	// The strict decoder of the darwin path refuses the longer reply.
	if _, err := gpuproto.DecodeHello(withGrant); !errors.Is(err, gpuproto.ErrMalformed) {
		t.Fatalf("DecodeHello(with word) = %v, want ErrMalformed", err)
	}
	verifyGrantRefusals(t, info, withGrant)
}

// requireReplyWithoutGrant verifies that a reply that grants nothing equals
// plain, the reply of AppendHello for info, and that it decodes.
func requireReplyWithoutGrant(t *testing.T, info gpuproto.HelloInfo, plain []byte) {
	t.Helper()
	none, err := gpuproto.AppendHelloGrant(nil, info, 0)
	if err != nil {
		t.Fatalf("AppendHelloGrant(none): %v", err)
	}
	// A reply without a grant is the reply of the C renderer.
	if !bytes.Equal(none, plain) {
		t.Fatalf("reply without a grant differs from AppendHello")
	}
	got, granted, err := gpuproto.DecodeHelloGrant(none)
	if err != nil || granted != 0 || got.Build != info.Build || len(got.Caps) != len(info.Caps) {
		t.Fatalf("DecodeHelloGrant(none) = %+v, %v, %v", got, granted, err)
	}
}

// verifyGrantRefusals verifies that a changed copy of withGrant does not
// decode, and that a reply cannot grant an unknown feature. withGrant is a
// reply for info that grants one feature.
func verifyGrantRefusals(t *testing.T, info gpuproto.HelloInfo, withGrant []byte) {
	t.Helper()
	for _, extra := range []int{1, 2, 3, 5, 8} {
		raw := append(append([]byte(nil), withGrant...), make([]byte, extra)...)
		if _, _, err := gpuproto.DecodeHelloGrant(raw); !errors.Is(err, gpuproto.ErrMalformed) {
			t.Errorf("DecodeHelloGrant(%d extra bytes) = %v, want ErrMalformed", extra, err)
		}
	}
	for _, short := range []int{1, 2, 3} {
		if _, _, err := gpuproto.DecodeHelloGrant(withGrant[:len(withGrant)-short]); !errors.Is(err, gpuproto.ErrMalformed) {
			t.Errorf("DecodeHelloGrant(%d bytes short) = %v, want ErrMalformed", short, err)
		}
	}
	unknown := append([]byte(nil), withGrant...)
	unknown[len(unknown)-4] |= 0x80
	if _, _, err := gpuproto.DecodeHelloGrant(unknown); !errors.Is(err, gpuproto.ErrMalformed) {
		t.Errorf("DecodeHelloGrant(unknown bit) = %v, want ErrMalformed", err)
	}
	if _, err := gpuproto.AppendHelloGrant(nil, info, gpuproto.KnownFeatures<<1); !errors.Is(err, gpuproto.ErrMalformed) {
		t.Errorf("AppendHelloGrant(unknown bit) = %v, want ErrMalformed", err)
	}
}

func TestParseHeaderWithCopyTransferBounds(t *testing.T) {
	header := func(op gpuproto.Op, flags gpuproto.Flags, payload uint32) []byte {
		h := gpuproto.Header{Magic: gpuproto.Magic, Op: op, Flags: flags, Seq: 1, CtxID: 3, PayloadLen: payload}
		return gpuproto.AppendHeader(nil, h)
	}
	fixed := uint32(gpuproto.PayloadSize[gpuproto.TransferRequest]())
	copyOn := gpuproto.FeatureCopyTransfer

	for _, tc := range []struct {
		name    string
		raw     []byte
		dir     gpuproto.Direction
		feature gpuproto.Features
		ok      bool
	}{
		{"request, 64 MiB of data", header(gpuproto.OpTransfer, 0, fixed+gpuproto.MaxTransferBytes), gpuproto.ToRenderer, copyOn, true},
		{"request, one byte above 64 MiB", header(gpuproto.OpTransfer, 0, fixed+gpuproto.MaxTransferBytes+1), gpuproto.ToRenderer, copyOn, false},
		{"request, data without the feature", header(gpuproto.OpTransfer, 0, fixed+1), gpuproto.ToRenderer, 0, false},
		{"request, fixed part without the feature", header(gpuproto.OpTransfer, 0, fixed), gpuproto.ToRenderer, 0, true},
		{"request, data in a request of another op", header(gpuproto.OpResUnref, 0, 9), gpuproto.ToRenderer, copyOn, false},
		{"reply, 64 MiB of data", header(gpuproto.OpTransfer, gpuproto.FlagReply, gpuproto.MaxTransferBytes), gpuproto.FromRenderer, copyOn, true},
		{"reply, one byte above 64 MiB", header(gpuproto.OpTransfer, gpuproto.FlagReply, gpuproto.MaxTransferBytes+1), gpuproto.FromRenderer, copyOn, false},
		{"reply, 64 KiB without the feature", header(gpuproto.OpTransfer, gpuproto.FlagReply, gpuproto.MaxReplyPayload), gpuproto.FromRenderer, 0, true},
		{"reply, above 64 KiB without the feature", header(gpuproto.OpTransfer, gpuproto.FlagReply, gpuproto.MaxReplyPayload+1), gpuproto.FromRenderer, 0, false},
		{"reply of another op above 64 KiB", header(gpuproto.OpGetCapset, gpuproto.FlagReply, gpuproto.MaxReplyPayload+1), gpuproto.FromRenderer, copyOn, false},
		{"resource reply with a descriptor flag", header(gpuproto.OpResCreate, gpuproto.FlagReply|gpuproto.FlagFD, 16), gpuproto.FromRenderer, copyOn, false},
		{"resource reply with a descriptor flag, no feature", header(gpuproto.OpResCreate, gpuproto.FlagReply|gpuproto.FlagFD, 16), gpuproto.FromRenderer, 0, true},
		{"resource reply without a descriptor flag", header(gpuproto.OpResCreate, gpuproto.FlagReply, 16), gpuproto.FromRenderer, copyOn, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := gpuproto.ParseHeaderWith(tc.raw, tc.dir, tc.feature)
			if tc.ok && err != nil {
				t.Fatalf("ParseHeaderWith: %v", err)
			}
			if !tc.ok && !errors.Is(err, gpuproto.ErrMalformed) {
				t.Fatalf("ParseHeaderWith = %v, want ErrMalformed", err)
			}
			// ParseHeader is ParseHeaderWith with no feature.
			_, plain := gpuproto.ParseHeader(tc.raw, tc.dir)
			_, none := gpuproto.ParseHeaderWith(tc.raw, tc.dir, 0)
			if (plain == nil) != (none == nil) {
				t.Fatalf("ParseHeader = %v but ParseHeaderWith(no feature) = %v", plain, none)
			}
		})
	}
}

func TestParseHeaderBoundsTheHelloRequestWord(t *testing.T) {
	hello := func(payload uint32) []byte {
		return gpuproto.AppendHeader(nil, gpuproto.Header{Magic: gpuproto.Magic, Op: gpuproto.OpHello, Seq: 1, PayloadLen: payload})
	}
	for _, n := range []uint32{8, 12} {
		if _, err := gpuproto.ParseHeader(hello(n), gpuproto.ToRenderer); err != nil {
			t.Errorf("ParseHeader(HELLO request of %d bytes): %v", n, err)
		}
	}
	if _, err := gpuproto.ParseHeader(hello(13), gpuproto.ToRenderer); !errors.Is(err, gpuproto.ErrMalformed) {
		t.Errorf("ParseHeader(HELLO request of 13 bytes) = %v, want ErrMalformed", err)
	}
}

func TestBackingSizeRoundsToTheHostPage(t *testing.T) {
	for _, tc := range []struct{ size, want uint64 }{
		{0, 0},
		{1, gpuproto.HostBlobAlign},
		{gpuproto.HostBlobAlign, gpuproto.HostBlobAlign},
		{gpuproto.HostBlobAlign + 1, 2 * gpuproto.HostBlobAlign},
		{4096, gpuproto.HostBlobAlign},
		{gpuproto.MaxBlobBytes, gpuproto.MaxBlobBytes},
		{^uint64(0), 0},
		{^uint64(0) - gpuproto.HostBlobAlign + 2, 0},
	} {
		if got := gpuproto.BackingSize(tc.size); got != tc.want {
			t.Errorf("BackingSize(%#x) = %#x, want %#x", tc.size, got, tc.want)
		}
	}
}

func TestDecodeTransferDataSplitsTheFixedPartAndTheData(t *testing.T) {
	req := gpuproto.Transfer{
		CtxID: 1, ResID: 9, Direction: gpuproto.TransferToHost, Stride: 8, Offset: 16,
		Box: gpuproto.Box{W: 4, H: 2, D: 1},
	}.Request()
	data := []byte("0123456789abcdef")

	raw := append(gpuproto.AppendPayload(nil, req), data...)
	gotReq, gotData, err := gpuproto.DecodeTransferData(raw)
	if err != nil {
		t.Fatalf("DecodeTransferData: %v", err)
	}
	if gotReq != req || !bytes.Equal(gotData, data) {
		t.Fatalf("DecodeTransferData = %+v, %q, want %+v, %q", gotReq, gotData, req, data)
	}

	gotReq, gotData, err = gpuproto.DecodeTransferData(gpuproto.AppendPayload(nil, req))
	if err != nil || gotReq != req || len(gotData) != 0 {
		t.Fatalf("DecodeTransferData(no data) = %+v, %d bytes, %v", gotReq, len(gotData), err)
	}

	fixed := gpuproto.PayloadSize[gpuproto.TransferRequest]()
	for _, n := range []int{0, 1, fixed - 1} {
		if _, _, err := gpuproto.DecodeTransferData(raw[:n]); !errors.Is(err, gpuproto.ErrMalformed) {
			t.Errorf("DecodeTransferData(%d bytes) = %v, want ErrMalformed", n, err)
		}
	}
	atLimit := append(gpuproto.AppendPayload(nil, req), make([]byte, gpuproto.MaxTransferBytes)...)
	if _, d, err := gpuproto.DecodeTransferData(atLimit); err != nil || len(d) != gpuproto.MaxTransferBytes {
		t.Errorf("DecodeTransferData(64 MiB of data) = %d bytes, %v", len(d), err)
	}
	if _, _, err := gpuproto.DecodeTransferData(append(atLimit, 0)); !errors.Is(err, gpuproto.ErrMalformed) {
		t.Errorf("DecodeTransferData(above 64 MiB) = %v, want ErrMalformed", err)
	}
}

func TestCopyFeatureConstants(t *testing.T) {
	if gpuproto.MaxTransferBytes != 64<<20 {
		t.Fatalf("MaxTransferBytes = %d, want 64 MiB", gpuproto.MaxTransferBytes)
	}
	if gpuproto.FeatureCopyTransfer == 0 || gpuproto.KnownFeatures&gpuproto.FeatureCopyTransfer == 0 {
		t.Fatalf("FeatureCopyTransfer = %#x, KnownFeatures = %#x", gpuproto.FeatureCopyTransfer, gpuproto.KnownFeatures)
	}
	// Copy transfers add no word to the C header, so the C renderer is unchanged.
	if text := string(gpuproto.CHeader()); bytes.Contains([]byte(text), []byte("FEATURE")) || bytes.Contains([]byte(text), []byte("MAX_TRANSFER")) {
		t.Fatal("the generated C header names a copy-transfer constant")
	}
}
