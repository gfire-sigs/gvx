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
	"strings"
	"testing"

	"z.gfire.dev/gvx/ext/extensions/gpu/gpuproto"
)

func TestAttachFeatureIsOneBitOfItsOwn(t *testing.T) {
	if gpuproto.FeatureAttachResource == 0 || gpuproto.FeatureAttachResource&gpuproto.FeatureCopyTransfer != 0 {
		t.Fatalf("FeatureAttachResource = %#x, FeatureCopyTransfer = %#x, want two different bits", uint32(gpuproto.FeatureAttachResource), uint32(gpuproto.FeatureCopyTransfer))
	}
	if gpuproto.FeatureAttachResource&(gpuproto.FeatureAttachResource-1) != 0 {
		t.Fatalf("FeatureAttachResource = %#x, want one bit", uint32(gpuproto.FeatureAttachResource))
	}
	if want := gpuproto.FeatureCopyTransfer | gpuproto.FeatureAttachResource; gpuproto.KnownFeatures != want {
		t.Fatalf("KnownFeatures = %#x, want %#x", uint32(gpuproto.KnownFeatures), uint32(want))
	}
}

func TestHelloCarriesBothFeatures(t *testing.T) {
	both := gpuproto.FeatureCopyTransfer | gpuproto.FeatureAttachResource
	asked, err := gpuproto.AppendHelloRequest(nil, gpuproto.ModeVirgl, both)
	if err != nil {
		t.Fatalf("AppendHelloRequest: %v", err)
	}
	got, err := gpuproto.DecodeHelloRequest(asked)
	if err != nil || got.Features != both {
		t.Fatalf("DecodeHelloRequest = %+v, %v, want both features", got, err)
	}
	// A request for the attachment alone is valid. The renderer decides what it grants.
	alone, err := gpuproto.AppendHelloRequest(nil, gpuproto.ModeVirgl, gpuproto.FeatureAttachResource)
	if err != nil {
		t.Fatalf("AppendHelloRequest(attach): %v", err)
	}
	if got, err := gpuproto.DecodeHelloRequest(alone); err != nil || got.Features != gpuproto.FeatureAttachResource {
		t.Fatalf("DecodeHelloRequest(attach) = %+v, %v", got, err)
	}

	info := gpuproto.HelloInfo{
		Mode:  gpuproto.ModeVirgl,
		Build: "attach-test",
		Caps:  []gpuproto.CapsetInfo{{ID: gpuproto.CapsetVirgl2, MaxVersion: 2, MaxSize: 32}},
	}
	grant, err := gpuproto.AppendHelloGrant(nil, info, both)
	if err != nil {
		t.Fatalf("AppendHelloGrant: %v", err)
	}
	_, granted, err := gpuproto.DecodeHelloGrant(grant)
	if err != nil || granted != both {
		t.Fatalf("DecodeHelloGrant = %#x, %v, want both features", uint32(granted), err)
	}
	// A bit above both is still unknown.
	if _, err := gpuproto.AppendHelloGrant(nil, info, gpuproto.KnownFeatures<<1); !errors.Is(err, gpuproto.ErrMalformed) {
		t.Errorf("AppendHelloGrant(unknown bit) = %v, want ErrMalformed", err)
	}
}

func TestAttachOpNames(t *testing.T) {
	for _, tc := range []struct {
		op   gpuproto.Op
		num  uint16
		name string
	}{
		{gpuproto.OpResAttach, 13, "RES_ATTACH"},
		{gpuproto.OpResDetach, 14, "RES_DETACH"},
	} {
		if uint16(tc.op) != tc.num || tc.op.String() != tc.name || !tc.op.IsRequest() || tc.op.IsEvent() {
			t.Errorf("op %d: String = %q, IsRequest = %v, IsEvent = %v, want number %d, name %q, request", tc.op, tc.op.String(), tc.op.IsRequest(), tc.op.IsEvent(), tc.num, tc.name)
		}
	}
}

func TestAttachPayload(t *testing.T) {
	if got := gpuproto.PayloadSize[gpuproto.ResAttachRequest](); got != 8 {
		t.Fatalf("PayloadSize[ResAttachRequest] = %d, want 8", got)
	}
	raw := gpuproto.AppendPayload(nil, gpuproto.ResAttachRequest{ResID: 0x01020304})
	if want := []byte{4, 3, 2, 1, 0, 0, 0, 0}; !bytes.Equal(raw, want) {
		t.Fatalf("encoded = % x, want % x", raw, want)
	}
	got, err := gpuproto.DecodePayload[gpuproto.ResAttachRequest](raw)
	if err != nil || got.ResID != 0x01020304 || got.Reserved != 0 {
		t.Fatalf("DecodePayload = %+v, %v", got, err)
	}
	if _, err := gpuproto.DecodePayload[gpuproto.ResAttachRequest](raw[:7]); !errors.Is(err, gpuproto.ErrMalformed) {
		t.Fatalf("DecodePayload(7 bytes) = %v, want ErrMalformed", err)
	}
	for _, op := range []gpuproto.Op{gpuproto.OpResAttach, gpuproto.OpResDetach} {
		if got := gpuproto.MaxRequestPayload(op); got != 8 {
			t.Errorf("MaxRequestPayload(%s) = %d, want 8", op, got)
		}
	}
}

func TestParseHeaderAttachOpsNeedTheFeature(t *testing.T) {
	header := func(op gpuproto.Op, flags gpuproto.Flags, ctx, payload uint32, status gpuproto.Status) []byte {
		return gpuproto.AppendHeader(nil, gpuproto.Header{Magic: gpuproto.Magic, Op: op, Flags: flags, Seq: 1, CtxID: ctx, PayloadLen: payload, Status: status})
	}
	attach := gpuproto.FeatureAttachResource
	both := gpuproto.FeatureCopyTransfer | gpuproto.FeatureAttachResource
	for _, op := range []gpuproto.Op{gpuproto.OpResAttach, gpuproto.OpResDetach} {
		for _, tc := range []struct {
			name    string
			raw     []byte
			dir     gpuproto.Direction
			feature gpuproto.Features
			ok      bool
		}{
			{"request with the feature", header(op, 0, 3, 8, 0), gpuproto.ToRenderer, attach, true},
			{"request with both features", header(op, 0, 3, 8, 0), gpuproto.ToRenderer, both, true},
			{"request without a feature", header(op, 0, 3, 8, 0), gpuproto.ToRenderer, 0, false},
			{"request with the copy feature only", header(op, 0, 3, 8, 0), gpuproto.ToRenderer, gpuproto.FeatureCopyTransfer, false},
			{"request of 9 bytes", header(op, 0, 3, 9, 0), gpuproto.ToRenderer, attach, false},
			{"request of 4 bytes is not refused by the header", header(op, 0, 3, 4, 0), gpuproto.ToRenderer, attach, true},
			{"request of context 0", header(op, 0, 0, 8, 0), gpuproto.ToRenderer, attach, false},
			{"request with a flag", header(op, gpuproto.FlagFD, 3, 8, 0), gpuproto.ToRenderer, attach, false},
			{"reply with the feature", header(op, gpuproto.FlagReply, 3, 0, 0), gpuproto.FromRenderer, attach, true},
			{"error reply with the feature", header(op, gpuproto.FlagReply, 3, 0, gpuproto.StatusInvalid), gpuproto.FromRenderer, attach, true},
			{"reply without a feature", header(op, gpuproto.FlagReply, 3, 0, 0), gpuproto.FromRenderer, 0, false},
			{"reply with a payload", header(op, gpuproto.FlagReply, 3, 4, 0), gpuproto.FromRenderer, attach, false},
			{"reply with a descriptor flag", header(op, gpuproto.FlagReply|gpuproto.FlagFD, 3, 0, 0), gpuproto.FromRenderer, attach, false},
		} {
			t.Run(op.String()+" "+tc.name, func(t *testing.T) {
				_, err := gpuproto.ParseHeaderWith(tc.raw, tc.dir, tc.feature)
				if tc.ok && err != nil {
					t.Fatalf("ParseHeaderWith: %v", err)
				}
				if !tc.ok && !errors.Is(err, gpuproto.ErrMalformed) {
					t.Fatalf("ParseHeaderWith = %v, want ErrMalformed", err)
				}
			})
		}
	}
}

// The C renderer of macOS knows neither feature, so the generated header names none of them.
func TestAttachAddsNothingToTheCHeader(t *testing.T) {
	text := string(gpuproto.CHeader())
	for _, banned := range []string{"ATTACH", "DETACH", "FEATURE", "res_attach"} {
		if strings.Contains(text, banned) {
			t.Errorf("the generated C header contains %q", banned)
		}
	}
	if strings.Contains(text, "GVX_GPU_OP_RES_UNREF 6u") == false {
		t.Error("the generated C header lost RES_UNREF")
	}
}
