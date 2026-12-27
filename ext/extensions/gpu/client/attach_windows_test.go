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

//go:build windows

package gpurender

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"z.gfire.dev/gvx/ext/extensions/gpu/gpuproto"
	"z.gfire.dev/gvx/ext/extensions/gpu/virtgpu"
)

// The device finds the attach methods through this interface. A change of a signature would turn
// PRIME off without an error, so the build verifies the match.
var _ virtgpu.ResourceSharer = (*Client)(nil)

// startAttachClient starts a child with a log file. It makes the contexts 1 and 2,
// and the resource 2 in context 1.
func startAttachClient(t *testing.T, role string, extra ...string) (*Client, *testSink, string) {
	t.Helper()
	c, sink, logPath := startCopyClient(t, role, Options{}, extra...)
	if err := c.CreateContext(context.Background(), 2, gpuproto.CapsetVirgl2, ""); err != nil {
		t.Fatalf("CreateContext(2): %v", err)
	}
	testResource(t, c, 2, 4096)
	return c, sink, logPath
}

func TestAttachNeedsBothGrants(t *testing.T) {
	c, _ := startTestClient(t, "serve+attach", Options{})
	if !c.SharesResources() {
		t.Fatal("SharesResources() = false after a grant of both features")
	}
	for _, role := range []string{"serve+copy", "serve"} {
		c, _ := startTestClient(t, role, Options{})
		if c.SharesResources() {
			t.Fatalf("SharesResources() = true for the role %s", role)
		}
	}
}

func TestStartRefusesTheAttachGrantWithoutTheCopyGrant(t *testing.T) {
	useTestSpawner(t, true)
	setChildRole(t, "serve+attachonly")
	c, err := Start(context.Background(), Options{Path: testExecutable(t), Mode: gpuproto.ModeVirgl, StartTimeout: testWait})
	if c != nil {
		_ = c.Close()
		t.Fatal("Start accepted the attach feature without the copy feature")
	}
	var se *StartError
	if !errors.As(err, &se) || !strings.Contains(err.Error(), "attach") {
		t.Fatalf("Start error = %v, want *StartError that names the attach feature", err)
	}
}

func TestAttachAndDetachSendTheirRequests(t *testing.T) {
	c, _, logPath := startAttachClient(t, "serve+attach")
	if err := c.AttachResource(context.Background(), 2, 2); err != nil {
		t.Fatalf("AttachResource: %v", err)
	}
	// The renderer saw the request before the call returned.
	if got := readChildLog(t, logPath); !slices.Contains(got, "RES_ATTACH ctx=2 res=2") {
		t.Fatalf("child log = %q, want RES_ATTACH of context 2", got)
	}
	// DetachResource does not wait, so wait for the line.
	if err := c.DetachResource(2, 2); err != nil {
		t.Fatalf("DetachResource: %v", err)
	}
	waitLogLine(t, logPath, "RES_DETACH ctx=2 res=2")
	// The connection still works after both requests.
	if err := c.CreateContext(context.Background(), 3, gpuproto.CapsetVirgl2, ""); err != nil {
		t.Fatalf("CreateContext after the requests: %v", err)
	}
}

func TestAttachRefusalsSendNothing(t *testing.T) {
	ctx := context.Background()
	c, _, logPath := startAttachClient(t, "serve+attach")
	for _, tc := range []struct {
		name string
		call func() error
		op   gpuproto.Op
	}{
		{"attach, context 0", func() error { return c.AttachResource(ctx, 0, 2) }, gpuproto.OpResAttach},
		{"attach, resource 0", func() error { return c.AttachResource(ctx, 2, 0) }, gpuproto.OpResAttach},
		{"attach, unknown resource", func() error { return c.AttachResource(ctx, 2, 99) }, gpuproto.OpResAttach},
		{"detach, context 0", func() error { return c.DetachResource(0, 2) }, gpuproto.OpResDetach},
		{"detach, resource 0", func() error { return c.DetachResource(2, 0) }, gpuproto.OpResDetach},
		{"detach, unknown resource", func() error { return c.DetachResource(2, 99) }, gpuproto.OpResDetach},
	} {
		t.Run(tc.name, func(t *testing.T) {
			wantStatus(t, tc.call(), tc.op, gpuproto.StatusInvalid)
		})
	}
	// A resource that the client unreferenced is unknown.
	if err := c.UnrefResource(1, 2); err != nil {
		t.Fatalf("UnrefResource: %v", err)
	}
	waitLogLine(t, logPath, "RES_UNREF res=2")
	wantStatus(t, c.AttachResource(ctx, 2, 2), gpuproto.OpResAttach, gpuproto.StatusInvalid)
	for _, line := range readChildLog(t, logPath) {
		if strings.HasPrefix(line, "RES_ATTACH") || strings.HasPrefix(line, "RES_DETACH") {
			t.Fatalf("the child got %q, want no attach request", line)
		}
	}
}

func TestAttachWithoutTheGrantIsNotSupported(t *testing.T) {
	ctx := context.Background()
	c, _, logPath := startCopyClient(t, "serve+copy", Options{})
	testResource(t, c, 2, 4096)
	wantStatus(t, c.AttachResource(ctx, 2, 2), gpuproto.OpResAttach, gpuproto.StatusNotSupported)
	wantStatus(t, c.DetachResource(2, 2), gpuproto.OpResDetach, gpuproto.StatusNotSupported)
	for _, line := range readChildLog(t, logPath) {
		if strings.HasPrefix(line, "RES_ATTACH") || strings.HasPrefix(line, "RES_DETACH") {
			t.Fatalf("the child got %q, want no attach request", line)
		}
	}
	// A refusal does not lose the renderer.
	if err := c.CreateContext(ctx, 2, gpuproto.CapsetVirgl2, ""); err != nil {
		t.Fatalf("CreateContext after the refusals: %v", err)
	}
}

func TestAttachRefusedByTheRenderer(t *testing.T) {
	c, _, _ := startAttachClient(t, "refuse-attach+attach")
	wantStatus(t, c.AttachResource(context.Background(), 2, 2), gpuproto.OpResAttach, gpuproto.StatusInvalid)
	// An error status is a refusal, not a loss.
	if err := c.CreateContext(context.Background(), 3, gpuproto.CapsetVirgl2, ""); err != nil {
		t.Fatalf("CreateContext after the refusal: %v", err)
	}
}

func TestAttachReplyWithDataLosesTheRenderer(t *testing.T) {
	c, sink, _ := startAttachClient(t, "attach-payload+attach")
	err := c.AttachResource(context.Background(), 2, 2)
	if !errors.Is(err, gpuproto.ErrRendererLost) {
		t.Fatalf("AttachResource = %v, want an error that wraps ErrRendererLost", err)
	}
	if lost := sink.waitLost(t); !errors.Is(lost, gpuproto.ErrRendererLost) {
		t.Fatalf("RendererLost(%v), want an error that wraps ErrRendererLost", lost)
	}
}

// A caller that gives up on RES_ATTACH can not know whether the renderer
// attached the resource. The device sends RES_DETACH itself in that case, so
// the client sends no request of its own. A second request from the client
// could pass a later RES_ATTACH of the device.
func TestAttachAbandonedByTheCallerSendsNoUndo(t *testing.T) {
	c, _, logPath := startAttachClient(t, "serve+attach", childAttachStallEnv+"=300")
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	err := c.AttachResource(ctx, 2, 2)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("AttachResource = %v, want the deadline error", err)
	}
	// The child answers after 300 ms. Wait for the reply by a round trip.
	if err := c.CreateContext(context.Background(), 3, gpuproto.CapsetVirgl2, ""); err != nil {
		t.Fatalf("CreateContext: %v", err)
	}
	var attaches, detaches int
	for _, line := range readChildLog(t, logPath) {
		switch {
		case strings.HasPrefix(line, "RES_ATTACH"):
			attaches++
		case strings.HasPrefix(line, "RES_DETACH"):
			detaches++
		}
	}
	if attaches != 1 || detaches != 0 {
		t.Fatalf("the child got %d RES_ATTACH and %d RES_DETACH, want 1 and 0", attaches, detaches)
	}
}

func TestAttachAfterLossReturnsTheLossError(t *testing.T) {
	c, _, _ := startAttachClient(t, "serve+attach")
	_ = c.Close()
	if err := c.AttachResource(context.Background(), 2, 2); !errors.Is(err, gpuproto.ErrRendererLost) {
		t.Fatalf("AttachResource after Close = %v, want ErrRendererLost", err)
	}
	if err := c.DetachResource(2, 2); !errors.Is(err, gpuproto.ErrRendererLost) {
		t.Fatalf("DetachResource after Close = %v, want ErrRendererLost", err)
	}
}
