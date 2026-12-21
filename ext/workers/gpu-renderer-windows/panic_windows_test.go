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
	"fmt"
	"strings"
	"sync"
	"testing"

	"github.com/ironpark/ggfx/virgl/proto"
	"github.com/ironpark/ggfx/virgl/vtest"
	"z.gfire.dev/gvx/ext/extensions/gpu/gpuproto"
)

// faults is the state that the faulting decoders of one test share. A method named in panicIn panics at
// its next call. A method named in failIn returns an error at its next call.
//
// The server calls DeviceLost after it writes the reply of each request. So a test that arms DeviceLost
// directly can hit the query of an earlier request. The next call of trigger arms triggerPanic and
// triggerFail instead, so the fault hits the query after the request that reaches trigger.
type faults struct {
	mu           sync.Mutex
	panicIn      string
	failIn       string
	trigger      string
	triggerPanic string
	triggerFail  string
	panics       int
	afterEnd     []string // calls that the server made after the panic
	panicSeen    bool
	counts       map[string]int // calls of each method
}

// calls returns the number of calls of method.
func (f *faults) calls(method string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.counts[method]
}

func (f *faults) armPanic(method string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.panicIn = method
}

func (f *faults) armFailure(method string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.failIn = method
}

// armPanicAfter makes method panic at its first call after the next call of trigger.
func (f *faults) armPanicAfter(trigger, method string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.trigger, f.triggerPanic = trigger, method
}

// armFailureAfter makes method return an error at its first call after the next call of trigger.
func (f *faults) armFailureAfter(trigger, method string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.trigger, f.triggerFail = trigger, method
}

func (f *faults) panicCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.panics
}

func (f *faults) callsAfterThePanic() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.afterEnd...)
}

// enter runs at the start of each call of a decoder. It panics or returns an error when the test armed
// the method.
func (f *faults) enter(method string) error {
	f.mu.Lock()
	if f.counts == nil {
		f.counts = make(map[string]int)
	}
	f.counts[method]++
	if f.panicSeen {
		f.afterEnd = append(f.afterEnd, method)
	}
	if f.trigger != "" && method == f.trigger {
		f.trigger = ""
		if f.triggerPanic != "" {
			f.panicIn, f.triggerPanic = f.triggerPanic, ""
		}
		if f.triggerFail != "" {
			f.failIn, f.triggerFail = f.triggerFail, ""
		}
	}
	switch method {
	case f.panicIn:
		f.panicIn = ""
		f.panics++
		f.panicSeen = true
		f.mu.Unlock()
		panic("injected fault in " + method)
	case f.failIn:
		f.failIn = ""
		f.mu.Unlock()
		return fmt.Errorf("injected failure in %s", method)
	}
	f.mu.Unlock()
	return nil
}

// faultDecoder wraps a decoder. It lets a test make any call of the server panic or fail.
type faultDecoder struct {
	decoder
	f *faults
}

func (d faultDecoder) NewSibling() (decoder, error) {
	if err := d.f.enter("NewSibling"); err != nil {
		return nil, err
	}
	s, err := d.decoder.NewSibling()
	if err != nil {
		return nil, err
	}
	return faultDecoder{s, d.f}, nil
}

func (d faultDecoder) CreateResource(a vtest.ResourceArgs) error {
	if err := d.f.enter("CreateResource"); err != nil {
		return err
	}
	return d.decoder.CreateResource(a)
}

func (d faultDecoder) UnrefResource(h uint32) error {
	if err := d.f.enter("UnrefResource"); err != nil {
		return err
	}
	return d.decoder.UnrefResource(h)
}

func (d faultDecoder) Attach(h uint32) error {
	if err := d.f.enter("Attach"); err != nil {
		return err
	}
	return d.decoder.Attach(h)
}

func (d faultDecoder) Detach(h uint32) error {
	if err := d.f.enter("Detach"); err != nil {
		return err
	}
	return d.decoder.Detach(h)
}

func (d faultDecoder) Put(x vtest.Transfer, data []byte) error {
	if err := d.f.enter("Put"); err != nil {
		return err
	}
	return d.decoder.Put(x, data)
}

func (d faultDecoder) Get(x vtest.Transfer) ([]byte, error) {
	if err := d.f.enter("Get"); err != nil {
		return nil, err
	}
	return d.decoder.Get(x)
}

func (d faultDecoder) Submit(words []uint32) error {
	if err := d.f.enter("Submit"); err != nil {
		return err
	}
	return d.decoder.Submit(words)
}

func (d faultDecoder) DeviceLost() error {
	if err := d.f.enter("DeviceLost"); err != nil {
		return err
	}
	return d.decoder.DeviceLost()
}

func (d faultDecoder) Close() {
	_ = d.f.enter("Close")
	d.decoder.Close()
}

// openFaulty opens WARP and wraps the decoders with the faults.
func openFaulty(f *faults) func(int) (decoder, string, error) {
	return func(n int) (decoder, string, error) {
		root, name, err := openWARP(n)
		if err != nil {
			return nil, "", err
		}
		return faultDecoder{root, f}, name, nil
	}
}

// lineLog collects the log lines of a server.
type lineLog struct {
	mu    sync.Mutex
	lines []string
}

func (l *lineLog) logf(format string, args ...any) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.lines = append(l.lines, fmt.Sprintf(format, args...))
}

func (l *lineLog) all() []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return append([]string(nil), l.lines...)
}

// count returns the number of lines that contain text.
func (l *lineLog) count(text string) int {
	n := 0
	for _, line := range l.all() {
		if strings.Contains(line, text) {
			n++
		}
	}
	return n
}

// TestDecoderPanicEndsTheWorker makes each call of the server into the decoder panic. A panic leaves the
// family in an unknown state. The worker sends CTX_LOST and an error reply for the context of the
// request. It writes the stack to the log, and it ends with the exit code of a protocol fault. It makes
// no further call into the decoder.
func TestDecoderPanicEndsTheWorker(t *testing.T) {
	good := clearTo(1, 1, proto.FormatB8G8R8A8Unorm, [4]float32{0, 0, 0, 1})
	cases := []struct {
		method string
		// run sends the request that reaches the method, and returns the reply and the events.
		run func(c *conn) (frame, []frame)
	}{
		{"NewSibling", func(c *conn) (frame, []frame) {
			payload, _ := gpuproto.AppendCtxCreate(nil, gpuproto.CapsetVirgl2, "x")
			return c.call(gpuproto.OpCtxCreate, 5, payload)
		}},
		{"CreateResource", func(c *conn) (frame, []frame) {
			return c.call(gpuproto.OpResCreate, 1, gpuproto.AppendPayload(nil, texRequest(2, proto.FormatB8G8R8A8Unorm, 8, 8)))
		}},
		{"UnrefResource", func(c *conn) (frame, []frame) {
			return c.call(gpuproto.OpResUnref, 1, gpuproto.AppendPayload(nil, gpuproto.ResUnrefRequest{ResID: 1}))
		}},
		{"Put", func(c *conn) (frame, []frame) {
			req := gpuproto.Transfer{CtxID: 1, ResID: 1, Direction: gpuproto.TransferToHost, Box: box(0, 0, 1, 1)}.Request()
			return c.call(gpuproto.OpTransfer, 1, gpuproto.AppendPayload(nil, req), []byte{1, 2, 3, 4})
		}},
		{"Get", func(c *conn) (frame, []frame) {
			req := gpuproto.Transfer{CtxID: 1, ResID: 1, Direction: gpuproto.TransferFromHost, Box: box(0, 0, 1, 1)}.Request()
			return c.call(gpuproto.OpTransfer, 1, gpuproto.AppendPayload(nil, req))
		}},
		{"Submit", func(c *conn) (frame, []frame) { return c.submit(1, good, nil) }},
		{"Close", func(c *conn) (frame, []frame) { return c.call(gpuproto.OpCtxDestroy, 1) }},
		// A refused command loses the context, and the close of its decoder panics.
		{"Close", func(c *conn) (frame, []frame) { return c.submit(1, cmdWords(99, 0), nil) }},
	}
	for _, tc := range cases {
		t.Run(tc.method, func(t *testing.T) {
			f := &faults{}
			var logs lineLog
			c := startServer(t, config{open: openFaulty(f), logf: logs.logf})
			c.handshake()
			c.newContext(1)
			c.mustCreateResource(1, texRequest(1, proto.FormatB8G8R8A8Unorm, 8, 8))

			f.armPanic(tc.method)
			reply, events := tc.run(c)
			wantStatus(t, reply, gpuproto.StatusIO)
			wantCtx := reply.hdr.CtxID
			if len(events) != 1 || events[0].hdr.Op != gpuproto.OpCtxLost || events[0].hdr.CtxID != wantCtx {
				t.Fatalf("events before the reply = %+v, want one CTX_LOST of context %d", events, wantCtx)
			}
			lost, err := gpuproto.DecodePayload[gpuproto.CtxLostEvent](events[0].payload)
			if err != nil || lost.Reason != gpuproto.CtxLostSubmitFailed {
				t.Fatalf("CTX_LOST = %+v, %v, want the reason %d", lost, err, gpuproto.CtxLostSubmitFailed)
			}

			// The worker ends. The exit code is the code of a protocol fault, so the client reports a loss
			// and not a usage error.
			err = c.result()
			if !errors.Is(err, errDecoderPanic) {
				t.Fatalf("serve ended with %v, want an error that wraps errDecoderPanic", err)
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
			for _, want := range []string{"injected fault in " + tc.method, "goroutine", "faultDecoder"} {
				if !strings.Contains(stack, want) {
					t.Fatalf("the log has no %q after the panic:\n%s", want, stack)
				}
			}
		})
	}
}

// TestPanicInTheCloseAtTheEndGivesAnExitCode verifies that a panic in the close of the family at the end
// still gives the exit code of a protocol fault.
func TestPanicInTheCloseAtTheEndGivesAnExitCode(t *testing.T) {
	f := &faults{}
	var logs lineLog
	c := startServer(t, config{open: openFaulty(f), logf: logs.logf})
	c.handshake()
	c.newContext(1)
	f.armPanic("Close")
	_ = c.req.Close()
	err := c.result()
	if !errors.Is(err, errDecoderPanic) || exitCode(err) != gpuproto.ExitProtocol {
		t.Fatalf("serve ended with %v (exit code %d), want errDecoderPanic and exit code %d", err, exitCode(err), gpuproto.ExitProtocol)
	}
}

// TestRefusedCallsOfTheDecoderGiveStatuses verifies the statuses for errors that are not panics.
func TestRefusedCallsOfTheDecoderGiveStatuses(t *testing.T) {
	f := &faults{}
	var logs lineLog
	c := startServer(t, config{open: openFaulty(f), logf: logs.logf})
	c.handshake()
	c.newContext(1)
	c.mustCreateResource(1, texRequest(1, proto.FormatB8G8R8A8Unorm, 8, 8))

	f.armFailure("CreateResource")
	wantStatus(t, c.createResource(1, texRequest(2, proto.FormatB8G8R8A8Unorm, 8, 8)), gpuproto.StatusNoMemory)
	f.armFailure("Put")
	wantStatus(t, c.transfer(1, 1, gpuproto.TransferToHost, box(0, 0, 1, 1), 0, []byte{1, 2, 3, 4}), gpuproto.StatusIO)
	f.armFailure("Get")
	wantStatus(t, c.transfer(1, 1, gpuproto.TransferFromHost, box(0, 0, 1, 1), 0, nil), gpuproto.StatusIO)
	payload, _ := gpuproto.AppendCtxCreate(nil, gpuproto.CapsetVirgl2, "x")
	f.armFailure("NewSibling")
	reply, _ := c.call(gpuproto.OpCtxCreate, 6, payload)
	wantStatus(t, reply, gpuproto.StatusNoSpace)
	if f.panicCount() != 0 {
		t.Fatal("an error made the decoder panic")
	}
	// The worker serves on.
	c.putRows(1, 1, box(0, 0, 1, 1), 0, []byte{1, 2, 3, 4})
}
