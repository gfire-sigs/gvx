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
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/ironpark/ggfx/virgl/proto"
	"z.gfire.dev/gvx/ext/extensions/gpu/gpuproto"
)

// fakeClock is a clock that a test moves.
type fakeClock struct{ now time.Time }

func (c *fakeClock) Now() time.Time          { return c.now }
func (c *fakeClock) advance(d time.Duration) { c.now = c.now.Add(d) }

func TestLogLimiterKeepsABurstAndCountsTheRest(t *testing.T) {
	clock := &fakeClock{now: time.Unix(1000, 0)}
	var logs lineLog
	l := newLogLimiter(logs.logf, clock.Now)

	for i := range logBurst + 3 {
		l.log("put", "put line %d", i)
	}
	want := make([]string, 0, logBurst+1)
	for i := range logBurst {
		want = append(want, fmt.Sprintf("put line %d", i))
	}
	if got := logs.all(); !slices.Equal(got, want) {
		t.Fatalf("lines in the first interval = %q, want %q", got, want)
	}

	// Another kind has a burst of its own.
	l.log("get", "get line")
	want = append(want, "get line")

	// The first line after the interval writes one count line, and then the line itself.
	clock.advance(logInterval)
	l.log("put", "put line late")
	want = append(want, "3 put lines were not logged", "put line late")
	if got := logs.all(); !slices.Equal(got, want) {
		t.Fatalf("lines after the interval = %q, want %q", got, want)
	}

	// A flush at the end writes the counts that wait.
	for range logBurst + 2 {
		l.log("put", "put line again")
	}
	n := len(logs.all())
	l.flush()
	if got := logs.all(); len(got) != n+1 || got[n] != "3 put lines were not logged" {
		t.Fatalf("lines after the flush = %q, want the count line for 3 lines at the end", got[min(n, len(got)):])
	}
	l.flush()
	if got := logs.all(); len(got) != n+1 {
		t.Fatalf("a second flush wrote %d more lines, want none", len(got)-n-1)
	}
}

func TestRefusedRequestsDoNotFloodTheLog(t *testing.T) {
	clock := &fakeClock{now: time.Unix(1000, 0)}
	var logs lineLog
	f := &faults{}
	c := startServer(t, config{open: openFaulty(f), logf: logs.logf, now: clock.Now})
	c.handshake()
	c.newContext(1)
	// A depth record has no pixels, so each transfer of it is refused.
	c.mustCreateResource(1, texRequest(2, proto.FormatZ32Float, 16, 16))

	for range 20 {
		wantStatus(t, c.transfer(1, 2, gpuproto.TransferFromHost, box(0, 0, 4, 4), 0, nil), gpuproto.StatusIO)
	}
	if got := logs.count("get resource"); got != logBurst {
		t.Fatalf("20 refused reads wrote %d lines, want %d", got, logBurst)
	}
	// Another kind still logs.
	wantStatus(t, c.transfer(1, 2, gpuproto.TransferToHost, box(0, 0, 1, 1), 0, []byte{1, 2, 3, 4}), gpuproto.StatusIO)
	if got := logs.count("put resource"); got != 1 {
		t.Fatalf("a refused write wrote %d lines, want 1", got)
	}
	// A refused create is a third kind.
	for range 20 {
		f.armFailure("CreateResource")
		wantStatus(t, c.createResource(1, texRequest(3, proto.FormatB8G8R8A8Unorm, 8, 8)), gpuproto.StatusNoMemory)
	}
	if got := logs.count("create resource"); got != logBurst {
		t.Fatalf("20 refused creates wrote %d lines, want %d", got, logBurst)
	}

	// After the interval, one count line tells how many lines were left out.
	clock.advance(logInterval)
	wantStatus(t, c.transfer(1, 2, gpuproto.TransferFromHost, box(0, 0, 4, 4), 0, nil), gpuproto.StatusIO)
	if got := logs.count("15 get lines were not logged"); got != 1 {
		t.Fatalf("lines with the count of left out reads = %d, want 1; log: %q", got, logs.all())
	}
	if got := logs.count("get resource"); got != logBurst+1 {
		t.Fatalf("lines for refused reads = %d, want %d", got, logBurst+1)
	}

	// Lost contexts are a kind, too. A guest can lose a context again and again.
	for i := range 12 {
		id := uint32(10 + i)
		c.newContext(id)
		reply, _ := c.submit(id, cmdWords(99, 0), nil)
		wantStatus(t, reply, gpuproto.StatusIO)
	}
	if got := logs.count("lost:"); got != logBurst {
		t.Fatalf("12 lost contexts wrote %d lines, want %d", got, logBurst)
	}

	// The end of the connection writes the counts that wait.
	_ = c.req.Close()
	if err := c.result(); err != nil {
		t.Fatalf("serve: %v", err)
	}
	if got := logs.count("7 context lost lines were not logged"); got != 1 {
		t.Fatalf("count lines for lost contexts at the end = %d, want 1; log: %q", got, logs.all())
	}
}
