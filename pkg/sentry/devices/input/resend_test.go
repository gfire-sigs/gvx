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

package input

import (
	"errors"
	"runtime"
	"slices"
	"sync"
	"testing"
	"time"

	"z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
)

// sentLog records the first field of each event that a sender gets.
type sentLog struct {
	mu    sync.Mutex
	heads []string
}

func (l *sentLog) add(head string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.heads = append(l.heads, head)
}

func (l *sentLog) all() []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return slices.Clone(l.heads)
}

// sender returns a sender function that records each event in l. It returns no
// wait function.
func (l *sentLog) sender() func(context.Context, []string) func(context.Context) {
	return func(_ context.Context, fields []string) func(context.Context) {
		l.add(fields[0])
		return nil
	}
}

func TestSysfsDirIsTheDevicesPathOfTheInputClass(t *testing.T) {
	if SysfsDir != "/devices/virtual/input" {
		t.Errorf("SysfsDir = %q, want /devices/virtual/input", SysfsDir)
	}
	reg := &Registry{}
	h := mustAdd(t, reg, oneKeyCaps())
	input, event := UeventFields("add", reg.Devices()[0])
	if got, want := input[2], "DEVPATH=/devices/virtual/input/"+h.InputName(); got != want {
		t.Errorf("input DEVPATH = %q, want %q", got, want)
	}
	if got, want := event[2], "DEVPATH=/devices/virtual/input/"+h.InputName()+"/"+h.EventName(); got != want {
		t.Errorf("event DEVPATH = %q, want %q", got, want)
	}
}

func TestResendOrdersTheTwoEventsByAction(t *testing.T) {
	const (
		inputHead = "@/devices/virtual/input/input0"
		eventHead = "@/devices/virtual/input/input0/event0"
	)
	for _, c := range []struct {
		action string
		want   []string
	}{
		{"add", []string{"add" + inputHead, "add" + eventHead}},
		{"change", []string{"change" + inputHead, "change" + eventHead}},
		{"remove", []string{"remove" + eventHead, "remove" + inputHead}},
	} {
		reg := &Registry{}
		mustAdd(t, reg, oneKeyCaps())
		var log sentLog
		reg.SetEventSender(log.sender())
		if err := reg.Resend(context.Background(), "input0", c.action); err != nil {
			t.Errorf("Resend(%s) = %v, want nil", c.action, err)
		}
		if got := log.all(); !slices.Equal(got, c.want) {
			t.Errorf("Resend(%s) sent %v, want %v", c.action, got, c.want)
		}
	}
}

func TestResendUsesTheDeviceOfTheInputName(t *testing.T) {
	reg := &Registry{}
	mustAdd(t, reg, oneKeyCaps())
	mustAdd(t, reg, oneKeyCaps())
	var log sentLog
	reg.SetEventSender(log.sender())
	if err := reg.Resend(context.Background(), "input1", "change"); err != nil {
		t.Fatalf("Resend(input1) = %v, want nil", err)
	}
	want := []string{"change@/devices/virtual/input/input1", "change@/devices/virtual/input/input1/event1"}
	if got := log.all(); !slices.Equal(got, want) {
		t.Errorf("Resend(input1) sent %v, want %v", got, want)
	}
}

func TestResendGivesENOENTWithoutALiveDevice(t *testing.T) {
	reg := &Registry{}
	h := mustAdd(t, reg, oneKeyCaps())
	var log sentLog
	reg.SetEventSender(log.sender())
	for _, name := range []string{"", "input", "input9", "event0", "input00"} {
		if err := reg.Resend(context.Background(), name, "add"); !errors.Is(err, linuxerr.ENOENT) {
			t.Errorf("Resend(%q) = %v, want ENOENT", name, err)
		}
	}
	h.Remove()
	if err := reg.Resend(context.Background(), "input0", "add"); !errors.Is(err, linuxerr.ENOENT) {
		t.Errorf("Resend of a removed device = %v, want ENOENT", err)
	}
	if got := log.all(); len(got) != 0 {
		t.Errorf("failed Resend calls sent %v, want nothing", got)
	}
}

func TestResendWithoutASenderSendsNothing(t *testing.T) {
	reg := &Registry{}
	mustAdd(t, reg, oneKeyCaps())
	if err := reg.Resend(context.Background(), "input0", "add"); err != nil {
		t.Errorf("Resend without a sender = %v, want nil", err)
	}
	var log sentLog
	reg.SetEventSender(log.sender())
	reg.SetEventSender(nil)
	if err := reg.Resend(context.Background(), "input0", "add"); err != nil {
		t.Errorf("Resend after SetEventSender(nil) = %v, want nil", err)
	}
	if got := log.all(); len(got) != 0 {
		t.Errorf("Resend without a sender sent %v", got)
	}
}

func TestRemovingMarkStartsWithTheRemoval(t *testing.T) {
	reg := &Registry{}
	a := mustAdd(t, reg, oneKeyCaps())
	b := mustAdd(t, reg, oneKeyCaps())
	for _, info := range reg.Devices() {
		if info.Removing {
			t.Errorf("%s has Removing set before a removal", info.InputName)
		}
	}
	seen := false
	a.RemoveThen(func() {
		seen = true
		got := reg.Devices()
		if len(got) != 2 {
			t.Fatalf("devices during the remove = %d, want 2: the table lists a device until its remove events left", len(got))
		}
		if !got[0].Removing || got[0].InputName != "input0" {
			t.Errorf("first device during the remove = %+v, want input0 with Removing set", got[0])
		}
		if got[1].Removing || got[1].InputName != "input1" {
			t.Errorf("second device during the remove = %+v, want input1 without Removing", got[1])
		}
	})
	if !seen {
		t.Fatalf("RemoveThen did not run its function")
	}
	if got := reg.Devices(); len(got) != 1 || got[0].InputName != "input1" || got[0].Removing {
		t.Errorf("devices after the remove = %+v, want input1 only", got)
	}
	// Remove, which has no function, sets the mark too: the device is gone afterwards.
	b.Remove()
	if got := reg.Devices(); len(got) != 0 {
		t.Errorf("devices after both removals = %+v, want none", got)
	}
}

// blockingSender returns a sender that records each event, and that blocks the
// first call until release closes. blocked closes when that call starts.
func blockingSender(log *sentLog) (send func(context.Context, []string) func(context.Context), blocked, release chan struct{}) {
	blocked, release = make(chan struct{}), make(chan struct{})
	var once sync.Once
	send = func(_ context.Context, fields []string) func(context.Context) {
		log.add(fields[0])
		once.Do(func() {
			close(blocked)
			<-release
		})
		return nil
	}
	return send, blocked, release
}

// TestRemoveThenWaitsForAResendInFlight verifies that a removal waits for a Resend
// that is sending events. The test needs no pause. A new reader of the send lock
// gets no lock while a writer waits, so a failed TryRLock shows that RemoveThen waits
// at the send lock. Until the test releases the Resend, RemoveThen must not set the
// removing mark, and it must not run its function.
func TestRemoveThenWaitsForAResendInFlight(t *testing.T) {
	reg := &Registry{}
	h := mustAdd(t, reg, oneKeyCaps())
	var log sentLog
	send, blocked, release := blockingSender(&log)
	reg.SetEventSender(send)

	resend := make(chan error, 1)
	go func() { resend <- reg.Resend(context.Background(), "input0", "add") }()
	<-blocked

	removed := make(chan struct{})
	go func() {
		defer close(removed)
		h.RemoveThen(func() { log.add("remove function") })
	}()

	deadline := time.Now().Add(10 * time.Second)
	for {
		if h.removing.Load() {
			t.Fatalf("RemoveThen set the removing mark while a Resend was sending")
		}
		if h.sendMu.TryRLock() {
			h.sendMu.RUnlock()
		} else {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("RemoveThen did not wait at the send lock")
		}
		runtime.Gosched()
	}
	if got := log.all(); len(got) != 1 {
		t.Fatalf("events while RemoveThen waits = %v, want only the first event of the Resend", got)
	}

	close(release)
	if err := <-resend; err != nil {
		t.Errorf("Resend = %v, want nil", err)
	}
	<-removed
	want := []string{"add@/devices/virtual/input/input0", "add@/devices/virtual/input/input0/event0", "remove function"}
	if got := log.all(); !slices.Equal(got, want) {
		t.Errorf("order of the events = %q, want %q", got, want)
	}
	if !h.removing.Load() {
		t.Errorf("the removing mark is not set after RemoveThen")
	}
}

// TestResendStartedAfterTheRemovalSendsNothing verifies that a Resend that starts
// once the removal began gives ENOENT and sends no event, also while the remove
// function runs and sends the remove events.
func TestResendStartedAfterTheRemovalSendsNothing(t *testing.T) {
	reg := &Registry{}
	h := mustAdd(t, reg, oneKeyCaps())
	var log sentLog
	reg.SetEventSender(log.sender())
	h.RemoveThen(func() {
		if err := reg.Resend(context.Background(), "input0", "add"); !errors.Is(err, linuxerr.ENOENT) {
			t.Errorf("Resend during the remove = %v, want ENOENT", err)
		}
		log.add("remove function")
	})
	if got, want := log.all(), []string{"remove function"}; !slices.Equal(got, want) {
		t.Errorf("events = %v, want %v", got, want)
	}
}
