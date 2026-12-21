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

package gvx

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"z.gfire.dev/gvx/pkg/abi/linux"
	gvcontext "z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/fspath"
	"z.gfire.dev/gvx/pkg/gvx/control"
	"z.gfire.dev/gvx/pkg/hostlockdown"
	"z.gfire.dev/gvx/pkg/sentry/devices/input"
	"z.gfire.dev/gvx/pkg/sentry/devices/input/evdev"
	"z.gfire.dev/gvx/pkg/sentry/kernel/auth"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
	"z.gfire.dev/gvx/pkg/usermem"
)

// The numbers of the touch tests. They are literals, so a wrong constant of the
// code fails a test. The event codes are those of the Linux input interface.
const (
	touchTestMajor      = 13
	touchTestGroup      = 1004
	touchTestBusyText   = "the guest has not opened the touch screen"
	touchEvSyn          = 0
	touchEvKey          = 1
	touchEvAbs          = 3
	touchCodeSlot       = 0x2f
	touchCodePositionX  = 0x35
	touchCodePositionY  = 0x36
	touchCodeTrackingID = 0x39
	touchCodeBtn        = 0x14a
	touchTestBurst      = 60
	touchTestFrameRate  = 240
)

// touchClock is the clock of a touch test. Its time moves only when the test says so.
type touchClock struct {
	mu  sync.Mutex
	now time.Time
}

func newTouchClock() *touchClock {
	return &touchClock{now: time.Date(2026, time.December, 3, 12, 0, 0, 0, time.UTC)}
}

// Now returns the time of the clock.
func (c *touchClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

// Advance moves the clock by d.
func (c *touchClock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

// touchRig is a VFS with the Android extension attached and a tmpfs root, as the
// guest of an Android sandbox has them. The tests make the guest of a request from it.
type touchRig struct {
	t      *testing.T
	vfsObj *vfs.VirtualFilesystem
	sctx   gvcontext.Context
	creds  *auth.Credentials
	mntns  *vfs.MountNamespace
	root   vfs.VirtualDentry
	// opened counts the calls of the function that opens the guest.
	opened atomic.Int32
	// closed holds the files that closeEvent closed.
	closed map[*vfs.FileDescription]bool
}

// newTouchRig attaches the Android extension to a new VFS, as the boot does. The
// extension drops its uevents, because the touch tests do not read them.
func newTouchRig(t *testing.T) *touchRig {
	t.Helper()
	vfsObj, sctx, creds := newAndroidTestVFS(t)
	if err := registerKernelVFS(vfsObj, nil, true); err != nil {
		t.Fatalf("registerKernelVFS: %v", err)
	}
	bound := bindAndroidTestExtension(t)
	bound.emit = func(gvcontext.Context, []byte) func(gvcontext.Context) { return nil }
	if err := bound.AttachKernel(context.Background(), &KernelEnv{VFS: vfsObj}); err != nil {
		t.Fatalf("AttachKernel: %v", err)
	}
	mntns, err := vfsObj.NewMountNamespace(sctx, creds, "", "tmpfs", &vfs.MountOptions{}, nil)
	if err != nil {
		t.Fatalf("NewMountNamespace: %v", err)
	}
	t.Cleanup(func() { mntns.DecRef(sctx) })
	root := mntns.Root(sctx)
	t.Cleanup(func() { root.DecRef(sctx) })
	return &touchRig{t: t, vfsObj: vfsObj, sctx: sctx, creds: creds, mntns: mntns, root: root}
}

// guest returns the guest that the handler would build from the kernel.
func (r *touchRig) guest() touchGuest {
	return touchGuest{
		ctx:    withGuestVFS(r.sctx, r.root, r.mntns),
		vfsObj: r.vfsObj,
		creds:  r.creds,
		root:   r.root,
		clock:  func(int32) (int64, int64) { return 100, 200 },
	}
}

// openGuest is the function that serve calls to get the guest.
func (r *touchRig) openGuest() (touchGuest, func(), error) {
	r.opened.Add(1)
	return r.guest(), func() {}, nil
}

// serve runs one request of sb on the guest of the rig.
func (r *touchRig) serve(sb *Sandbox, contacts ...control.TouchContact) error {
	return sb.inputTouch.serve(context.Background(), contacts, r.openGuest)
}

// event returns the first device of the table, which is the touch screen.
func (r *touchRig) event() input.DeviceInfo {
	r.t.Helper()
	devs := input.Of(r.vfsObj).Devices()
	if len(devs) != 1 {
		r.t.Fatalf("the table has %d devices, want the touch screen only", len(devs))
	}
	return devs[0]
}

// openEvent opens the event file of the touch screen, as the guest does.
func (r *touchRig) openEvent() *vfs.FileDescription {
	r.t.Helper()
	fd, err := r.vfsObj.OpenDeviceSpecialFile(r.sctx, r.root.Mount(), r.root.Dentry(), vfs.CharDevice, touchTestMajor, r.event().Minor,
		&vfs.OpenOptions{Flags: linux.O_RDWR | linux.O_NONBLOCK})
	if err != nil {
		r.t.Fatalf("open of the event file: %v", err)
	}
	r.t.Cleanup(func() {
		if !r.closed[fd] {
			fd.DecRef(r.sctx)
		}
	})
	return fd
}

// closeEvent closes fd, as the guest does when it closes the event file.
func (r *touchRig) closeEvent(fd *vfs.FileDescription) {
	r.t.Helper()
	if r.closed == nil {
		r.closed = make(map[*vfs.FileDescription]bool)
	}
	r.closed[fd] = true
	fd.DecRef(r.sctx)
}

// events reads every queued record of fd and returns the events.
func (r *touchRig) events(fd *vfs.FileDescription) []evdev.Event {
	r.t.Helper()
	buf := make([]byte, evdev.RecordSize*128)
	var out []evdev.Event
	for {
		n, err := fd.Read(r.sctx, usermem.BytesIOSequence(buf), vfs.ReadOptions{})
		for b := buf[:max(n, 0)]; len(b) >= evdev.RecordSize; b = b[evdev.RecordSize:] {
			out = append(out, evdev.UnmarshalEvent(b))
		}
		if linuxerr.Equals(linuxerr.ErrWouldBlock, err) || (err == nil && n == 0) {
			return out
		}
		if err != nil {
			r.t.Fatalf("read of the event file: %v", err)
		}
	}
}

// node returns the attributes of /dev/input/name, or the error of the stat call.
func (r *touchRig) node(name string) (linux.Statx, error) {
	return r.vfsObj.StatAt(r.sctx, r.creds, &vfs.PathOperation{
		Root:  r.root,
		Start: r.root,
		Path:  fspath.Parse("/dev/input/" + name),
	}, &vfs.StatOptions{Mask: linux.STATX_BASIC_STATS})
}

// removeNode unlinks /dev/input/name.
func (r *touchRig) removeNode(name string) {
	r.t.Helper()
	err := r.vfsObj.UnlinkAt(r.guest().ctx, r.creds, &vfs.PathOperation{
		Root:  r.root,
		Start: r.root,
		Path:  fspath.Parse("/dev/input/" + name),
	})
	if err != nil {
		r.t.Fatalf("unlink of /dev/input/%s: %v", name, err)
	}
}

func touchAbs(code uint16, value int32) evdev.Event {
	return evdev.Event{Type: touchEvAbs, Code: code, Value: value}
}

func touchSyn() evdev.Event { return evdev.Event{Type: touchEvSyn} }

func touchBtn(value int32) evdev.Event {
	return evdev.Event{Type: touchEvKey, Code: touchCodeBtn, Value: value}
}

// touchEventsText returns a short text of events for a failure message.
func touchEventsText(es []evdev.Event) string {
	parts := make([]string, 0, len(es))
	for _, e := range es {
		parts = append(parts, fmt.Sprintf("%d/%#x=%d", e.Type, e.Code, e.Value))
	}
	return "[" + strings.Join(parts, " ") + "]"
}

func touchContactOf(id uint32, x, y int32) control.TouchContact {
	return control.TouchContact{ID: id, X: x, Y: y}
}

// touchProtoError returns the control error in err, or nil.
func touchProtoError(err error) *control.ProtoError {
	pe, _ := errors.AsType[*control.ProtoError](err)
	return pe
}

// wantTouchCode verifies that err is a control error with the code and the retry flag.
func wantTouchCode(t *testing.T, err error, code control.ErrorCode, retryable bool) {
	t.Helper()
	pe := touchProtoError(err)
	if pe == nil {
		t.Fatalf("error = %v, want the control code %s", err, code)
	}
	if pe.Code != code || pe.Retryable != retryable {
		t.Fatalf("error = %+v, want code %s with retryable %v", pe, code, retryable)
	}
}

// TestInputTouchCapability verifies the capability list of a sandbox. A sandbox
// with Android devices lists input.touch, and one without them does not. The
// read-only profile and the disable list remove it.
func TestInputTouchCapability(t *testing.T) {
	for _, tc := range []struct {
		name string
		cfg  Config
		lock bool
		want bool
	}{
		{"android devices", Config{AndroidDevices: true}, false, true},
		{"android devices under lockdown", Config{AndroidDevices: true}, true, true},
		{"no android devices", Config{}, false, false},
		{"read-only profile", Config{AndroidDevices: true, ControlPolicy: control.PolicyReadOnly}, false, false},
		{"checkpoint-only profile", Config{AndroidDevices: true, ControlPolicy: control.PolicyCheckpointOnly}, false, false},
		{"disabled by name", Config{AndroidDevices: true, ControlDisable: []string{"input.touch"}}, false, false},
		{"disabled by group", Config{AndroidDevices: true, ControlDisable: []string{"input"}}, false, false},
		{"other group disabled", Config{AndroidDevices: true, ControlDisable: []string{"exec"}}, false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sb := &Sandbox{cfg: tc.cfg, lockdown: hostlockdown.Status{Applied: tc.lock}}
			caps := sb.ControlCapabilities()
			if got := slices.Contains(caps, "input.touch"); got != tc.want {
				t.Errorf("capabilities %v hold input.touch: %v, want %v", caps, got, tc.want)
			}
			if got := control.MethodAllowed("input.touch", caps); got != tc.want {
				t.Errorf("MethodAllowed(input.touch) = %v, want %v", got, tc.want)
			}
		})
	}
	if control.MethodInputTouch != "input.touch" || control.CapInputTouch != "input.touch" {
		t.Errorf("the method is %q and the capability is %q, want both input.touch", control.MethodInputTouch, control.CapInputTouch)
	}
	if err := control.ValidateDisableList([]string{"input.touch", "input"}); err != nil {
		t.Errorf("ValidateDisableList refuses input.touch: %v", err)
	}
}

// TestInputTouchWireFormat verifies the names of the fields of a request. The
// viewer keeps its own copy of this format, so the names are a contract.
func TestInputTouchWireFormat(t *testing.T) {
	req := control.InputTouchRequest{Contacts: []control.TouchContact{touchContactOf(7, 100, 200), touchContactOf(9, 32767, 0)}}
	raw, err := json.Marshal(req)
	if err != nil {
		t.Fatalf("Marshal: %v", err)
	}
	const want = `{"contacts":[{"id":7,"x":100,"y":200},{"id":9,"x":32767,"y":0}]}`
	if string(raw) != want {
		t.Errorf("request JSON = %s, want %s", raw, want)
	}
	var back control.InputTouchRequest
	if err := json.Unmarshal([]byte(want), &back); err != nil {
		t.Fatalf("Unmarshal: %v", err)
	}
	if !slices.Equal(back.Contacts, req.Contacts) {
		t.Errorf("decoded contacts = %+v, want %+v", back.Contacts, req.Contacts)
	}
	// An empty list, a null list, and no list all mean that no finger is down.
	for _, in := range []string{`{"contacts":[]}`, `{"contacts":null}`, `{}`} {
		var empty control.InputTouchRequest
		if err := json.Unmarshal([]byte(in), &empty); err != nil || len(empty.Contacts) != 0 {
			t.Errorf("decode of %s = %+v, %v, want no contacts", in, empty, err)
		}
	}
	// A value outside the integer range of a field is a decode error, not a wrap.
	for _, in := range []string{`{"contacts":[{"id":-1,"x":0,"y":0}]}`, `{"contacts":[{"id":0,"x":4294967296,"y":0}]}`, `{"contacts":[{"id":0,"x":"a","y":0}]}`} {
		var bad control.InputTouchRequest
		if err := json.Unmarshal([]byte(in), &bad); err == nil {
			t.Errorf("decode of %s succeeded with %+v, want an error", in, bad)
		}
	}
}

// TestInputTouchRateLimit sends requests to a touch screen that a client has
// open. The bucket allows a burst of 60 requests, and then 240 requests for each
// second of the clock of the test.
func TestInputTouchRateLimit(t *testing.T) {
	r := newTouchRig(t)
	sb := &Sandbox{}
	clock := newTouchClock()
	sb.inputTouch.bucket.now = clock.Now

	// The first request makes the screen and the node. A client then opens it.
	wantTouchCode(t, r.serve(sb), control.CodeBusy, true)
	r.openEvent()
	clock.Advance(time.Second)

	for round := range 2 {
		for i := range touchTestBurst {
			if err := r.serve(sb); err != nil {
				t.Fatalf("round %d, request %d of the burst: %v", round, i+1, err)
			}
		}
		err := r.serve(sb)
		wantTouchCode(t, err, control.CodeLimitExceeded, true)
		if strings.TrimSpace(touchProtoError(err).Message) == "" {
			t.Errorf("the limit error has no message")
		}
		clock.Advance(time.Second)
	}
}

// TestInputTouchBucketRefill verifies the refill of the bucket of one sandbox.
func TestInputTouchBucketRefill(t *testing.T) {
	clock := newTouchClock()
	var b touchBucket
	b.now = clock.Now
	drain := func() int {
		n := 0
		for b.allow() {
			n++
		}
		return n
	}
	if n := drain(); n != touchTestBurst {
		t.Fatalf("the full bucket gives %d requests, want %d", n, touchTestBurst)
	}
	// 10 ms of the clock add 2.4 requests.
	clock.Advance(10 * time.Millisecond)
	if n := drain(); n != 2 {
		t.Errorf("after 10 ms the bucket gives %d requests, want 2", n)
	}
	// A long idle time never gives more than the burst.
	clock.Advance(time.Hour)
	if n := drain(); n != touchTestBurst {
		t.Errorf("after one hour the bucket gives %d requests, want %d", n, touchTestBurst)
	}
	// A clock that goes back adds no request and does not stop the refill later.
	clock.Advance(-time.Minute)
	if b.allow() {
		t.Errorf("a clock that goes back gave a request")
	}
	clock.Advance(time.Second)
	if n := drain(); n != touchTestBurst {
		t.Errorf("one second after the step back the bucket gives %d requests, want %d", n, touchTestBurst)
	}
	// The rate is 240 requests for each second.
	clock.Advance(125 * time.Millisecond)
	if n := drain(); n != touchTestFrameRate/8 {
		t.Errorf("after 125 ms the bucket gives %d requests, want %d", n, touchTestFrameRate/8)
	}
}

// TestInputTouchSandboxesAreSeparate verifies that two sandboxes in one process
// have two buckets and two screens. A frame of one sandbox reaches no client of
// the other sandbox, and both screens start with the tracking ID 0.
func TestInputTouchSandboxesAreSeparate(t *testing.T) {
	rigA, rigB := newTouchRig(t), newTouchRig(t)
	sbA, sbB := &Sandbox{}, &Sandbox{}
	clock := newTouchClock()
	sbA.inputTouch.bucket.now = clock.Now
	sbB.inputTouch.bucket.now = clock.Now

	wantTouchCode(t, rigA.serve(sbA), control.CodeBusy, true)
	wantTouchCode(t, rigB.serve(sbB), control.CodeBusy, true)
	fdA, fdB := rigA.openEvent(), rigB.openEvent()
	if sbA.inputTouch.screen == nil || sbA.inputTouch.screen == sbB.inputTouch.screen {
		t.Fatalf("the sandboxes share a screen: %p and %p", sbA.inputTouch.screen, sbB.inputTouch.screen)
	}

	if err := rigA.serve(sbA, touchContactOf(1, 10, 20)); err != nil {
		t.Fatalf("frame of sandbox A: %v", err)
	}
	wantA := []evdev.Event{touchAbs(touchCodeTrackingID, 0), touchAbs(touchCodePositionX, 10), touchAbs(touchCodePositionY, 20), touchBtn(1), touchSyn()}
	if got := rigA.events(fdA); !slices.Equal(got, wantA) {
		t.Errorf("client of A read %s, want %s", touchEventsText(got), touchEventsText(wantA))
	}
	if got := rigB.events(fdB); len(got) != 0 {
		t.Errorf("client of B read %s after a frame of A, want nothing", touchEventsText(got))
	}
	if err := rigB.serve(sbB, touchContactOf(5, 30, 40)); err != nil {
		t.Fatalf("frame of sandbox B: %v", err)
	}
	wantB := []evdev.Event{touchAbs(touchCodeTrackingID, 0), touchAbs(touchCodePositionX, 30), touchAbs(touchCodePositionY, 40), touchBtn(1), touchSyn()}
	if got := rigB.events(fdB); !slices.Equal(got, wantB) {
		t.Errorf("client of B read %s, want %s", touchEventsText(got), touchEventsText(wantB))
	}
	if got := rigA.events(fdA); len(got) != 0 {
		t.Errorf("client of A read %s after a frame of B, want nothing", touchEventsText(got))
	}

	// Sandbox A uses its whole bucket. Sandbox B still has its own burst.
	for sbA.inputTouch.bucket.allow() {
	}
	wantTouchCode(t, rigA.serve(sbA), control.CodeLimitExceeded, true)
	if err := rigB.serve(sbB); err != nil {
		t.Errorf("request of B after the bucket of A is empty: %v", err)
	}
}

// TestInputTouchNodeAndBusy verifies the first request and the node. While no
// client has the device open, a request makes the node, writes no frame, and gives
// BUSY. A removed node comes back with the next request.
func TestInputTouchNodeAndBusy(t *testing.T) {
	r := newTouchRig(t)
	sb := &Sandbox{}
	clock := newTouchClock()
	sb.inputTouch.bucket.now = clock.Now

	if _, err := r.node("event0"); err == nil {
		t.Fatalf("the node exists before the first request")
	}
	err := r.serve(sb, touchContactOf(1, 10, 20))
	wantTouchCode(t, err, control.CodeBusy, true)
	if pe := touchProtoError(err); pe.Message != touchTestBusyText {
		t.Errorf("BUSY message = %q, want %q", pe.Message, touchTestBusyText)
	}
	if n := r.opened.Load(); n != 1 {
		t.Errorf("the guest was opened %d times for one request, want 1", n)
	}
	dev := r.event()
	if dev.Caps.Name != input.TouchName {
		t.Errorf("the device is %q, want %q", dev.Caps.Name, input.TouchName)
	}

	check := func() {
		t.Helper()
		st, err := r.node(dev.EventName)
		if err != nil {
			t.Fatalf("stat of the node: %v", err)
		}
		if got, want := uint32(st.Mode), uint32(linux.S_IFCHR|0o660); got != want {
			t.Errorf("node mode = %#o, want %#o", got, want)
		}
		if st.UID != 0 || st.GID != touchTestGroup {
			t.Errorf("node owner = %d:%d, want 0:%d", st.UID, st.GID, touchTestGroup)
		}
		if st.RdevMajor != touchTestMajor || st.RdevMinor != dev.Minor {
			t.Errorf("node device = %d:%d, want %d:%d", st.RdevMajor, st.RdevMinor, touchTestMajor, dev.Minor)
		}
	}
	check()

	// A node that exists is no error. The request gives BUSY again.
	wantTouchCode(t, r.serve(sb), control.CodeBusy, true)
	check()

	// A node that the guest removed is made again, while no client has the device open.
	r.removeNode(dev.EventName)
	wantTouchCode(t, r.serve(sb), control.CodeBusy, true)
	check()

	// The first request made one device only.
	if n := len(input.Of(r.vfsObj).Devices()); n != 1 {
		t.Errorf("the table holds %d devices after four requests, want 1", n)
	}

	// No frame went out: a client that opens now reads nothing.
	fd := r.openEvent()
	if got := r.events(fd); len(got) != 0 {
		t.Errorf("a client read %s, want nothing: the BUSY requests wrote no frame", touchEventsText(got))
	}
	// With a client, the same sandbox writes frames and makes no more nodes.
	r.removeNode(dev.EventName)
	if err := r.serve(sb, touchContactOf(1, 10, 20)); err != nil {
		t.Fatalf("frame with an open client: %v", err)
	}
	if _, err := r.node(dev.EventName); err == nil {
		t.Errorf("a request with an open client made the node again")
	}
}

// TestInputTouchFrames verifies that a client of the event file reads the frames
// of the requests, and that a closed client gives BUSY again.
func TestInputTouchFrames(t *testing.T) {
	r := newTouchRig(t)
	sb := &Sandbox{}
	clock := newTouchClock()
	sb.inputTouch.bucket.now = clock.Now

	wantTouchCode(t, r.serve(sb), control.CodeBusy, true)
	fd := r.openEvent()

	// A request with no contact and no finger down changes nothing.
	if err := r.serve(sb); err != nil {
		t.Fatalf("empty frame: %v", err)
	}
	if got := r.events(fd); len(got) != 0 {
		t.Errorf("an empty frame gave %s, want nothing", touchEventsText(got))
	}

	if err := r.serve(sb, touchContactOf(11, 100, 200), touchContactOf(12, 300, 400)); err != nil {
		t.Fatalf("down frame: %v", err)
	}
	down := []evdev.Event{
		touchAbs(touchCodeTrackingID, 0), touchAbs(touchCodePositionX, 100), touchAbs(touchCodePositionY, 200),
		touchAbs(touchCodeSlot, 1), touchAbs(touchCodeTrackingID, 1), touchAbs(touchCodePositionX, 300), touchAbs(touchCodePositionY, 400),
		touchBtn(1), touchSyn(),
	}
	if got := r.events(fd); !slices.Equal(got, down) {
		t.Errorf("down frame gave %s, want %s", touchEventsText(got), touchEventsText(down))
	}

	if err := r.serve(sb); err != nil {
		t.Fatalf("lift frame: %v", err)
	}
	lift := []evdev.Event{
		touchAbs(touchCodeSlot, 0), touchAbs(touchCodeTrackingID, -1),
		touchAbs(touchCodeSlot, 1), touchAbs(touchCodeTrackingID, -1),
		touchBtn(0), touchSyn(),
	}
	if got := r.events(fd); !slices.Equal(got, lift) {
		t.Errorf("lift frame gave %s, want %s", touchEventsText(got), touchEventsText(lift))
	}

	// A closed device gives BUSY again, and the frame goes nowhere.
	r.closeEvent(fd)
	err := r.serve(sb, touchContactOf(1, 1, 1))
	wantTouchCode(t, err, control.CodeBusy, true)
}

// TestInputTouchRefusesBadFrames verifies that a bad request gives
// INVALID_ARGUMENT, writes nothing, and leaves the state of the screen as it was.
func TestInputTouchRefusesBadFrames(t *testing.T) {
	r := newTouchRig(t)
	sb := &Sandbox{}
	clock := newTouchClock()
	sb.inputTouch.bucket.now = clock.Now

	// More contacts than slots fails before the guest opens.
	tooMany := make([]control.TouchContact, input.TouchSlots+1)
	for i := range tooMany {
		tooMany[i] = touchContactOf(uint32(i), 1, 1)
	}
	wantTouchCode(t, r.serve(sb, tooMany...), control.CodeInvalidArgument, false)
	if n := r.opened.Load(); n != 0 {
		t.Errorf("a request with %d contacts opened the guest %d times, want 0", len(tooMany), n)
	}
	// A request of any size meets the same limit.
	wantTouchCode(t, r.serve(sb, make([]control.TouchContact, 1<<16)...), control.CodeInvalidArgument, false)

	wantTouchCode(t, r.serve(sb), control.CodeBusy, true)
	fd := r.openEvent()

	for _, tc := range []struct {
		name     string
		contacts []control.TouchContact
	}{
		{"11 contacts", tooMany},
		{"a repeated ID", []control.TouchContact{touchContactOf(3, 1, 1), touchContactOf(3, 2, 2)}},
		{"x below 0", []control.TouchContact{touchContactOf(1, -1, 5)}},
		{"x above the maximum", []control.TouchContact{touchContactOf(1, 32768, 5)}},
		{"y below 0", []control.TouchContact{touchContactOf(1, 5, -1)}},
		{"y above the maximum", []control.TouchContact{touchContactOf(1, 5, 32768)}},
		{"the smallest int32", []control.TouchContact{touchContactOf(1, -1<<31, 0)}},
		{"a good contact and a bad one", []control.TouchContact{touchContactOf(1, 5, 5), touchContactOf(2, 32768, 5)}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			wantTouchCode(t, r.serve(sb, tc.contacts...), control.CodeInvalidArgument, false)
			if got := r.events(fd); len(got) != 0 {
				t.Errorf("the client read %s, want nothing", touchEventsText(got))
			}
		})
	}

	// The state stayed: the next good frame is the first contact, with tracking ID 0.
	if err := r.serve(sb, touchContactOf(1, 5, 5)); err != nil {
		t.Fatalf("good frame after the bad frames: %v", err)
	}
	want := []evdev.Event{touchAbs(touchCodeTrackingID, 0), touchAbs(touchCodePositionX, 5), touchAbs(touchCodePositionY, 5), touchBtn(1), touchSyn()}
	if got := r.events(fd); !slices.Equal(got, want) {
		t.Errorf("good frame gave %s, want %s", touchEventsText(got), touchEventsText(want))
	}
}

// touchWire serves sb on a loopback socket, as ServeControl does, and returns a client.
func touchWire(t *testing.T, sb *Sandbox) *control.Client {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	srv := control.NewServer(ln, control.ServerConfig{
		SandboxID:    "touch-wire",
		Token:        "secret",
		Capabilities: sb.ControlCapabilities(),
		Handler:      sb,
	})
	ctx, cancel := context.WithCancel(context.Background())
	go func() { _ = srv.Serve(ctx) }()
	t.Cleanup(func() {
		cancel()
		_ = srv.Close()
	})
	client, err := control.Dial(ctx, control.DialOptions{Endpoint: "tcp://" + ln.Addr().String(), Token: "secret"})
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	t.Cleanup(func() { _ = client.Close() })
	return client
}

// TestInputTouchControlWire sends input.touch through the control protocol to a
// sandbox that has no kernel. The capability list, the policy, the validation of the
// request, and the rate limit all act before the guest is needed.
func TestInputTouchControlWire(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	call := func(c *control.Client, params any) error {
		return c.Call(ctx, control.MethodInputTouch, params, nil)
	}

	t.Run("android devices", func(t *testing.T) {
		sb := &Sandbox{cfg: Config{AndroidDevices: true}}
		clock := newTouchClock()
		sb.inputTouch.bucket.now = clock.Now
		c := touchWire(t, sb)
		if !c.HasCapability(control.CapInputTouch) {
			t.Errorf("the client lacks %s: %v", control.CapInputTouch, c.Capabilities())
		}
		// Without a kernel, a good request reaches the guest and gets the kernel state.
		wantTouchCode(t, call(c, control.InputTouchRequest{Contacts: []control.TouchContact{touchContactOf(1, 5, 5)}}), control.CodeSandboxExiting, false)
		// No params at all is the empty frame.
		wantTouchCode(t, c.Call(ctx, control.MethodInputTouch, nil, nil), control.CodeSandboxExiting, false)
		wantTouchCode(t, call(c, map[string]any{"contacts": 5}), control.CodeInvalidArgument, false)
		wantTouchCode(t, call(c, map[string]any{"contacts": []map[string]any{{"id": 1, "x": int64(1) << 40, "y": 0}}}), control.CodeInvalidArgument, false)
		tooMany := make([]control.TouchContact, input.TouchSlots+1)
		wantTouchCode(t, call(c, control.InputTouchRequest{Contacts: tooMany}), control.CodeInvalidArgument, false)
		// A bad coordinate and a repeated ID fail before the guest is needed too.
		wantTouchCode(t, call(c, control.InputTouchRequest{Contacts: []control.TouchContact{touchContactOf(1, 32768, 0)}}), control.CodeInvalidArgument, false)
		wantTouchCode(t, call(c, control.InputTouchRequest{Contacts: []control.TouchContact{touchContactOf(3, 1, 1), touchContactOf(3, 2, 2)}}), control.CodeInvalidArgument, false)

		// Two requests passed the limit. A request that the decoder or the validation
		// refuses takes no token. 58 more empty the burst, and the next is refused.
		for range touchTestBurst - 2 {
			wantTouchCode(t, call(c, control.InputTouchRequest{}), control.CodeSandboxExiting, false)
		}
		wantTouchCode(t, call(c, control.InputTouchRequest{}), control.CodeLimitExceeded, true)
		clock.Advance(time.Second)
		wantTouchCode(t, call(c, control.InputTouchRequest{}), control.CodeSandboxExiting, false)
	})

	for _, tc := range []struct {
		name string
		cfg  Config
	}{
		{"no android devices", Config{}},
		{"read-only profile", Config{AndroidDevices: true, ControlPolicy: control.PolicyReadOnly}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := touchWire(t, &Sandbox{cfg: tc.cfg})
			if c.HasCapability(control.CapInputTouch) {
				t.Errorf("the client has %s: %v", control.CapInputTouch, c.Capabilities())
			}
			wantTouchCode(t, call(c, control.InputTouchRequest{}), control.CodeForbiddenByPolicy, false)
		})
	}
}

// TestInputTouchRefusesSandboxWithoutAndroidDevices verifies that the handler
// does not rely on the server alone: a call of HandleStream on a sandbox without
// Android devices gives UNSUPPORTED and makes no device.
func TestInputTouchRefusesSandboxWithoutAndroidDevices(t *testing.T) {
	sb := &Sandbox{}
	err := sb.handleInputTouch(context.Background(), nil, nil)
	wantTouchCode(t, err, control.CodeUnsupported, false)
	if sb.inputTouch.screen != nil {
		t.Errorf("a refused request made a screen")
	}
}

// touchTestFirstMinor is the minor of event0.
const touchTestFirstMinor = 64

// touchTestNode is the name of the node that makeNode makes.
const touchTestNode = "event0"

// nodeOp returns the path operation for /dev/input/name.
func (r *touchRig) nodeOp(name string) *vfs.PathOperation {
	return &vfs.PathOperation{Root: r.root, Start: r.root, Path: fspath.Parse("/dev/input/" + name)}
}

// inputDir makes /dev/input, as the init process of the guest does.
func (r *touchRig) inputDir() {
	r.t.Helper()
	if err := r.vfsObj.MkdirAllAt(r.guest().ctx, "/dev/input", r.root, r.creds, &vfs.MkdirOptions{Mode: 0o755}, true); err != nil {
		r.t.Fatalf("make /dev/input: %v", err)
	}
}

// credsOf returns the creds of the rig with the given owner. The node that a
// call creates gets this owner.
func (r *touchRig) credsOf(uid, gid uint32) *auth.Credentials {
	c := r.creds.Fork()
	c.EffectiveKUID, c.FilesystemKUID = auth.KUID(uid), auth.KUID(uid)
	c.EffectiveKGID, c.FilesystemKGID = auth.KGID(gid), auth.KGID(gid)
	return c
}

// makeNode makes a special file at /dev/input/event0 with the given mode, device
// numbers, and owner. It stands for a node that the guest left in the way.
func (r *touchRig) makeNode(mode linux.FileMode, major, minor, uid, gid uint32) {
	r.t.Helper()
	r.inputDir()
	err := r.vfsObj.MknodAt(r.guest().ctx, r.credsOf(uid, gid), r.nodeOp(touchTestNode), &vfs.MknodOptions{Mode: mode, DevMajor: major, DevMinor: minor})
	if err != nil {
		r.t.Fatalf("make the node %s: %v", touchTestNode, err)
	}
}

// wantTouchNode verifies that /dev/input/name is a character device with the
// major 13, the given minor, the owner root:input, and the mode 0660.
func wantTouchNode(t *testing.T, r *touchRig, name string, minor uint32) linux.Statx {
	t.Helper()
	st, err := r.node(name)
	if err != nil {
		t.Fatalf("stat of the node: %v", err)
	}
	if got, want := uint32(st.Mode), uint32(linux.S_IFCHR|0o660); got != want {
		t.Errorf("node mode = %#o, want %#o", got, want)
	}
	if st.UID != 0 || st.GID != touchTestGroup {
		t.Errorf("node owner = %d:%d, want 0:%d", st.UID, st.GID, touchTestGroup)
	}
	if st.RdevMajor != touchTestMajor || st.RdevMinor != minor {
		t.Errorf("node device = %d:%d, want %d:%d", st.RdevMajor, st.RdevMinor, touchTestMajor, minor)
	}
	return st
}

// TestInputTouchNodeIsCreatedWithFinalOwner verifies that the node has its final
// owner, group, and mode from the moment that it exists. The creator of the
// request has no CAP_CHOWN. A node that has the group of the creator at first and
// changes afterwards could not get the group input. The guest could open it
// with the wrong group in the gap between the two calls.
func TestInputTouchNodeIsCreatedWithFinalOwner(t *testing.T) {
	r := newTouchRig(t)
	noChown := r.creds.Fork()
	noChown.PermittedCaps &^= auth.CapabilitySetOf(linux.CAP_CHOWN)
	noChown.EffectiveCaps &^= auth.CapabilitySetOf(linux.CAP_CHOWN)
	r.creds = noChown
	sb := &Sandbox{}
	wantTouchCode(t, r.serve(sb), control.CodeBusy, true)
	wantTouchNode(t, r, r.event().EventName, r.event().Minor)
}

// TestInputTouchReplacesWrongNode verifies that a request replaces a node that has
// another type, other device numbers, another owner, or another mode. It keeps a
// node that matches, so the node of a guest that works stays the same file. A
// directory in the way is no node, and the request gives INTERNAL and keeps it.
func TestInputTouchReplacesWrongNode(t *testing.T) {
	const name = touchTestNode
	charDev := linux.FileMode(linux.S_IFCHR)
	for _, tc := range []struct {
		name  string
		setup func(r *touchRig)
		want  control.ErrorCode
	}{
		{"owner root:root, mode 0600", func(r *touchRig) {
			r.makeNode(charDev|0o600, touchTestMajor, touchTestFirstMinor, 0, 0)
		}, control.CodeBusy},
		{"group root, mode 0660", func(r *touchRig) {
			r.makeNode(charDev|0o660, touchTestMajor, touchTestFirstMinor, 0, 0)
		}, control.CodeBusy},
		{"group 1005", func(r *touchRig) {
			r.makeNode(charDev|0o660, touchTestMajor, touchTestFirstMinor, 0, touchTestGroup+1)
		}, control.CodeBusy},
		{"owner 1000", func(r *touchRig) {
			r.makeNode(charDev|0o660, touchTestMajor, touchTestFirstMinor, 1000, touchTestGroup)
		}, control.CodeBusy},
		{"mode 0666", func(r *touchRig) {
			r.makeNode(charDev|0o666, touchTestMajor, touchTestFirstMinor, 0, touchTestGroup)
		}, control.CodeBusy},
		{"another minor", func(r *touchRig) {
			r.makeNode(charDev|0o660, touchTestMajor, touchTestFirstMinor+1, 0, touchTestGroup)
		}, control.CodeBusy},
		{"another major", func(r *touchRig) {
			r.makeNode(charDev|0o660, 4, touchTestFirstMinor, 0, touchTestGroup)
		}, control.CodeBusy},
		{"a regular file", func(r *touchRig) {
			r.makeNode(linux.S_IFREG|0o660, 0, 0, 0, touchTestGroup)
		}, control.CodeBusy},
		{"a symbolic link", func(r *touchRig) {
			r.inputDir()
			if err := r.vfsObj.SymlinkAt(r.guest().ctx, r.creds, r.nodeOp(name), "/dev/null"); err != nil {
				t.Fatalf("make the link: %v", err)
			}
		}, control.CodeBusy},
		{"a directory", func(r *touchRig) {
			r.inputDir()
			if err := r.vfsObj.MkdirAt(r.guest().ctx, r.creds, r.nodeOp(name), &vfs.MkdirOptions{Mode: 0o755}); err != nil {
				t.Fatalf("make the directory: %v", err)
			}
		}, control.CodeInternal},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := newTouchRig(t)
			tc.setup(r)
			sb := &Sandbox{}
			// The first request makes event0, the node that tc.setup left in the way.
			err := r.serve(sb)
			wantTouchCode(t, err, tc.want, tc.want == control.CodeBusy)
			if tc.want == control.CodeInternal {
				st, statErr := r.node(name)
				if statErr != nil || uint32(st.Mode)&linux.S_IFMT != linux.S_IFDIR {
					t.Errorf("the directory in the way is gone: %+v, %v", st, statErr)
				}
				return
			}
			wantTouchNode(t, r, name, touchTestFirstMinor)
			// The next request finds the right node and keeps its inode.
			before, _ := r.node(name)
			wantTouchCode(t, r.serve(sb), control.CodeBusy, true)
			after := wantTouchNode(t, r, name, touchTestFirstMinor)
			if before.Ino != after.Ino {
				t.Errorf("a node that matches was replaced: inode %d, then %d", before.Ino, after.Ino)
			}
		})
	}
}

// TestInputTouchRefusesBadFramesBeforeTheBucket verifies that a frame with a bad
// coordinate or a repeated ID gives INVALID_ARGUMENT at once. The request takes no
// token and does not open the guest, also when the bucket is empty.
func TestInputTouchRefusesBadFramesBeforeTheBucket(t *testing.T) {
	r := newTouchRig(t)
	sb := &Sandbox{}
	clock := newTouchClock()
	sb.inputTouch.bucket.now = clock.Now
	bad := [][]control.TouchContact{
		{touchContactOf(3, 1, 1), touchContactOf(3, 2, 2)},
		{touchContactOf(1, -1, 5)},
		{touchContactOf(1, 32768, 5)},
		{touchContactOf(1, 5, -1)},
		{touchContactOf(1, 5, 32768)},
		{touchContactOf(1, -1<<31, 0)},
		{touchContactOf(1, 0, 1<<31-1)},
		{touchContactOf(1, 5, 5), touchContactOf(2, 32768, 5)},
	}
	// More requests than the burst: each one gives INVALID_ARGUMENT and takes no token.
	for round := range 10 {
		for i, contacts := range bad {
			if err := r.serve(sb, contacts...); touchProtoError(err) == nil || touchProtoError(err).Code != control.CodeInvalidArgument {
				t.Fatalf("round %d, frame %d: error = %v, want INVALID_ARGUMENT", round, i, err)
			}
		}
	}
	if n := r.opened.Load(); n != 0 {
		t.Errorf("bad frames opened the guest %d times, want 0", n)
	}
	if sb.inputTouch.screen != nil {
		t.Errorf("a bad frame made the touch screen")
	}
	// The whole burst is still there.
	n := 0
	for sb.inputTouch.bucket.allow() {
		n++
	}
	if n != touchTestBurst {
		t.Errorf("after the bad frames the bucket gives %d requests, want %d", n, touchTestBurst)
	}
	// With the bucket empty, a bad frame still gives INVALID_ARGUMENT, and a good one is limited.
	if err := r.serve(sb, bad[1]...); touchProtoError(err) == nil || touchProtoError(err).Code != control.CodeInvalidArgument {
		t.Errorf("bad frame with an empty bucket: error = %v, want INVALID_ARGUMENT", err)
	}
	wantTouchCode(t, r.serve(sb, touchContactOf(1, 5, 5)), control.CodeLimitExceeded, true)
}

// TestInputTouchConcurrentFirstRequestsMakeOneScreen sends the first requests of
// a sandbox from many goroutines at once. The sandbox must make one screen.
func TestInputTouchConcurrentFirstRequestsMakeOneScreen(t *testing.T) {
	if runtime.GOMAXPROCS(0) < 4 {
		prev := runtime.GOMAXPROCS(4)
		t.Cleanup(func() { runtime.GOMAXPROCS(prev) })
	}
	r := newTouchRig(t)
	sb := &Sandbox{}
	clock := newTouchClock()
	sb.inputTouch.bucket.now = clock.Now

	const requests = 32
	errs := make([]error, requests)
	start := make(chan struct{})
	var wg sync.WaitGroup
	for i := range requests {
		wg.Go(func() {
			<-start
			errs[i] = r.serve(sb)
		})
	}
	close(start)
	wg.Wait()

	if n := len(input.Of(r.vfsObj).Devices()); n != 1 {
		t.Errorf("%d concurrent first requests made %d devices, want 1", requests, n)
	}
	for i, err := range errs {
		if pe := touchProtoError(err); pe == nil || pe.Code != control.CodeBusy {
			t.Errorf("request %d: error = %v, want BUSY", i, err)
		}
	}
	wantTouchNode(t, r, r.event().EventName, r.event().Minor)
}

// TestInputTouchLimits verifies the limits of the wire format. The package control
// holds each limit once, and the numbers are the limits of the touch screen.
func TestInputTouchLimits(t *testing.T) {
	if control.TouchMaxContacts != 10 || control.TouchMaxCoordinate != 32767 {
		t.Errorf("the limits are %d contacts and the coordinate %d, want 10 and 32767", control.TouchMaxContacts, control.TouchMaxCoordinate)
	}
	if control.TouchMaxContacts != input.TouchSlots || control.TouchMaxCoordinate != input.TouchMax {
		t.Errorf("the limits of control differ from those of the device: %d and %d, %d and %d",
			control.TouchMaxContacts, input.TouchSlots, control.TouchMaxCoordinate, input.TouchMax)
	}
	// Each message names the limit that the request broke.
	r := newTouchRig(t)
	sb := &Sandbox{}
	tooMany := make([]control.TouchContact, control.TouchMaxContacts+1)
	for _, tc := range []struct {
		name     string
		contacts []control.TouchContact
		want     string
	}{
		{"too many contacts", tooMany, "at most 10 contacts"},
		{"x above the maximum", []control.TouchContact{touchContactOf(1, 32768, 0)}, "0 to 32767"},
		{"y below zero", []control.TouchContact{touchContactOf(1, 0, -1)}, "0 to 32767"},
		{"repeated ID", []control.TouchContact{touchContactOf(4, 1, 1), touchContactOf(4, 2, 2)}, "ID 4"},
	} {
		err := r.serve(sb, tc.contacts...)
		pe := touchProtoError(err)
		if pe == nil || pe.Code != control.CodeInvalidArgument || !strings.Contains(pe.Message, tc.want) {
			t.Errorf("%s: error = %v, want INVALID_ARGUMENT with %q in the message", tc.name, err, tc.want)
		}
	}
}

// TestInputTouchWaitHonorsContext verifies that a request that waits for an
// earlier request ends with its context. The earlier request stands for a request
// that sticks in the guest. A later request runs once the earlier request ends.
func TestInputTouchWaitHonorsContext(t *testing.T) {
	r := newTouchRig(t)
	sb := &Sandbox{}
	clock := newTouchClock()
	sb.inputTouch.bucket.now = clock.Now

	if err := sb.inputTouch.order.acquire(context.Background()); err != nil {
		t.Fatalf("acquire: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- sb.inputTouch.serve(ctx, nil, r.openGuest) }()
	select {
	case err := <-done:
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Errorf("error = %v, want the deadline of the context", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("a request still waits for the earlier request 10 s after its context ended")
	}
	if sb.inputTouch.screen != nil {
		t.Errorf("a request that gave up made the touch screen")
	}

	// A canceled context gives up at once, also when the order is free.
	sb.inputTouch.order.release()
	canceled, stop := context.WithCancel(context.Background())
	stop()
	if err := sb.inputTouch.serve(canceled, nil, r.openGuest); !errors.Is(err, context.Canceled) {
		t.Errorf("serve with a canceled context = %v, want context.Canceled", err)
	}
	if sb.inputTouch.screen != nil {
		t.Errorf("a canceled request made the touch screen")
	}
	wantTouchCode(t, r.serve(sb), control.CodeBusy, true)
}
