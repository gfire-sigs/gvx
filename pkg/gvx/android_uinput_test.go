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
	"bytes"
	"context"
	"runtime"
	"slices"
	"strconv"
	"sync"
	"testing"

	"z.gfire.dev/gvx/pkg/abi/linux"
	gvcontext "z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/sentry/arch"
	"z.gfire.dev/gvx/pkg/sentry/blockdev"
	"z.gfire.dev/gvx/pkg/sentry/devices/input"
	"z.gfire.dev/gvx/pkg/sentry/devices/loopdev"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
	"z.gfire.dev/gvx/pkg/usermem"
)

// The numbers of the input devices of an Android guest, measured on a Linux kernel.
const (
	androidUinputMinor     = 223
	androidInputMajor      = 13
	androidFirstEventMinor = 64
	androidEventMinors     = 32
)

// payloadFields splits the payload of an event into its fields.
func payloadFields(payload []byte) []string {
	var fields []string
	for f := range bytes.SplitSeq(bytes.TrimSuffix(payload, []byte{0}), []byte{0}) {
		fields = append(fields, string(f))
	}
	return fields
}

// TestAndroidExtensionRegistersInputDevices verifies that the option registers
// /dev/uinput and the 32 event minors, and that a sandbox without the option
// registers none of them. Both rows run the path of the boot: the sandbox binds
// its extensions from its Config, and then it attaches them to the kernel. The
// row without the option binds no extension, so nothing registers the devices.
func TestAndroidExtensionRegistersInputDevices(t *testing.T) {
	for _, tc := range []struct {
		name           string
		androidDevices bool
	}{
		{"option on registers the input devices", true},
		{"option off registers no input device", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			vfsObj, _, _ := newAndroidTestVFS(t)
			if err := registerKernelVFS(vfsObj, nil, tc.androidDevices); err != nil {
				t.Fatalf("registerKernelVFS: %v", err)
			}
			sb := &Sandbox{cfg: Config{AndroidDevices: tc.androidDevices}}
			if err := sb.openExtensions(context.Background()); err != nil {
				t.Fatalf("openExtensions: %v", err)
			}
			if err := sb.attachKernelExtensions(context.Background(), vfsObj); err != nil {
				t.Fatalf("attachKernelExtensions: %v", err)
			}
			if got := vfsObj.IsDeviceRegistered(vfs.CharDevice, androidMiscMajor, androidUinputMinor); got != tc.androidDevices {
				t.Errorf("10:223 is registered: %v, want %v", got, tc.androidDevices)
			}
			if got := deviceRegisteredAt(t, vfsObj, "uinput"); got != tc.androidDevices {
				t.Errorf("the path uinput is registered: %v, want %v", got, tc.androidDevices)
			}
			for minor := uint32(androidFirstEventMinor); minor < androidFirstEventMinor+androidEventMinors; minor++ {
				if got := vfsObj.IsDeviceRegistered(vfs.CharDevice, androidInputMajor, minor); got != tc.androidDevices {
					t.Errorf("13:%d is registered: %v, want %v", minor, got, tc.androidDevices)
				}
			}
			// The minors next to the 32 event minors belong to other devices.
			for _, minor := range []uint32{androidFirstEventMinor - 1, androidFirstEventMinor + androidEventMinors} {
				if vfsObj.IsDeviceRegistered(vfs.CharDevice, androidInputMajor, minor) {
					t.Errorf("13:%d is registered, want it free", minor)
				}
			}
		})
	}
}

// TestUeventSendFieldsAppendsSeqnum verifies the bytes of an event that the
// sender builds from a list of fields. It also verifies that the same counter
// serves sendFields and the disk events.
func TestUeventSendFieldsAppendsSeqnum(t *testing.T) {
	var payloads [][]byte
	s := newUeventSenderEmit(func(_ gvcontext.Context, payload []byte) func(gvcontext.Context) {
		payloads = append(payloads, payload)
		return nil
	})
	fields := []string{"add@/devices/virtual/input/input0", "ACTION=add"}
	s.sendFields(nil, fields)
	s.sendFields(nil, []string{"remove@/devices/virtual/input/input0"})
	want := []string{
		"add@/devices/virtual/input/input0\x00ACTION=add\x00SEQNUM=1001\x00",
		"remove@/devices/virtual/input/input0\x00SEQNUM=1002\x00",
	}
	if len(payloads) != len(want) {
		t.Fatalf("sent %d events, want %d", len(payloads), len(want))
	}
	for i := range want {
		if string(payloads[i]) != want[i] {
			t.Errorf("event %d = %q, want %q", i, payloads[i], want[i])
		}
	}
	if len(fields) != 2 {
		t.Errorf("sendFields changed the list of the caller: %q", fields)
	}
	if got := s.nextSeqnum(); got != 1003 {
		t.Errorf("sequence number after two events = %d, want 1003", got)
	}
}

// TestUeventSendersKeepSeqnumInEmitOrder calls send and sendFields from several
// goroutines at once. The delivery function must see the SEQNUM values in the
// order of its calls, and the values must run from 1001 without a gap. A sender
// that releases its mutex before the delivery lets another goroutine deliver first.
// The test runs with at least 4 threads, so that the goroutines run in parallel.
func TestUeventSendersKeepSeqnumInEmitOrder(t *testing.T) {
	if runtime.GOMAXPROCS(0) < 4 {
		prev := runtime.GOMAXPROCS(4)
		t.Cleanup(func() { runtime.GOMAXPROCS(prev) })
	}
	vfsObj, sctx, _ := newAndroidTestVFS(t)
	if _, err := loopdev.Register(vfsObj); err != nil {
		t.Fatalf("loopdev.Register: %v", err)
	}
	disk := blockdev.Of(vfsObj).Find("loop0")
	if disk == nil {
		t.Fatal("loop0 is not a named disk after loopdev.Register")
	}

	var mu sync.Mutex
	var seqs []uint64
	var bad []string
	s := newUeventSenderEmit(func(_ gvcontext.Context, payload []byte) func(gvcontext.Context) {
		// A goroutine that delivers out of turn shows when another goroutine runs here.
		runtime.Gosched()
		seq, ok := seqnumOf(payload)
		mu.Lock()
		defer mu.Unlock()
		if !ok {
			bad = append(bad, string(payload))
		}
		seqs = append(seqs, seq)
		return nil
	})

	const procs, rounds = 8, 300
	fields := []string{"add@/devices/virtual/input/input0", "ACTION=add"}
	var wg sync.WaitGroup
	for i := range procs {
		wg.Go(func() {
			for range rounds {
				if i%2 == 0 {
					s.send(sctx, disk, "add")
				} else {
					s.sendFields(sctx, fields)
				}
			}
		})
	}
	wg.Wait()

	mu.Lock()
	defer mu.Unlock()
	if len(bad) != 0 {
		t.Fatalf("%d events have no decimal SEQNUM, the first is %q", len(bad), bad[0])
	}
	if want := procs * rounds; len(seqs) != want {
		t.Fatalf("delivered %d events, want %d", len(seqs), want)
	}
	for i, seq := range seqs {
		if want := uint64(ueventSeqnumBase + 1 + i); seq != want {
			t.Fatalf("delivery %d has SEQNUM %d, want %d", i, seq, want)
		}
	}
}

// The ioctl numbers of /dev/uinput that the tests of this file use.
const (
	uinputSetEvbit   = 0x40045564
	uinputSetKeybit  = 0x40045565
	uinputDevSetup   = 0x405c5503
	uinputDevCreate  = 0x5501
	uinputDevDestroy = 0x5502
	// uinputSetupAddr is the address of the argument of the device setup in the
	// guest memory of the rig.
	uinputSetupAddr = 0x100
)

// androidInputRig is a sandbox VFS with the Android extension attached and an
// open /dev/uinput. The extension sends its events to the rig, which keeps the
// payloads. The guest memory of the rig is a byte slice.
type androidInputRig struct {
	t      *testing.T
	vfsObj *vfs.VirtualFilesystem
	sctx   gvcontext.Context
	fd     *vfs.FileDescription
	mem    *usermem.BytesIO

	mu       sync.Mutex
	payloads [][]byte
}

// newAndroidInputRig attaches the Android extension to a new VFS, as the boot
// does, and opens /dev/uinput in it.
func newAndroidInputRig(t *testing.T) *androidInputRig {
	t.Helper()
	vfsObj, sctx, creds := newAndroidTestVFS(t)
	if err := registerKernelVFS(vfsObj, nil, true); err != nil {
		t.Fatalf("registerKernelVFS: %v", err)
	}
	r := &androidInputRig{t: t, vfsObj: vfsObj, sctx: sctx, mem: &usermem.BytesIO{Bytes: make([]byte, 4096)}}
	// The extension makes the one sender of the sandbox in AttachKernel. The test
	// replaces its delivery function before the attach, so the payloads stay in the test.
	bound := bindAndroidTestExtension(t)
	bound.emit = func(_ gvcontext.Context, payload []byte) func(gvcontext.Context) {
		r.mu.Lock()
		defer r.mu.Unlock()
		r.payloads = append(r.payloads, payload)
		return nil
	}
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
	r.fd, err = vfsObj.OpenDeviceSpecialFile(sctx, root.Mount(), root.Dentry(), vfs.CharDevice, androidMiscMajor, androidUinputMinor, &vfs.OpenOptions{Flags: linux.O_RDWR})
	if err != nil {
		t.Fatalf("open of /dev/uinput: %v", err)
	}
	// Registered last, so it runs first: the release of the file sends its events
	// before the mount goes.
	t.Cleanup(func() { r.fd.DecRef(sctx) })
	return r
}

// ioctl runs a call on /dev/uinput. The address of an argument is its offset in
// the guest memory of the rig.
func (r *androidInputRig) ioctl(cmd uint32, arg uintptr) {
	r.t.Helper()
	if _, err := r.fd.Ioctl(r.sctx, r.mem, 0, arch.SyscallArguments{{}, {Value: uintptr(cmd)}, {Value: arg}}); err != nil {
		r.t.Fatalf("ioctl %#x: %v", cmd, err)
	}
}

// setUp makes the setup calls of a device of one key with the given name.
func (r *androidInputRig) setUp(name string) {
	r.t.Helper()
	r.ioctl(uinputSetEvbit, 1)
	r.ioctl(uinputSetKeybit, 0x1e)
	// The setup holds 8 bytes of IDs, then the name of 80 bytes.
	clear(r.mem.Bytes[uinputSetupAddr : uinputSetupAddr+92])
	copy(r.mem.Bytes[uinputSetupAddr+8:], name)
	r.ioctl(uinputDevSetup, uinputSetupAddr)
}

// events returns the payloads that the sandbox sent so far.
func (r *androidInputRig) events() [][]byte {
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.Clone(r.payloads)
}

// TestUeventSeqnumIsSharedByDisksAndInputDevices attaches the Android extension
// and sends the events of a loop disk and of an input device through the real
// calls. All events carry one sequence of SEQNUM values, in the order of the
// sends. The input device comes from a real open of /dev/uinput.
func TestUeventSeqnumIsSharedByDisksAndInputDevices(t *testing.T) {
	r := newAndroidInputRig(t)
	disks := blockdev.Of(r.vfsObj)
	loop0 := disks.Find("loop0")
	if loop0 == nil {
		t.Fatal("loop0 is not a named disk")
	}
	r.setUp("shared sequence")

	disks.SendEvent(r.sctx, loop0, "add")
	r.ioctl(uinputDevCreate, 0)
	disks.SendEvent(r.sctx, loop0, "remove")
	r.ioctl(uinputDevDestroy, 0)

	// Each event: its first field, and its SUBSYSTEM field.
	wantHead := []string{
		"add@/devices/virtual/block/loop0",
		"add@/devices/virtual/input/input0",
		"add@/devices/virtual/input/input0/event0",
		"remove@/devices/virtual/block/loop0",
		"remove@/devices/virtual/input/input0/event0",
		"remove@/devices/virtual/input/input0",
	}
	wantSubsystem := []string{"block", "input", "input", "block", "input", "input"}
	payloads := r.events()
	if len(payloads) != len(wantHead) {
		t.Fatalf("sent %d events, want %d", len(payloads), len(wantHead))
	}
	for i, p := range payloads {
		fields := payloadFields(p)
		if fields[0] != wantHead[i] {
			t.Errorf("event %d starts with %q, want %q", i, fields[0], wantHead[i])
		}
		if !slices.Contains(fields, "SUBSYSTEM="+wantSubsystem[i]) {
			t.Errorf("event %d has the fields %q, want SUBSYSTEM=%s", i, fields, wantSubsystem[i])
		}
		seq, ok := seqnumOf(p)
		if !ok || seq != uint64(ueventSeqnumBase+1+i) {
			t.Errorf("event %d has SEQNUM %d (found %v), want %d", i, seq, ok, ueventSeqnumBase+1+i)
		}
		if last := fields[len(fields)-1]; last != "SEQNUM="+strconv.FormatUint(seq, 10) {
			t.Errorf("event %d does not end with its SEQNUM field: %q", i, fields)
		}
	}
}

// TestUeventInputSequenceIsPerSandbox runs two sandboxes in one process. Each
// sandbox counts its own events from 1001, and the input device of one sandbox
// is not in the table of the other.
func TestUeventInputSequenceIsPerSandbox(t *testing.T) {
	a, b := newAndroidInputRig(t), newAndroidInputRig(t)
	a.setUp("sandbox a")
	b.setUp("sandbox b")
	a.ioctl(uinputDevCreate, 0)
	// The two events of the first sandbox come before the events of the second one.
	b.ioctl(uinputDevCreate, 0)
	a.ioctl(uinputDevDestroy, 0)

	// The destroy call of the first sandbox removed its device only.
	if got := input.Of(a.vfsObj).Devices(); len(got) != 0 {
		t.Errorf("the table of the first sandbox holds %d devices, want 0", len(got))
	}
	if got := input.Of(b.vfsObj).Devices(); len(got) != 1 || got[0].Caps.Name != "sandbox b" || got[0].InputName != "input0" {
		t.Errorf("the table of the second sandbox holds %+v, want its device input0", got)
	}
	for _, tc := range []struct {
		name string
		rig  *androidInputRig
		want []string
	}{
		{"first sandbox", a, []string{"add@/devices/virtual/input/input0", "add@/devices/virtual/input/input0/event0", "remove@/devices/virtual/input/input0/event0", "remove@/devices/virtual/input/input0"}},
		{"second sandbox", b, []string{"add@/devices/virtual/input/input0", "add@/devices/virtual/input/input0/event0"}},
	} {
		payloads := tc.rig.events()
		if len(payloads) != len(tc.want) {
			t.Fatalf("%s sent %d events, want %d", tc.name, len(payloads), len(tc.want))
		}
		for i, p := range payloads {
			if got := payloadFields(p)[0]; got != tc.want[i] {
				t.Errorf("%s: event %d starts with %q, want %q", tc.name, i, got, tc.want[i])
			}
			// Each sandbox starts at 1001, whatever the other sandbox sent.
			if seq, ok := seqnumOf(p); !ok || seq != uint64(ueventSeqnumBase+1+i) {
				t.Errorf("%s: event %d has SEQNUM %d (found %v), want %d", tc.name, i, seq, ok, ueventSeqnumBase+1+i)
			}
		}
	}
}
