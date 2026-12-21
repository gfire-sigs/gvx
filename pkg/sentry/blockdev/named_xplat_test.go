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

package blockdev

import (
	"bytes"
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

	gvcontext "z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/state"
)

// deviceNames returns the names of the disks of r, in order.
func deviceNames(r *Registry) []string {
	var names []string
	for _, d := range r.Devices() {
		names = append(names, d.Name)
	}
	return names
}

// mustAdd adds a virtio disk with new counters and fails the test on an error.
func mustAdd(t *testing.T, r *Registry) *Device {
	t.Helper()
	d, err := r.Add(Options{Stats: NewStats(nil)})
	if err != nil {
		t.Fatalf("Add: %v", err)
	}
	return d
}

// mustAddNamed calls AddNamed and fails the test on an error.
func mustAddNamed(t *testing.T, r *Registry, opts NamedOptions) *Device {
	t.Helper()
	d, err := r.AddNamed(opts)
	if err != nil {
		t.Fatalf("AddNamed(%q): %v", opts.Name, err)
	}
	return d
}

func TestNamedDiskNamesAndNumbers(t *testing.T) {
	var r Registry
	loop0 := mustAddNamed(t, &r, NamedOptions{Name: "loop0", Major: 7, Minor: 0, Order: 0})
	loop1 := mustAddNamed(t, &r, NamedOptions{Name: "loop1", Major: 7, Minor: 1, Order: 1})

	for _, tc := range []struct {
		d            *Device
		name         string
		major, minor uint32
	}{
		{loop0, "loop0", 7, 0},
		{loop1, "loop1", 7, 1},
	} {
		if tc.d.Name != tc.name || tc.d.Major != tc.major || tc.d.Minor != tc.minor {
			t.Errorf("disk = %s %d:%d, want %s %d:%d", tc.d.Name, tc.d.Major, tc.d.Minor, tc.name, tc.major, tc.minor)
		}
		if !tc.d.Named() {
			t.Errorf("%s.Named() = false, want true", tc.name)
		}
		if tc.d.Stats == nil {
			t.Errorf("%s.Stats = nil, want new counters", tc.name)
		}
	}
	if got := r.Find("loop1"); got != loop1 {
		t.Errorf("Find(loop1) = %p, want %p", got, loop1)
	}
	if got, want := deviceNames(&r), []string{"loop0", "loop1"}; !slices.Equal(got, want) {
		t.Errorf("Devices = %v, want %v", got, want)
	}
}

func TestNamedOrderFollowsVirtioDisks(t *testing.T) {
	want := []string{"vda", "loop0", "loop1"}

	// The named disks are added in reverse order, and the virtio disk last.
	var reversed Registry
	mustAddNamed(t, &reversed, NamedOptions{Name: "loop1", Major: 7, Minor: 1, Order: 1})
	mustAddNamed(t, &reversed, NamedOptions{Name: "loop0", Major: 7, Minor: 0, Order: 0})
	mustAdd(t, &reversed)
	if got := deviceNames(&reversed); !slices.Equal(got, want) {
		t.Errorf("Devices after the reverse adds = %v, want %v", got, want)
	}

	// The same disks added in forward order give the same list.
	var forward Registry
	mustAdd(t, &forward)
	mustAddNamed(t, &forward, NamedOptions{Name: "loop0", Major: 7, Minor: 0, Order: 0})
	mustAddNamed(t, &forward, NamedOptions{Name: "loop1", Major: 7, Minor: 1, Order: 1})
	if got := deviceNames(&forward); !slices.Equal(got, want) {
		t.Errorf("Devices after the forward adds = %v, want %v", got, want)
	}
}

func TestNamedDuplicatesReturnErrExist(t *testing.T) {
	var r Registry
	mustAdd(t, &r)
	mustAddNamed(t, &r, NamedOptions{Name: "loop0", Major: 7, Minor: 0})

	for _, tc := range []struct {
		name string
		opts NamedOptions
	}{
		{"same name", NamedOptions{Name: "loop0", Major: 7, Minor: 5}},
		{"same number with another name", NamedOptions{Name: "loop2", Major: 7, Minor: 0}},
		{"name of a virtio disk", NamedOptions{Name: "vda", Major: 7, Minor: 9}},
		{"number of a virtio disk", NamedOptions{Name: "loop3", Major: 254, Minor: 0}},
	} {
		before := len(r.Devices())
		_, err := r.AddNamed(tc.opts)
		if !errors.Is(err, ErrExist) {
			t.Errorf("%s: AddNamed error = %v, want ErrExist", tc.name, err)
		}
		if got := len(r.Devices()); got != before {
			t.Errorf("%s: %d disks after the failed call, want %d", tc.name, got, before)
		}
	}
}

func TestNamedInvalidOptions(t *testing.T) {
	for _, tc := range []struct {
		name    string
		opts    NamedOptions
		wantErr bool
	}{
		{"empty name", NamedOptions{Name: "", Major: 7, Minor: 0}, true},
		{"name of 32 bytes", NamedOptions{Name: strings.Repeat("a", 32), Major: 7, Minor: 1}, true},
		{"name with a slash", NamedOptions{Name: "loop/0", Major: 7, Minor: 2}, true},
		{"order of -1", NamedOptions{Name: "loop3", Major: 7, Minor: 3, Order: -1}, true},
		{"order of 1<<20", NamedOptions{Name: "loop4", Major: 7, Minor: 4, Order: 1 << 20}, true},
		{"name of 31 bytes", NamedOptions{Name: strings.Repeat("b", 31), Major: 7, Minor: 5}, false},
		{"largest order", NamedOptions{Name: "loop6", Major: 7, Minor: 6, Order: 1<<20 - 1}, false},
	} {
		var r Registry
		_, err := r.AddNamed(tc.opts)
		if got := err != nil; got != tc.wantErr {
			t.Errorf("%s: AddNamed error = %v, want an error: %t", tc.name, err, tc.wantErr)
		}
		if tc.wantErr && len(r.Devices()) != 0 {
			t.Errorf("%s: %d disks after the failed call, want 0", tc.name, len(r.Devices()))
		}
	}
}

func TestNamedAddAfterAddNamed(t *testing.T) {
	var r Registry
	mustAddNamed(t, &r, NamedOptions{Name: "loop0", Major: 7, Minor: 0})

	// The named disk takes no virtio index.
	vda := mustAdd(t, &r)
	vdb := mustAdd(t, &r)
	if vda.Name != "vda" || vda.Minor != 0 {
		t.Errorf("first Add = %s %d, want vda 0", vda.Name, vda.Minor)
	}
	if vdb.Name != "vdb" || vdb.Minor != 16 {
		t.Errorf("second Add = %s %d, want vdb 16", vdb.Name, vdb.Minor)
	}

	// After Remove of vda, the lowest free index is 0 again.
	r.Remove(vda)
	again := mustAdd(t, &r)
	if again.Name != "vda" || again.Minor != 0 {
		t.Errorf("Add after Remove = %s %d, want vda 0", again.Name, again.Minor)
	}
	if got, want := deviceNames(&r), []string{"vda", "vdb", "loop0"}; !slices.Equal(got, want) {
		t.Errorf("Devices = %v, want %v", got, want)
	}
}

func TestNamedRemoveThenAddSameName(t *testing.T) {
	var r Registry
	loop0 := mustAddNamed(t, &r, NamedOptions{Name: "loop0", Major: 7, Minor: 0})
	r.Remove(loop0)
	if got := r.Find("loop0"); got != nil {
		t.Fatalf("Find(loop0) after Remove = %v, want nil", got)
	}
	again := mustAddNamed(t, &r, NamedOptions{Name: "loop0", Major: 7, Minor: 0})
	if got := r.Find("loop0"); got != again {
		t.Errorf("Find(loop0) = %p, want the new disk %p", got, again)
	}
	if got, want := deviceNames(&r), []string{"loop0"}; !slices.Equal(got, want) {
		t.Errorf("Devices = %v, want %v", got, want)
	}
}

func TestNamedCapacityAndReadOnlyFollowFunctions(t *testing.T) {
	var r Registry
	sectors := uint64(8)
	readOnly := false
	loop0 := mustAddNamed(t, &r, NamedOptions{
		Name:     "loop0",
		Major:    7,
		Minor:    0,
		Sectors:  func() uint64 { return sectors },
		ReadOnly: func() bool { return readOnly },
	})
	if got := loop0.Sectors(); got != 8 {
		t.Fatalf("Sectors = %d, want 8", got)
	}
	sectors = 16
	if got := loop0.Sectors(); got != 16 {
		t.Errorf("Sectors after the change = %d, want 16", got)
	}
	if loop0.IsReadOnly() {
		t.Errorf("IsReadOnly = true, want false")
	}
	readOnly = true
	if !loop0.IsReadOnly() {
		t.Errorf("IsReadOnly after the change = false, want true")
	}

	// A virtio disk keeps its static capacity and its ReadOnly field.
	vda, err := r.Add(Options{Stats: NewStats(nil), SectorsCount: 2048, ReadOnly: true})
	if err != nil {
		t.Fatalf("Add: %v", err)
	}
	if got := vda.Sectors(); got != 2048 {
		t.Errorf("vda Sectors = %d, want 2048", got)
	}
	if !vda.IsReadOnly() || vda.Named() {
		t.Errorf("vda IsReadOnly = %t, Named = %t, want true and false", vda.IsReadOnly(), vda.Named())
	}

	// A named disk without functions has no capacity and is writable.
	bare := mustAddNamed(t, &r, NamedOptions{Name: "loop1", Major: 7, Minor: 1})
	if got := bare.Sectors(); got != 0 {
		t.Errorf("bare Sectors = %d, want 0", got)
	}
	if bare.IsReadOnly() {
		t.Errorf("bare IsReadOnly = true, want false")
	}
}

func TestNamedEventSender(t *testing.T) {
	ctx := gvcontext.Background()
	var r Registry
	loop0 := mustAddNamed(t, &r, NamedOptions{Name: "loop0", Major: 7, Minor: 0})

	// Without a sender, SendEvent does nothing and returns.
	r.SendEvent(ctx, loop0, "add")

	type event struct {
		d      *Device
		action string
		disks  int
	}
	var events []event
	r.SetEventSender(func(_ gvcontext.Context, d *Device, action string) {
		// The sender runs with no lock of r held, so it can read the disks.
		events = append(events, event{d, action, len(r.Devices())})
	})
	r.SendEvent(ctx, loop0, "add")
	if len(events) != 1 || events[0].d != loop0 || events[0].action != "add" {
		t.Fatalf("events = %+v, want one add event for loop0", events)
	}
	if events[0].disks != 1 {
		t.Errorf("the sender saw %d disks, want 1", events[0].disks)
	}

	// A nil disk sends nothing.
	r.SendEvent(ctx, nil, "add")
	if len(events) != 1 {
		t.Errorf("a nil disk sent an event: %d events, want 1", len(events))
	}

	// After SetEventSender(nil), no event is sent.
	r.SetEventSender(nil)
	r.SendEvent(ctx, loop0, "remove")
	if len(events) != 1 {
		t.Errorf("after SetEventSender(nil) there are %d events, want 1", len(events))
	}
}

func TestNamedSenderIsPerRegistry(t *testing.T) {
	ctx := gvcontext.Background()
	var r1, r2 Registry
	d1 := mustAddNamed(t, &r1, NamedOptions{Name: "loop0", Major: 7, Minor: 0})
	d2 := mustAddNamed(t, &r2, NamedOptions{Name: "loop0", Major: 7, Minor: 0})

	var calls1, calls2 int
	r1.SetEventSender(func(gvcontext.Context, *Device, string) { calls1++ })

	// r2 has no sender, so its event does nothing.
	r2.SendEvent(ctx, d2, "add")
	r1.SendEvent(ctx, d1, "add")
	if calls1 != 1 {
		t.Fatalf("r1 sender calls = %d, want 1", calls1)
	}

	r2.SetEventSender(func(gvcontext.Context, *Device, string) { calls2++ })
	r1.SendEvent(ctx, d1, "change")
	r2.SendEvent(ctx, d2, "change")
	if calls1 != 2 || calls2 != 1 {
		t.Errorf("sender calls = %d and %d, want 2 and 1", calls1, calls2)
	}

	// A disk of r1 is not in r2.
	mustAddNamed(t, &r1, NamedOptions{Name: "loop1", Major: 7, Minor: 1, Order: 1})
	if got := r2.Find("loop1"); got != nil {
		t.Errorf("r2.Find(loop1) = %v, want nil", got)
	}
	if got, want := deviceNames(&r2), []string{"loop0"}; !slices.Equal(got, want) {
		t.Errorf("r2 Devices = %v, want %v", got, want)
	}
}

func TestNamedSaveAndRestore(t *testing.T) {
	ctx := context.Background()
	var reg Registry
	mustAdd(t, &reg)
	mustAddNamed(t, &reg, NamedOptions{
		Name:    "loop0",
		Major:   7,
		Minor:   0,
		Sectors: func() uint64 { return 8 },
	})

	var buf bytes.Buffer
	if _, err := state.Save(ctx, &buf, &reg); err != nil {
		t.Fatalf("state.Save Registry: %v", err)
	}
	var restored Registry
	if _, err := state.Load(ctx, bytes.NewReader(buf.Bytes()), &restored); err != nil {
		t.Fatalf("state.Load Registry: %v", err)
	}

	// The named disk is dropped on restore, so only the virtio disk remains.
	if got, want := deviceNames(&restored), []string{"vda"}; !slices.Equal(got, want) {
		t.Fatalf("restored Devices = %v, want %v", got, want)
	}
	if got := restored.Find("loop0"); got != nil {
		t.Errorf("restored Find(loop0) = %v, want nil", got)
	}
	added := mustAdd(t, &restored)
	if added.Name != "vdb" || added.Minor != 16 {
		t.Errorf("Add after restore = %s %d, want vdb 16", added.Name, added.Minor)
	}
}

// namedIOAccountant keeps the last block I/O event that a registry forwards.
type namedIOAccountant struct {
	calls        int
	major, minor uint32
	op           Op
	bytes, ios   uint64
}

// AccountIO implements IOAccountant. It counts the calls and keeps the last
// event.
func (a *namedIOAccountant) AccountIO(_ gvcontext.Context, major, minor uint32, op Op, bytes, ios uint64) {
	a.calls++
	a.major, a.minor, a.op, a.bytes, a.ios = major, minor, op, bytes, ios
}

func TestNamedAddSkipsNamedIndex(t *testing.T) {
	// A named disk that uses the name vda makes Add skip index 0.
	var r Registry
	named := mustAddNamed(t, &r, NamedOptions{Name: "vda", Major: 7, Minor: 9})
	virtio := mustAdd(t, &r)
	if virtio.Name != "vdb" || virtio.Major != Major || virtio.Minor != 16 {
		t.Errorf("Add with a named vda = %s %d:%d, want vdb %d:16", virtio.Name, virtio.Major, virtio.Minor, Major)
	}

	// After Remove of the named disk, index 0 is the lowest free index again.
	r.Remove(named)
	again := mustAdd(t, &r)
	if again.Name != "vda" || again.Minor != 0 {
		t.Errorf("Add after Remove of the named vda = %s %d, want vda 0", again.Name, again.Minor)
	}

	// A named disk that uses the number 254:0 makes Add skip index 0 too.
	var byNumber Registry
	mustAddNamed(t, &byNumber, NamedOptions{Name: "x", Major: Major, Minor: 0})
	skipped := mustAdd(t, &byNumber)
	if skipped.Name != "vdb" || skipped.Major != Major || skipped.Minor != 16 {
		t.Errorf("Add with a named 254:0 = %s %d:%d, want vdb %d:16", skipped.Name, skipped.Major, skipped.Minor, Major)
	}
}

func TestNamedStatsAccountIOReachesAccountant(t *testing.T) {
	ctx := gvcontext.Background()
	for _, tc := range []struct {
		name  string
		stats *Stats
	}{
		{"own stats", NewStats(nil)},
		{"nil stats", nil},
	} {
		var r Registry
		acc := &namedIOAccountant{}
		r.SetIOAccountant(acc)
		d := mustAddNamed(t, &r, NamedOptions{Name: "loop0", Major: 7, Minor: 0, Stats: tc.stats})
		if tc.stats != nil && d.Stats != tc.stats {
			t.Fatalf("%s: d.Stats = %p, want the given Stats %p", tc.name, d.Stats, tc.stats)
		}
		if d.Stats == nil {
			t.Fatalf("%s: d.Stats = nil, want counters", tc.name)
		}
		d.Stats.AccountIO(ctx, Read, 4096, 1)
		if acc.calls != 1 || acc.major != 7 || acc.minor != 0 || acc.op != Read || acc.bytes != 4096 || acc.ios != 1 {
			t.Errorf("%s: accountant got %d calls, %d:%d, op %d, %d bytes, %d ios; want one call for 7:0, Read, 4096 bytes, 1 io", tc.name, acc.calls, acc.major, acc.minor, acc.op, acc.bytes, acc.ios)
		}
	}
}

// TestNamedBackingFunctionsReachTheDisk verifies that the backing functions of a
// named disk give the state of the disk. A disk without them has no backing file
// and no path.
func TestNamedBackingFunctionsReachTheDisk(t *testing.T) {
	var r Registry
	want := BackingInfo{Offset: 4096, SizeLimit: 1024, AutoClear: true, DirectIO: true}
	loop0 := mustAddNamed(t, &r, NamedOptions{
		Name:        "loop0",
		Major:       7,
		Minor:       0,
		Backing:     func() (BackingInfo, bool) { return want, true },
		BackingPath: func(gvcontext.Context) (string, error) { return "/a b/c.img", nil },
	})
	got, ok := loop0.Backing()
	if !ok || got != want {
		t.Fatalf("Backing() = %+v, %v; want %+v, true", got, ok, want)
	}
	path, err := loop0.BackingPath(gvcontext.Background())
	if err != nil || path != "/a b/c.img" {
		t.Fatalf("BackingPath() = %q, %v; want %q, nil", path, err, "/a b/c.img")
	}

	loop1 := mustAddNamed(t, &r, NamedOptions{Name: "loop1", Major: 7, Minor: 1})
	if _, ok := loop1.Backing(); ok {
		t.Fatalf("Backing() of a disk without the function = true, want false")
	}
	if path, err := loop1.BackingPath(gvcontext.Background()); path != "" || err != nil {
		t.Fatalf("BackingPath() of a disk without the function = %q, %v; want empty, nil", path, err)
	}
}
