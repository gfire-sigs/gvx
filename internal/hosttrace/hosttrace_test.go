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

package hosttrace

import (
	"bytes"
	"errors"
	"math/rand"
	"os"
	"path/filepath"
	"testing"
)

// The tests give each write one byte at its own offset, so the content of a
// file after a loss of power names the writes that survived.

func write(f *File, off int64) {
	f.Begin(Write, off, 0, []byte{'w'}).End(false, nil)
}

func barrier(f *File) { f.Begin(Barrier, 0, 0, nil).End(false, nil) }

func flush(f *File) { f.Begin(Sync, 0, 0, nil).End(false, nil) }

// has reports whether the write at off survived in the image.
func has(image []byte, off int64) bool {
	return int64(len(image)) > off && image[off] == 'w'
}

// outcomes runs many losses of power at the end of the log. It returns the
// set of survivor patterns: bit i is set when the write of probes[i] is
// there.
func outcomes(l *Log, probes ...func(map[string][]byte) bool) map[int]bool {
	at := l.Now()
	seen := make(map[int]bool)
	pattern := func(images map[string][]byte) int {
		p := 0
		for i, probe := range probes {
			if probe(images) {
				p |= 1 << i
			}
		}
		return p
	}
	seen[pattern(l.PowerLoss(Loss{At: at}))] = true
	for seed := range int64(400) {
		for _, sectors := range []bool{false, true} {
			seen[pattern(l.PowerLoss(Loss{At: at, Rand: rand.New(rand.NewSource(seed)), Keep: 0.5, Sectors: sectors}))] = true
		}
	}
	return seen
}

func at(name string, off int64) func(map[string][]byte) bool {
	return func(images map[string][]byte) bool { return has(images[name], off) }
}

func wantOutcomes(t *testing.T, got map[int]bool, want ...int) {
	t.Helper()
	wantSet := make(map[int]bool)
	for _, w := range want {
		wantSet[w] = true
	}
	for p := range got {
		if !wantSet[p] {
			t.Errorf("a loss of power left the pattern %02b, which the host cannot leave", p)
		}
	}
	for p := range wantSet {
		if !got[p] {
			t.Errorf("no loss of power left the pattern %02b, which the host can leave", p)
		}
	}
}

func TestWriteWithoutAFlushCanBeLost(t *testing.T) {
	var l Log
	f := l.NewFile("a", nil)
	write(f, 0)
	if images := l.PowerLoss(Loss{At: l.Now()}); has(images["a"], 0) {
		t.Fatalf("the image without extra writes holds a write that no flush covered")
	}
	wantOutcomes(t, outcomes(&l, at("a", 0)), 0, 1)
}

func TestFlushMakesTheEarlierWritesDurable(t *testing.T) {
	var l Log
	f := l.NewFile("a", nil)
	write(f, 0)
	flush(f)
	write(f, 1)
	// Bit 0 is the write before the flush. It is always there.
	wantOutcomes(t, outcomes(&l, at("a", 0), at("a", 1)), 0b01, 0b11)
}

func TestBarrierThatReportsAFlushIsAFlush(t *testing.T) {
	var l Log
	f := l.NewFile("a", nil)
	write(f, 0)
	f.Begin(Barrier, 0, 0, nil).End(true, nil)
	wantOutcomes(t, outcomes(&l, at("a", 0)), 1)
}

func TestBarrierOrdersTheWritesOfOneFile(t *testing.T) {
	var l Log
	f := l.NewFile("a", nil)
	write(f, 0)
	barrier(f)
	write(f, 1)
	// The second write never survives without the first. The barrier makes
	// nothing durable, so both can be lost.
	wantOutcomes(t, outcomes(&l, at("a", 0), at("a", 1)), 0b00, 0b01, 0b11)
}

// TestBarrierOrdersTheWritesOfTwoFiles is the case of a database with its
// log on one volume and its data on another volume.
func TestBarrierOrdersTheWritesOfTwoFiles(t *testing.T) {
	var l Log
	log, data := l.NewFile("log", nil), l.NewFile("data", nil)
	write(log, 0)
	barrier(log)
	write(data, 0)
	wantOutcomes(t, outcomes(&l, at("log", 0), at("data", 0)), 0b00, 0b01, 0b11)
}

func TestWritesOfTwoFilesHaveNoOrderWithoutABarrier(t *testing.T) {
	var l Log
	log, data := l.NewFile("log", nil), l.NewFile("data", nil)
	write(log, 0)
	write(data, 0)
	wantOutcomes(t, outcomes(&l, at("log", 0), at("data", 0)), 0b00, 0b01, 0b10, 0b11)
}

// TestBarrierOfAnotherFileGivesNoOrder makes sure that a barrier covers only
// the writes of its own file. The host did not give the write of the other
// file to the device.
func TestBarrierOfAnotherFileGivesNoOrder(t *testing.T) {
	var l Log
	log, data := l.NewFile("log", nil), l.NewFile("data", nil)
	write(log, 0)
	barrier(data)
	write(data, 0)
	wantOutcomes(t, outcomes(&l, at("log", 0), at("data", 0)), 0b00, 0b01, 0b10, 0b11)
}

func TestFlushOfAnotherFileCoversOnlyWhatTheDeviceGot(t *testing.T) {
	// The barrier gave the write to the device, so the flush of the other
	// file makes it durable.
	var l Log
	log, data := l.NewFile("log", nil), l.NewFile("data", nil)
	write(log, 0)
	barrier(log)
	flush(data)
	wantOutcomes(t, outcomes(&l, at("log", 0)), 1)

	// Without the barrier, the write is only in the memory of the host.
	var m Log
	log, data = m.NewFile("log", nil), m.NewFile("data", nil)
	write(log, 0)
	flush(data)
	wantOutcomes(t, outcomes(&m, at("log", 0)), 0, 1)
}

// TestWriteThatRunsDuringABarrierHasNoOrder starts the barrier before the
// write returned. The barrier does not cover that write.
func TestWriteThatRunsDuringABarrierHasNoOrder(t *testing.T) {
	var l Log
	f := l.NewFile("a", nil)
	early := f.Begin(Write, 0, 0, []byte{'w'})
	b := f.Begin(Barrier, 0, 0, nil)
	early.End(false, nil)
	b.End(false, nil)
	write(f, 1)
	wantOutcomes(t, outcomes(&l, at("a", 0), at("a", 1)), 0b00, 0b01, 0b10, 0b11)
}

// TestWriteThatRunsDuringABarrierHasNoOrderForAnotherFile is the same case
// with a later barrier of a second file. That barrier covers only what the
// device got before it, and the device did not get the write for sure.
func TestWriteThatRunsDuringABarrierHasNoOrderForAnotherFile(t *testing.T) {
	var l Log
	log, data := l.NewFile("log", nil), l.NewFile("data", nil)
	early := log.Begin(Write, 0, 0, []byte{'w'})
	b := log.Begin(Barrier, 0, 0, nil)
	early.End(false, nil)
	b.End(false, nil)
	barrier(data)
	write(data, 0)
	wantOutcomes(t, outcomes(&l, at("log", 0), at("data", 0)), 0b00, 0b01, 0b10, 0b11)
}

// TestBarrierOfAnotherFileGivesNoWriteToTheDevice makes sure that a barrier
// sends only the writes of its own file to the device. A write of another
// file stays in the memory of the host.
func TestBarrierOfAnotherFileGivesNoWriteToTheDevice(t *testing.T) {
	// A later flush of the data file does not make the write durable.
	var l Log
	log, data := l.NewFile("log", nil), l.NewFile("data", nil)
	write(log, 0)
	barrier(data)
	flush(data)
	wantOutcomes(t, outcomes(&l, at("log", 0)), 0, 1)

	// A write behind a second barrier does not need it.
	var m Log
	log, data = m.NewFile("log", nil), m.NewFile("data", nil)
	write(log, 0)
	barrier(data)
	barrier(data)
	write(data, 0)
	wantOutcomes(t, outcomes(&m, at("log", 0), at("data", 0)), 0b00, 0b01, 0b10, 0b11)
}

// TestWriteThatRunsDuringAFlushIsNotDurable makes sure that a flush covers
// only the writes that returned before it started.
func TestWriteThatRunsDuringAFlushIsNotDurable(t *testing.T) {
	var l Log
	f := l.NewFile("a", nil)
	s := f.Begin(Sync, 0, 0, nil)
	write(f, 0)
	s.End(false, nil)
	wantOutcomes(t, outcomes(&l, at("a", 0)), 0, 1)
}

func TestBarrierThatDidNotEndGivesNoOrder(t *testing.T) {
	var l Log
	f := l.NewFile("a", nil)
	write(f, 0)
	b := f.Begin(Barrier, 0, 0, nil)
	write(f, 1)
	seen := outcomes(&l, at("a", 0), at("a", 1))
	b.End(false, nil)
	wantOutcomes(t, seen, 0b00, 0b01, 0b10, 0b11)
}

func TestFailedFlushMakesNothingDurable(t *testing.T) {
	var l Log
	f := l.NewFile("a", nil)
	write(f, 0)
	f.Begin(Sync, 0, 0, nil).End(false, errors.New("flush failed"))
	wantOutcomes(t, outcomes(&l, at("a", 0)), 0, 1)
}

// TestWriteNeedsEveryBarrierBeforeIt has two barriers. A write after the
// second barrier needs the writes before both.
func TestWriteNeedsEveryBarrierBeforeIt(t *testing.T) {
	var l Log
	f := l.NewFile("a", nil)
	write(f, 0)
	barrier(f)
	write(f, 1)
	barrier(f)
	write(f, 2)
	wantOutcomes(t, outcomes(&l, at("a", 0), at("a", 1), at("a", 2)), 0b000, 0b001, 0b011, 0b111)
}

func TestLossBeforeACallLeavesItOut(t *testing.T) {
	var l Log
	f := l.NewFile("a", nil)
	write(f, 0)
	flush(f)
	before := l.Now()
	write(f, 1)
	flush(f)
	for seed := range int64(50) {
		images := l.PowerLoss(Loss{At: before, Rand: rand.New(rand.NewSource(seed)), Keep: 1})
		if !has(images["a"], 0) || has(images["a"], 1) {
			t.Fatalf("a loss before the second write left %q", images["a"])
		}
	}
	// A flush that did not end before the loss covers nothing.
	var m Log
	g := m.NewFile("a", nil)
	write(g, 0)
	running := g.Begin(Sync, 0, 0, nil)
	during := m.Now()
	running.End(false, nil)
	if images := m.PowerLoss(Loss{At: during}); has(images["a"], 0) {
		t.Fatalf("a flush that ran at the loss made its write durable")
	}
}

func TestTornWriteKeepsWholeSectors(t *testing.T) {
	var l Log
	f := l.NewFile("a", bytes.Repeat([]byte{'o'}, 8*sector))
	f.Begin(Write, 0, 0, bytes.Repeat([]byte{'n'}, 8*sector)).End(false, nil)
	now := l.Now()
	mixed := false
	for seed := range int64(50) {
		image := l.PowerLoss(Loss{At: now, Rand: rand.New(rand.NewSource(seed)), Keep: 0.5, Sectors: true})["a"]
		kinds := 0
		for s := 0; s < len(image); s += sector {
			part := image[s : s+sector]
			switch {
			case bytes.Equal(part, bytes.Repeat([]byte{'n'}, sector)):
				kinds |= 1
			case bytes.Equal(part, bytes.Repeat([]byte{'o'}, sector)):
				kinds |= 2
			default:
				t.Fatalf("seed %d: sector %d is torn inside: %q", seed, s/sector, part[:8])
			}
		}
		mixed = mixed || kinds == 3
	}
	if !mixed {
		t.Fatalf("no loss of power tore the write")
	}
}

func TestSizeChangesAndHolesApply(t *testing.T) {
	var l Log
	f := l.NewFile("a", []byte("0123456789"))
	f.Begin(Truncate, 4, 0, nil).End(false, nil)
	f.Begin(EnsureSize, 8, 0, nil).End(false, nil)
	f.Begin(Write, 6, 0, []byte("ab")).End(false, nil)
	f.Begin(PunchHole, 1, 2, nil).End(false, nil)
	flush(f)
	if got, want := l.PowerLoss(Loss{At: l.Now()})["a"], []byte("0\x00\x003\x00\x00ab"); !bytes.Equal(got, want) {
		t.Fatalf("image = %q, want %q", got, want)
	} // Content applies every call, also without a flush.
	f.Begin(Write, 0, 0, []byte("Z")).End(false, nil)
	f.Begin(Write, 1, 0, []byte("!")).End(false, errors.New("failed"))
	if got, want := l.Content()["a"], []byte("Z\x00\x003\x00\x00ab"); !bytes.Equal(got, want) {
		t.Fatalf("Content = %q, want %q", got, want)
	}
}

// TestBarrierThatRunsDuringALaterFlushStillOrders is the case of a barrier
// that started before a flush of another file and ended after its start.
// The flush does not cover the writes of the barrier, so the barrier is the
// only order between them.
func TestBarrierThatRunsDuringALaterFlushStillOrders(t *testing.T) {
	var l Log
	a, b := l.NewFile("a", nil), l.NewFile("b", nil)
	write(a, 0)
	bar := a.Begin(Barrier, 0, 0, nil)
	fl := b.Begin(Sync, 0, 0, nil)
	bar.End(false, nil)
	fl.End(false, nil)
	write(a, 1)
	// The later write needs the earlier write.
	wantOutcomes(t, outcomes(&l, at("a", 0), at("a", 1)), 0b00, 0b01, 0b11)
}

// sizeIs returns a probe for the size of a file.
func sizeIs(name string, size int) func(map[string][]byte) bool {
	return func(images map[string][]byte) bool { return len(images[name]) == size }
}

func TestSizeChangeFollowsTheRulesOfAWrite(t *testing.T) {
	t.Run("without a flush it can be lost", func(t *testing.T) {
		var l Log
		f := l.NewFile("a", make([]byte, 8))
		f.Begin(Truncate, 4, 0, nil).End(false, nil)
		wantOutcomes(t, outcomes(&l, sizeIs("a", 4)), 0, 1)
	})
	t.Run("a flush makes it durable", func(t *testing.T) {
		var l Log
		f := l.NewFile("a", make([]byte, 8))
		f.Begin(EnsureSize, 16, 0, nil).End(false, nil)
		flush(f)
		wantOutcomes(t, outcomes(&l, sizeIs("a", 16)), 1)
	})
	t.Run("a write after a barrier needs it", func(t *testing.T) {
		var l Log
		f := l.NewFile("a", make([]byte, 8))
		f.Begin(Truncate, 4, 0, nil).End(false, nil)
		barrier(f)
		write(f, 0)
		// Bit 0 is the new size, and bit 1 is the write.
		wantOutcomes(t, outcomes(&l, sizeIs("a", 4), at("a", 0)), 0b00, 0b01, 0b11)
	})
}

// zeroAt returns a probe for a punched byte.
func zeroAt(name string, off int64) func(map[string][]byte) bool {
	return func(images map[string][]byte) bool { return images[name][off] == 0 }
}

// TestHolePunchHasNoOrderAgainstABarrier makes sure that a barrier neither
// keeps a punch nor makes a later write need it, and that only a flush of
// the file of the punch makes it durable.
func TestHolePunchHasNoOrderAgainstABarrier(t *testing.T) {
	t.Run("a barrier gives no order", func(t *testing.T) {
		var l Log
		f := l.NewFile("a", []byte("xx"))
		f.Begin(PunchHole, 0, 1, nil).End(false, nil)
		barrier(f)
		write(f, 1)
		// Bit 0 is the punch, and bit 1 is the write after the barrier.
		wantOutcomes(t, outcomes(&l, zeroAt("a", 0), at("a", 1)), 0b00, 0b01, 0b10, 0b11)
	})
	t.Run("a punch can survive without the write before it", func(t *testing.T) {
		var l Log
		f := l.NewFile("a", []byte("xx"))
		write(f, 1)
		barrier(f)
		f.Begin(PunchHole, 0, 1, nil).End(false, nil)
		wantOutcomes(t, outcomes(&l, at("a", 1), zeroAt("a", 0)), 0b00, 0b01, 0b10, 0b11)
	})
	t.Run("a flush of another file does not cover it", func(t *testing.T) {
		var l Log
		a, b := l.NewFile("a", []byte("xx")), l.NewFile("b", nil)
		a.Begin(PunchHole, 0, 1, nil).End(false, nil)
		barrier(a)
		flush(b)
		wantOutcomes(t, outcomes(&l, zeroAt("a", 0)), 0, 1)
	})
	t.Run("a flush of its file covers it", func(t *testing.T) {
		var l Log
		f := l.NewFile("a", []byte("xx"))
		f.Begin(PunchHole, 0, 1, nil).End(false, nil)
		flush(f)
		wantOutcomes(t, outcomes(&l, zeroAt("a", 0)), 1)
	})
}

// oneChangeOutcomes returns the survivor patterns of the losses that lose
// one change, or that keep one change.
func oneChangeOutcomes(l *Log, loseOne bool, probes ...func(map[string][]byte) bool) map[int]bool {
	at := l.Now()
	seen := make(map[int]bool)
	for seed := range int64(200) {
		images := l.PowerLoss(Loss{At: at, Rand: rand.New(rand.NewSource(seed)), LoseOne: loseOne, KeepOne: !loseOne})
		p := 0
		for i, probe := range probes {
			if probe(images) {
				p |= 1 << i
			}
		}
		seen[p] = true
	}
	return seen
}

// TestLossOfOneChange covers the two selections that a random selection
// almost never makes: every change but one, and one change alone.
func TestLossOfOneChange(t *testing.T) {
	var l Log
	f := l.NewFile("a", nil)
	write(f, 0)
	write(f, 1)
	barrier(f)
	write(f, 2)
	write(f, 3)
	probes := []func(map[string][]byte) bool{at("a", 0), at("a", 1), at("a", 2), at("a", 3)}
	// A lost write before the barrier takes the two writes after it. A lost
	// write after the barrier takes nothing else.
	wantOutcomes(t, oneChangeOutcomes(&l, true, probes...), 0b0010, 0b0001, 0b1011, 0b0111)
	// A kept write before the barrier is alone. A kept write after the
	// barrier needs the two writes before it.
	wantOutcomes(t, oneChangeOutcomes(&l, false, probes...), 0b0001, 0b0010, 0b0111, 0b1011)
}

// TestLossOfOneChangeLeavesAPunchWithoutOrder makes sure that the two
// selections give a punch no order: a write does not need it, and it does
// not need a write.
func TestLossOfOneChangeLeavesAPunchWithoutOrder(t *testing.T) {
	t.Run("a punch before a barrier", func(t *testing.T) {
		var l Log
		f := l.NewFile("a", []byte("xx"))
		f.Begin(PunchHole, 0, 1, nil).End(false, nil)
		barrier(f)
		write(f, 1)
		// Bit 0 is the punch, and bit 1 is the write.
		wantOutcomes(t, oneChangeOutcomes(&l, false, zeroAt("a", 0), at("a", 1)), 0b01, 0b10)
		wantOutcomes(t, oneChangeOutcomes(&l, true, zeroAt("a", 0), at("a", 1)), 0b01, 0b10)
	})
	t.Run("a punch after a barrier", func(t *testing.T) {
		var l Log
		f := l.NewFile("a", []byte("xx"))
		write(f, 1)
		barrier(f)
		f.Begin(PunchHole, 0, 1, nil).End(false, nil)
		// Bit 0 is the write, and bit 1 is the punch. The punch survives
		// without the write before the barrier.
		wantOutcomes(t, oneChangeOutcomes(&l, true, at("a", 1), zeroAt("a", 0)), 0b01, 0b10)
		wantOutcomes(t, oneChangeOutcomes(&l, false, at("a", 1), zeroAt("a", 0)), 0b01, 0b10)
	})
}

// TestOneChangeLossKeepsTheDurableWrites makes sure that both selections
// keep what a flush made durable.
func TestOneChangeLossKeepsTheDurableWrites(t *testing.T) {
	var l Log
	f := l.NewFile("a", nil)
	write(f, 0)
	flush(f)
	write(f, 1)
	wantOutcomes(t, oneChangeOutcomes(&l, true, at("a", 0), at("a", 1)), 0b01)
	wantOutcomes(t, oneChangeOutcomes(&l, false, at("a", 0), at("a", 1)), 0b11)
}

func TestCountsReportEachFileAndOverlappingWrites(t *testing.T) {
	var l Log
	a, b := l.NewFile("a", nil), l.NewFile("b", nil)
	write(a, 0)
	barrier(a)
	write(b, 0)
	write(b, 1)
	flush(b)
	if got := a.Counts(); got.Writes != 1 || got.Barriers != 1 || got.Syncs != 0 {
		t.Errorf("counts of a = %+v", got)
	}
	if got := b.Counts(); got.Writes != 2 || got.Barriers != 0 || got.Syncs != 1 || got.WriteBytes != 2 {
		t.Errorf("counts of b = %+v", got)
	}
	if got := l.Counts(); got.Writes != 3 || got.Overlaps != 0 {
		t.Errorf("counts of the log = %+v", got)
	}
	// Two writes at the same time: to other bytes, to another file, and to
	// the same bytes.
	first := a.Begin(Write, 8, 0, []byte("abcd"))
	a.Begin(Write, 12, 0, []byte("x")).End(false, nil)
	b.Begin(Write, 8, 0, []byte("x")).End(false, nil)
	if got := l.Counts().Overlaps; got != 0 {
		t.Errorf("Overlaps = %d before a write to the same bytes", got)
	}
	a.Begin(Write, 11, 0, []byte("x")).End(false, nil)
	first.End(false, nil)
	a.Begin(Write, 8, 0, []byte("x")).End(false, nil)
	if got := l.Counts().Overlaps; got != 1 {
		t.Errorf("Overlaps = %d, want 1", got)
	}
	if got := l.Files(); len(got) != 2 || got[0].Name() != "a" || got[1].Name() != "b" {
		t.Errorf("Files() = %v", got)
	}
}

func TestOpenRecordsOnlyWhileALogIsActive(t *testing.T) {
	path := filepath.Join(t.TempDir(), "volume")
	if err := os.WriteFile(path, []byte("base"), 0o600); err != nil {
		t.Fatal(err)
	}
	base := func() ([]byte, error) { return os.ReadFile(path) }
	if f, err := Open(path, base); f != nil || err != nil {
		t.Fatalf("Open without a log = (%v, %v), want (nil, nil)", f, err)
	}
	l, err := Start(func(p string) bool { return p == path })
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Start(func(string) bool { return true }); err == nil {
		t.Fatalf("a second Start worked while a log is active")
	}
	if f, err := Open(path+".other", base); f != nil || err != nil {
		t.Fatalf("Open of a path that the log does not record = (%v, %v), want (nil, nil)", f, err)
	}
	f, err := Open(path, base)
	if f == nil || err != nil {
		t.Fatalf("Open with a log = (%v, %v)", f, err)
	}
	if again, _ := Open(path, func() ([]byte, error) { return nil, errors.New("a second read") }); again != f {
		t.Fatalf("a second Open of the path made a new record")
	}
	l.Stop()
	if f, _ := Open(path, base); f != nil {
		t.Fatalf("Open after Stop returned a record")
	}
	f.Begin(Write, 4, 0, []byte("+new")).End(false, nil)
	flush(f)
	if got := l.PowerLoss(Loss{At: l.Now()})[path]; string(got) != "base+new" {
		t.Fatalf("image = %q, want the content of the host file and the write", got)
	}
	if n := l.Counts(); n.Writes != 1 || n.Syncs != 1 || n.WriteBytes != 4 {
		t.Fatalf("Counts = %+v", n)
	}
}
