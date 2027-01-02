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

package sound

import (
	"bytes"
	"errors"
	"slices"
	"testing"
	"testing/synctest"
	"time"
)

// tone returns n bytes of sound, each with the value v.
func tone(n int, v byte) []byte { return bytes.Repeat([]byte{v}, n) }

// The output reads silence until lead bytes wait, and again after the sound ended.
func TestQueue(t *testing.T) {
	var q queue
	read := func(name string, n int, want ...[]byte) {
		t.Helper()
		p := tone(n, 9) // each byte gets a new value
		got, err := q.Read(p)
		all := slices.Concat(want...)
		if all = append(all, make([]byte, n-len(all))...); got != n || err != nil || !bytes.Equal(p, all) {
			t.Errorf("%s: the output read %d bytes, %v; the first difference is at %d", name, got, err, difference(p, all))
		}
	}
	read("no sound", 100)
	q.add(tone(lead-4, 1))
	read("less than the lead", 100)
	q.add(tone(4, 2))
	read("the start", lead-8, tone(lead-8, 1))
	read("the end, then silence", 100, tone(4, 1), tone(4, 2))
	q.add(tone(4, 3))
	read("a new lead", 100)
	q.add(tone(lead, 4))
	read("the second start", 8, tone(4, 3), tone(4, 4))

	q = queue{}
	q.add(tone(most, 1))
	if len(q.data) != most {
		t.Errorf("%d bytes wait, want %d", len(q.data), most)
	}
	q.add(tone(4, 2))
	if want := append(tone(lead-4, 1), tone(4, 2)...); !bytes.Equal(q.data, want) {
		t.Errorf("%d bytes wait after a stop of the output, want the newest %d", len(q.data), lead)
	}
}

func difference(a, b []byte) int {
	for i := range min(len(a), len(b)) {
		if a[i] != b[i] {
			return i
		}
	}
	return min(len(a), len(b))
}

// fakeOutput notes the calls with their times.
type fakeOutput struct {
	begin time.Time
	calls []call
	fail  string        // the name of the call that fails
	lost  time.Duration // the time when the device is away for good, or 0
}

type call struct {
	name string
	at   time.Duration
}

var errOutput = errors.New("no device")

func (o *fakeOutput) call(name string) error {
	o.calls = append(o.calls, call{name, time.Since(o.begin)})
	if name == o.fail {
		return errOutput
	}
	return nil
}

func (o *fakeOutput) Suspend() error { return o.call("suspend") }
func (o *fakeOutput) Resume() error  { return o.call("resume") }

func (o *fakeOutput) Err() error {
	if o.lost != 0 && time.Since(o.begin) >= o.lost {
		return errOutput
	}
	return nil
}

// The output opens with the first sound, stops after 2 seconds without sound, and starts
// again with the next sound.
func TestPlayer(t *testing.T) {
	const s = time.Second
	for _, tt := range []struct {
		name  string
		fail  string
		lost  time.Duration
		plays []time.Duration
		want  []call
	}{
		{name: "no sound"},
		{name: "one sound", plays: []time.Duration{s}, want: []call{{"open", s}, {"suspend", 3 * s}, {"suspend", 20 * s}}},
		{
			name: "four sounds", plays: []time.Duration{s, 2 * s, 7 * s, 8 * s},
			want: []call{{"open", s}, {"suspend", 4 * s}, {"resume", 7 * s}, {"suspend", 10 * s}, {"suspend", 20 * s}},
		},
		{name: "the end during a sound", plays: []time.Duration{19 * s}, want: []call{{"open", 19 * s}, {"suspend", 20 * s}}},
		{name: "no device", fail: "open", plays: []time.Duration{s, 5 * s}, want: []call{{"open", s}}},
		{name: "no stop", fail: "suspend", plays: []time.Duration{s, 5 * s}, want: []call{{"open", s}, {"suspend", 3 * s}, {"suspend", 3 * s}}},
		{name: "the device is lost", lost: 2 * s, plays: []time.Duration{s, 5 * s / 2, 4 * s}, want: []call{{"open", s}, {"suspend", 5 * s / 2}}},
		{
			name: "no second start", fail: "resume", plays: []time.Duration{s, 5 * s, 9 * s},
			want: []call{{"open", s}, {"suspend", 3 * s}, {"resume", 5 * s}, {"suspend", 5 * s}},
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				o := &fakeOutput{begin: time.Now(), fail: tt.fail, lost: tt.lost}
				var problems []string
				p := start(func(*queue) (output, error) { return o, o.call("open") }, func(line string) { problems = append(problems, line) })
				for _, at := range tt.plays {
					time.Sleep(at - time.Since(o.begin))
					p.Play(tone(8, 1))
				}
				time.Sleep(20*s - time.Since(o.begin))
				p.Close()
				if !slices.Equal(o.calls, tt.want) {
					t.Errorf("the calls are %v, want %v", o.calls, tt.want)
				}
				var want []string
				if tt.fail != "" || tt.lost != 0 {
					want = []string{errOutput.Error()}
				}
				if !slices.Equal(problems, want) {
					t.Errorf("the problems are %q, want %q", problems, want)
				}
			})
		})
	}
}
