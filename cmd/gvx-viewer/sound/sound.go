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

// Package sound plays the sound of a guest on the desktop.
package sound

import (
	"sync"
	"time"

	"github.com/ebitengine/oto/v3"
)

const (
	rate      = 48000
	frameSize = 4 // 16 bits, little-endian, for two channels
	second    = rate * frameSize

	// lead is the sound that waits before the output starts. It fills the gaps between the
	// parts of a guest that is late.
	lead = second * 60 / 1000
	// most is the largest amount of sound that waits. After a longer stop of the output,
	// the player drops the older sound, so that the sound stays with the picture.
	most = second * 250 / 1000
	// bufferTime is the buffer of the output.
	bufferTime = 40 * time.Millisecond
	// idle is the time without sound before the output stops.
	idle = 2 * time.Second
)

// output is the sound output of the desktop.
type output interface {
	Suspend() error
	Resume() error
	Err() error // the reason why the output ended for good, or nil
}

// desktop is the real output.
type desktop struct {
	*oto.Context
	player *oto.Player // without a reference, the sound stops
}

// Player plays sound: 16 bits, little-endian, two channels, 48,000 Hz. It opens the output
// of the desktop with the first sound and stops it after 2 seconds without sound.
type Player struct {
	open    func(*queue) (output, error)
	problem func(line string)
	queue   queue

	wake chan struct{} // holds a signal after new sound
	quit chan struct{}
	done chan struct{}
}

// New returns a Player. problem gets the error of the output, in one line. The sound then ends.
// On Windows, a missing device is no error at the start. A program has one Player only.
func New(problem func(line string)) *Player { return start(openOutput, problem) }

func start(open func(*queue) (output, error), problem func(line string)) *Player {
	p := &Player{
		open: open, problem: problem,
		wake: make(chan struct{}, 1), quit: make(chan struct{}), done: make(chan struct{}),
	}
	go p.run()
	return p
}

// openOutput starts an endless sound that reads q.
func openOutput(q *queue) (output, error) {
	c, ready, err := oto.NewContext(&oto.NewContextOptions{
		SampleRate: rate, ChannelCount: 2, Format: oto.FormatSignedInt16LE, BufferSize: bufferTime,
	})
	if err != nil {
		return nil, err
	}
	<-ready
	p := c.NewPlayer(q)
	p.SetBufferSize(lead / 2)
	p.Play()
	return desktop{c, p}, nil
}

// Play adds a part of the sound. It does not wait, and it does not keep pcm.
func (p *Player) Play(pcm []byte) {
	p.queue.add(pcm)
	select {
	case p.wake <- struct{}{}:
	default:
	}
}

// Close stops the sound.
func (p *Player) Close() {
	close(p.quit)
	<-p.done
}

// run opens the output and gives it the sound.
func (p *Player) run() {
	defer close(p.done)
	select {
	case <-p.wake:
	case <-p.quit:
		return
	}
	out, err := p.open(&p.queue)
	if err == nil {
		defer out.Suspend()
		err = p.play(out)
	}
	if err != nil {
		p.problem(err.Error())
	}
}

// play stops the output while there is no sound. It returns nil after Close.
func (p *Player) play(out output) (err error) {
	silence := time.NewTimer(idle)
	defer silence.Stop()
	for stopped := false; err == nil; {
		select {
		case <-p.quit:
			return nil
		case <-p.wake:
			silence.Reset(idle)
			if stopped {
				err = out.Resume()
			}
			stopped = false
		case <-silence.C:
			err = out.Suspend()
			stopped = true
		}
		if err == nil {
			err = out.Err()
		}
	}
	return err
}

// queue holds the sound that waits for the output. The zero value is ready.
type queue struct {
	mu      sync.Mutex
	data    []byte
	playing bool // the output reads data; before that, and after a gap, lead bytes must wait
}

func (q *queue) add(pcm []byte) {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.data = append(q.data, pcm...)
	if len(q.data) > most {
		q.data = append(q.data[:0], q.data[len(q.data)-lead:]...)
	}
}

// Read fills p with sound or silence. It never waits.
func (q *queue) Read(p []byte) (int, error) {
	q.mu.Lock()
	defer q.mu.Unlock()
	n := 0
	if q.playing || len(q.data) >= lead {
		n = copy(p, q.data)
		q.data = append(q.data[:0], q.data[n:]...)
		q.playing = n == len(p)
	}
	clear(p[n:])
	return len(p), nil
}
