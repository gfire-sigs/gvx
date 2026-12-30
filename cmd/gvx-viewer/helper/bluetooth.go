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

package helper

import (
	"context"
	_ "embed"
	"encoding/binary"
	"errors"
	"fmt"
	"slices"
	"sync"
	"time"

	"z.gfire.dev/gvx/cmd/gvx-viewer/ctrl"
	"z.gfire.dev/gvx/cmd/gvx-viewer/request"
)

// launchBluetooth runs the program Bluetooth from $1. Without $1, it opens a closed port of the radio.
//
//go:embed bluetooth.sh
var launchBluetooth string

const (
	// radioPort is the port of the simulated radio in the other Android. Each connection is a
	// new radio near the one of that Android.
	radioPort = 6211
	// otherRetry is the time between two questions to a radio that does not work.
	otherRetry = 2 * time.Second
	// resetLimit is the longest time of a radio for its reset. Android waits the same time.
	resetLimit = 2 * time.Second
	// repairRetry is the time after a repair of the port without an effect, and repairLimit is the
	// longest time of a repair.
	repairRetry = time.Minute
	repairLimit = 30 * time.Second
	// codeNoPort is the error code of a connection to a port that no program uses.
	codeNoPort = "NOT_FOUND"
	// openSize is the size of the data of the message typeOpen, the number of the radio.
	openSize = 4
	// openPause is the shortest time between two new radios for a program.
	openPause = time.Second
	// maxWaiting is the size of the packets that can wait for an Android.
	maxWaiting = 1 << 20
	// endLimit is the time for Android to end its Bluetooth before the program ends.
	endLimit = 5 * time.Second
)

// The types of the messages of the program Bluetooth, see Bluetooth.java. A message with a packet
// has the type of the packet.
const (
	typeOpen  = 'O' // Android needs a new radio; the same message in return tells that it is ready
	typeClose = 'C' // Android does not use the radio any more
	typeEnd   = 'E' // Android must end its Bluetooth, and then the program ends
)

// The types of the packets between a computer and its radio. In the stream of the radio, the type
// comes before the packet, see part A of volume 4 of the Bluetooth Core Specification.
const (
	packetCommand = 1
	packetData    = 2
	packetVoice   = 3
	packetEvent   = 4
	packetISO     = 5
)

// reset is the command that resets a radio, with its type.
var reset = []byte{packetCommand, 0x03, 0x0c, 0}

// Peer is a connection to the Android with the radio. *ctrl.Client satisfies it.
type Peer interface {
	Conn
	Connect(ctx context.Context, t ctrl.Tunnel) error
}

// BluetoothConfig tells which guests a Bluetooth joins. Its functions run on the goroutines of the
// Bluetooth.
type BluetoothConfig struct {
	Dial  func(context.Context) (Conn, error) // the Android that gets the radio
	Other func(context.Context) (Peer, error) // the Android with the simulated radio
	// Problem gets the reason, in one line, when the two are not joined. It gets no reason two
	// times in a row.
	Problem func(line string)
}

// Bluetooth joins the Bluetooth of two Android guests until Close.
//
// The image has no radio. Its Bluetooth service simulates one, and it simulates a further radio for
// each connection to a port of its guest. So the program Bluetooth takes the place of the service in
// one guest, and its packets go to that port of the other guest. At the end, the service of the image
// starts again.
type Bluetooth struct {
	runner
	cfg      BluetoothConfig
	repaired time.Time // the time of the last repair that had no effect
}

// StartBluetooth joins the guests of cfg. Each of them can start later or end earlier.
func StartBluetooth(cfg BluetoothConfig) *Bluetooth {
	b := &Bluetooth{cfg: cfg}
	b.start(cfg.Problem, true, b.runOnce)
	return b
}

// runOnce runs the program one time. It always returns an error.
func (b *Bluetooth) runOnce(ctx context.Context) error {
	// The start of the program ends the Bluetooth of its guest for some seconds, so the other
	// Android must answer first.
	if err := b.wait(ctx); err != nil {
		return err
	}
	c, err := b.cfg.Dial(ctx)
	if err != nil {
		return request.NoConnection(err)
	}
	defer c.Close()
	req, err := newProgram(ctx, c, launchBluetooth)
	if err != nil {
		return err
	}
	// Android reports a crash when it loses the radio that it uses. So the radio stays until the
	// program ended.
	run, cancel := context.WithCancel(context.WithoutCancel(ctx))
	defer cancel()
	s := &session{b: b, ctx: run, cancel: cancel, in: newInput()}
	defer context.AfterFunc(ctx, s.finish)()
	req.Stdin, req.Stdout = s.in, &splitter{size: messageSize, receive: s.receive}
	err = runProgram(run, c, req)
	s.closeRadio() // before cancel, because the end of a radio in use is also a reason
	cancel()
	s.in.close()
	s.radios.Wait()
	if s.err != nil {
		return s.err
	}
	return err
}

// wait waits until the other Android gives a radio that works.
func (b *Bluetooth) wait(ctx context.Context) error {
	for {
		err := b.try(ctx)
		if err == nil {
			// The port of a simulator that Android replaces can give one last answer.
			err = b.try(ctx)
		}
		if err == nil {
			b.repaired = time.Time{}
			return nil
		}
		if ctx.Err() == nil {
			b.problem(err.Error())
		}
		if reason, ok := errors.AsType[*request.Error](err); ok && reason.Code == codeNoPort && time.Since(b.repaired) >= repairRetry {
			b.repaired = time.Now()
			b.repair(ctx)
		}
		if !sleep(ctx, otherRetry) {
			return ctx.Err()
		}
	}
}

// repair opens the port of the radio again. The simulator loses it when Android starts its Bluetooth one
// more time. The next try shows the result.
func (b *Bluetooth) repair(ctx context.Context) {
	c, err := b.cfg.Other(ctx)
	if err != nil {
		return
	}
	defer c.Close()
	request.Command(ctx, c, []string{"/system/bin/sh", "-c", launchBluetooth}, repairLimit, request.AnswerBytes)
}

// try resets a new radio. While the Bluetooth of the other Android is off, its port takes connections, but
// no radio answers.
func (b *Bluetooth) try(ctx context.Context) error {
	answer := make(chan struct{}, 1)
	r, err := b.open(ctx, func(*radio, []byte) error {
		select {
		case answer <- struct{}{}:
		default:
		}
		return nil
	})
	if err != nil {
		return err
	}
	defer func() {
		r.cancel(nil)
		<-r.done
	}()
	r.out.add(reset)
	select {
	case <-answer:
		return nil
	case <-r.done:
		return noRadio(r.err)
	case <-time.After(resetLimit):
		return noRadio(request.LimitError(resetLimit))
	}
}

func noRadio(reason error) error {
	return fmt.Errorf("the other Android gives no radio (%w). Its Bluetooth must be on", reason)
}

// radio is a radio of the other Android.
type radio struct {
	cancel context.CancelCauseFunc
	out    *input        // the packets for the radio
	done   chan struct{} // closed at the end
	err    error         // the reason of the end, after done
	unused bool          // Android does not use the radio any more; session.in.mu guards it
}

// open opens a new radio. receive gets each packet of it, and it must not keep the packet.
func (b *Bluetooth) open(ctx context.Context, receive func(r *radio, packet []byte) error) (*radio, error) {
	ctx, cancel := context.WithCancelCause(ctx)
	limit := time.AfterFunc(request.AnswerLimit, func() { cancel(request.LimitError(request.AnswerLimit)) })
	defer limit.Stop()
	c, err := b.cfg.Other(ctx)
	if err != nil {
		cancel(nil)
		return nil, fmt.Errorf("the other Android: %w", request.NoConnection(err))
	}
	r := &radio{cancel: cancel, out: newInput(), done: make(chan struct{})}
	opened := make(chan struct{})
	go func() {
		defer close(r.done)
		defer r.out.close()
		defer c.Close()
		err := c.Connect(ctx, ctrl.Tunnel{
			Port:   radioPort,
			Opened: func() { close(opened) },
			In:     r.out,
			Out: &splitter{size: packetSize, receive: func(packet []byte) error {
				if packet[0] == packetCommand {
					return errPacket
				}
				return receive(r, packet)
			}},
		})
		if r.err = request.Result(ctx, err); r.err == nil {
			r.err = errors.New("its radio ended")
		}
		cancel(nil)
	}()
	select {
	case <-opened:
		return r, nil
	case <-r.done:
		return nil, noRadio(r.err)
	}
}

// session is one run of the program.
type session struct {
	b      *Bluetooth
	ctx    context.Context
	cancel context.CancelFunc
	in     *input    // the messages for the program
	radio  *radio    // the radio that Android uses, or nil
	next   time.Time // the earliest time of the next radio
	radios sync.WaitGroup
	err    error // the first reason of the end; in.mu guards it while a radio runs
}

// receive takes one message of the program. Android is not trusted.
func (s *session) receive(message []byte) error {
	switch message[0] {
	case typeOpen:
		if len(message) != headSize+openSize {
			return errMessage
		}
		s.closeRadio()
		sleep(s.ctx, time.Until(s.next))
		s.next = time.Now().Add(openPause)
		if !s.openRadio(message) {
			return errUnread
		}
	case typeClose:
		s.closeRadio()
	case packetCommand, packetData, packetVoice, packetISO:
		packet := slices.Concat(message[:1], message[headSize:])
		if n, err := packetSize(packet); err != nil || n != len(packet) {
			return errMessage
		}
		if s.radio != nil && !s.radio.out.addWithin(maxWaiting, packet) {
			return errSlow
		}
	default:
		return errMessage
	}
	return nil
}

// openRadio gives Android a new radio and sends reply. Without a radio, the program ends. openRadio
// reports false when the program does not read its messages.
func (s *session) openRadio(reply []byte) bool {
	r, err := s.b.open(s.ctx, s.send)
	if err != nil {
		s.radios.Go(func() { s.end(err) })
		return true
	}
	s.radio = r
	s.radios.Go(func() {
		<-r.done
		s.in.mu.Lock()
		unused := r.unused
		s.in.mu.Unlock()
		if !unused {
			s.end(fmt.Errorf("the other Android: %w", r.err))
		}
	})
	return s.in.addWithin(maxWaiting, reply)
}

// closeRadio ends the radio that Android uses. The program gets no packet of it any more.
func (s *session) closeRadio() {
	r := s.radio
	if r == nil {
		return
	}
	s.radio = nil
	s.in.mu.Lock()
	r.unused = true
	s.in.change.Broadcast()
	s.in.mu.Unlock()
	r.cancel(nil)
}

// end ends the program for the reason err.
func (s *session) end(err error) {
	s.in.mu.Lock()
	if s.err == nil {
		s.err = err
	}
	s.in.mu.Unlock()
	s.finish()
}

// finish tells the program to end, and it waits for the end.
func (s *session) finish() {
	s.in.add(appendMessage(nil, typeEnd, nil))
	sleep(s.ctx, endLimit)
	s.cancel()
}

// send gives a packet of r to the program. It waits while the program does not read.
func (s *session) send(r *radio, packet []byte) error {
	in := s.in
	in.mu.Lock()
	defer in.mu.Unlock()
	for len(in.data) > maxWaiting && !r.unused && !in.closed {
		in.change.Wait()
	}
	if !r.unused {
		in.data = appendMessage(in.data, packet[0], packet[1:])
		in.change.Broadcast()
	}
	return nil
}

var (
	errPacket = errors.New("the radio sent a wrong packet")
	errSlow   = errors.New("the other Android does not read the packets")
	errUnread = errors.New("the program in Android does not read its messages")
)

// packetSize returns the size of the first packet in b with its type, as a splitter needs it.
func packetSize(b []byte) (int, error) {
	head := 5 // the type, two bytes, and the size in two bytes
	switch b[0] {
	case packetData, packetISO:
	case packetCommand, packetVoice:
		head = 4 // the size has one byte
	case packetEvent:
		head = 3 // the type, the code, and the size
	default:
		return 0, errPacket
	}
	if len(b) < head {
		return head, nil
	}
	switch b[0] {
	case packetData:
		return head + int(binary.LittleEndian.Uint16(b[3:])), nil
	case packetISO:
		return head + int(binary.LittleEndian.Uint16(b[3:])&0x3fff), nil
	}
	return head + int(b[head-1]), nil
}
