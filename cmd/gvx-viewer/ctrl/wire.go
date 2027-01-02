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

// Package ctrl is a client of the control socket of a gvx sandbox. It sends touch
// lists (input.touch), runs commands (exec.start), imports files (fs.import),
// connects to the ports of the guest (net.dial), and pauses and continues the
// sandbox (lifecycle.pause and lifecycle.unpause). It holds its own copy of the
// wire format: the frame header, each frame type, and the credit of a stream. Dial
// names the capabilities that the caller needs. A connection runs one request at a
// time.
//
// The client obeys the frame limit of the HELLO of the server and the credit of
// each stream. The caller gives the time limit of each request with its context,
// except for a touch list. GOAWAY lets the current request finish but prevents
// new requests, including touch lists.
package ctrl

import "time"

// The numbers of the wire format. This file holds every number of the format
// that the client uses. The document control-protocol.md of gvx gives them.
const (
	// preface starts a connection of the framed protocol.
	preface = "GVX2"
	// protocolVersion is the version in HELLO.
	protocolVersion = 2
	// headerSize is the size of a frame header. The fields are big-endian.
	headerSize = 12

	// The offsets of the fields of a frame header.
	offType    = 0 // the frame type: 1 byte
	offFlags   = 1 // the flags: 1 byte
	offChannel = 2 // the channel: 2 bytes
	offStream  = 4 // the stream ID: 4 bytes
	offLength  = 8 // the length of the payload: 4 bytes

	// The frame types of the protocol.
	frameHello        = 0x01
	frameRequest      = 0x02
	frameResponse     = 0x03
	frameData         = 0x04
	frameEvent        = 0x05
	frameWindowUpdate = 0x06
	frameCancel       = 0x07
	framePing         = 0x08
	framePong         = 0x09
	frameGoAway       = 0x0A

	// flagEndStream ends the data of one channel of a stream.
	flagEndStream = 0x01

	// The channels of a DATA frame.
	channelGeneric = 0 // the tar stream of fs.import, and both directions of net.dial
	channelStdin   = 1
	channelStdout  = 2
	channelStderr  = 3

	// maxPayload is the largest payload before the end of the handshake, and the
	// largest payload that the client writes after it.
	maxPayload = 64 << 10
	// maxFrameBytes is the largest limit that a server can give in HELLO.
	maxFrameBytes = 4 << 20
	// defaultFrameBytes is the limit when HELLO gives no valid one.
	defaultFrameBytes = 256 << 10

	// streamCredit is the number of DATA bytes that each side can send on a new
	// stream before a WINDOW_UPDATE.
	streamCredit = 1 << 20
	// creditStep is the number of received DATA bytes that makes the client send
	// a WINDOW_UPDATE.
	creditStep = 256 << 10

	// maxTokenBytes is the largest token file that the client reads.
	maxTokenBytes = 256

	// The methods of the requests.
	methodTouch   = "input.touch"
	methodExec    = "exec.start"
	methodImport  = "fs.import"
	methodPause   = "lifecycle.pause"
	methodUnpause = "lifecycle.unpause"
	methodUpdate  = "resource.update" // changes the speed and the delay of the network
	methodDial    = "net.dial"

	// The events of exec.start.
	eventSignal = "exec.signal" // the client sends a signal to the process
	eventExit   = "exec.exit"   // the process ended

	// clientName is the client name in HELLO.
	clientName = "gvx-viewer"
)

// The capabilities in HELLO that allow the requests of the client.
const (
	// CapTouch allows Touch.
	CapTouch = "input.touch"
	// CapExec allows Exec.
	CapExec = "exec"
	// CapImport allows Import.
	CapImport = "fs.import"
	// CapPause allows Pause and Unpause.
	CapPause = "lifecycle.pause"
	// CapNetwork allows SetNetwork.
	CapNetwork = "resource.network"
	// CapDial allows Connect.
	CapDial = "net.dial"
)

// featureLink is the feature in HELLO that SetNetwork needs.
const featureLink = "eth0_link"

// The limits of one touch list. The server refuses a list that breaks one.
const (
	// MaxContacts is the largest number of contacts in a list.
	MaxContacts = 10
	// MaxCoordinate is the largest value of X and Y. The smallest value is 0.
	MaxCoordinate = 32767
)

// The codes of the retryable errors of input.touch.
const (
	// CodeBusy tells that the guest has not opened the touch screen.
	CodeBusy = "BUSY"
	// CodeLimitExceeded tells that the list is above the rate of the sandbox.
	CodeLimitExceeded = "LIMIT_EXCEEDED"
)

// Timeout limits the handshake, and each touch list with its reply, to this long.
const Timeout = 10 * time.Second
