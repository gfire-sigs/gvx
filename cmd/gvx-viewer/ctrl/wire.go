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

// Package ctrl is a client of the control socket of a gvx sandbox, for the
// method input.touch only. It holds its own copy of the wire format: the frame
// header, HELLO, REQUEST, RESPONSE, and the reply to PING. It skips the other
// frames that a server can send. It uses only the standard library, and its
// errors start with "ctrl: ".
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

	// maxPayload is the largest payload that the client writes or reads. The
	// server reads at most this much before HELLO, and a touch reply is smaller.
	maxPayload = 64 << 10

	// maxTokenBytes is the largest token file that the client reads.
	maxTokenBytes = 256

	// methodTouch is the method of a touch list.
	methodTouch = "input.touch"
	// capTouch is the capability in HELLO that allows methodTouch.
	capTouch = "input.touch"
	// clientName is the client name in HELLO.
	clientName = "gvx-viewer"
)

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

// Timeout limits the handshake, and each request with its reply, to this long.
const Timeout = 10 * time.Second
