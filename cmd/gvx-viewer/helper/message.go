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

import "encoding/binary"

// The types of the messages of the program Helper, see Helper.java. A message has its type in one byte, the
// size of its data in four bytes, and the data.
const (
	typeText    = 'T' // the text of the clipboard in UTF-8, in both directions
	typeSound   = 'S' // sound of Android
	typeVoice   = 'V' // sound for the microphone of Android
	typeProblem = 'P' // the reason why a function does not work
)

const (
	headSize = 5
	// maxData is the size of the largest data of a message.
	maxData = 1 << 20
)

// appendMessage appends one message to b.
func appendMessage(b []byte, kind byte, data []byte) []byte {
	b = append(b, kind)
	b = binary.BigEndian.AppendUint32(b, uint32(len(data)))
	return append(b, data...)
}

// messageSize returns the size of the first message in b, for a splitter.
func messageSize(b []byte) (int, error) {
	if len(b) < headSize {
		return headSize, nil
	}
	size := binary.BigEndian.Uint32(b[1:])
	if size > maxData {
		return 0, errMessage
	}
	return headSize + int(size), nil
}

// splitter divides a stream into its parts.
type splitter struct {
	// size returns the size of the first part of b, which is not empty. It returns a size above
	// len(b) when b does not have the complete part.
	size func(b []byte) (int, error)
	// receive gets each part. It must not keep it.
	receive func(part []byte) error
	left    []byte // the start of a part
}

// Write takes the next bytes of the stream.
func (s *splitter) Write(p []byte) (int, error) {
	b := p
	if len(s.left) > 0 {
		s.left = append(s.left, p...)
		b = s.left
	}
	for len(b) > 0 {
		size, err := s.size(b)
		if err != nil {
			return 0, err
		}
		if size > len(b) {
			break
		}
		if err := s.receive(b[:size]); err != nil {
			return 0, err
		}
		b = b[size:]
	}
	s.left = append(s.left[:0], b...)
	return len(p), nil
}
