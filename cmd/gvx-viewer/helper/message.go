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

// The types of the messages, see Helper.java. A message has its type in one byte, the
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

// reader divides the output of the program into its messages. receive must not keep data.
type reader struct {
	receive func(kind byte, data []byte) error
	left    []byte // the start of a message
}

// Write takes a part of the output.
func (r *reader) Write(p []byte) (int, error) {
	b := p
	if len(r.left) > 0 {
		r.left = append(r.left, p...)
		b = r.left
	}
	for len(b) >= headSize {
		size := binary.BigEndian.Uint32(b[1:])
		if size > maxData {
			return 0, errMessage
		}
		end := headSize + int(size)
		if len(b) < end {
			break
		}
		if err := r.receive(b[0], b[headSize:end]); err != nil {
			return 0, err
		}
		b = b[end:]
	}
	r.left = append(r.left[:0], b...)
	return len(p), nil
}
