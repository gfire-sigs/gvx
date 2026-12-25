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

package main

import (
	"bufio"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"time"
	"unicode/utf8"

	"github.com/ironpark/ggfx/virgl"
	"z.gfire.dev/gvx/ext/extensions/gpu/gpuproto"
)

// compilerArg is the only argument of the program in compiler mode.
const compilerArg = "--compiler"

// The limits of the compiler process and of its protocol. A test sets other time and memory limits on
// one compiler client.
const (
	// compilerTimeLimit is the longest time that the worker waits for one compile. After it, the worker
	// ends the compiler process, and the device records the failure of the text.
	compilerTimeLimit = 5 * time.Second
	// submitCompileBudget bounds the cumulative shader compile time of a single
	// SUBMIT so slow multi-shader batches stay strictly below DefaultSubmitTimeout (30 s).
	submitCompileBudget = 15 * time.Second
	// compilerMemoryLimit is the largest committed memory of the compiler process, in bytes. The job of
	// the process refuses a commit above it.
	compilerMemoryLimit = 1 << 30
	// maxCompileNameBytes is the longest entry point name and the longest target name of a request. A
	// request keeps each length in one byte.
	maxCompileNameBytes = math.MaxUint8
	// compileFixedBytes is the fixed part of a request: the two name lengths and the two longest names.
	compileFixedBytes = 2 + 2*maxCompileNameBytes
	// maxCompileRequestBytes is the largest value of the length field of a request: the shader text
	// limit of the decoder plus the fixed part.
	maxCompileRequestBytes = virgl.MaxCompileTextBytes + compileFixedBytes
	// maxCompileCodeBytes is the largest bytecode of a reply.
	maxCompileCodeBytes = 16 << 20
	// maxCompileErrorBytes is the largest error text of a reply. The compiler process sends the start of
	// a longer text.
	maxCompileErrorBytes = 4 << 10
)

// The status byte of a reply.
const (
	compileOK     byte = 0 // the payload is the bytecode
	compileFailed byte = 1 // the payload is the error text of the compiler
)

const (
	// compileRequestHeaderBytes is the length field of a request.
	compileRequestHeaderBytes = 4
	// compileReplyHeaderBytes is the status byte and the length field of a reply.
	compileReplyHeaderBytes = 5
)

// compileRequest is one request of the compiler protocol: the HLSL text of one stage, its entry point,
// and its target profile.
//
// A request is a little-endian uint32 n and n bytes. The first two bytes hold the length of the entry
// point name and the length of the target name. Then come the entry point name, the target name, and
// the text. n is at most maxCompileRequestBytes.
type compileRequest struct {
	src, entry, target string
}

// appendCompileRequest appends the frame of r to b. It returns an error when a part of r is longer than
// its limit, because the compiler process refuses such a frame.
func appendCompileRequest(b []byte, r compileRequest) ([]byte, error) {
	switch {
	case len(r.src) > virgl.MaxCompileTextBytes:
		return nil, fmt.Errorf("the text has %d bytes, the limit is %d", len(r.src), virgl.MaxCompileTextBytes)
	case len(r.entry) > maxCompileNameBytes:
		return nil, fmt.Errorf("the entry point name has %d bytes, the limit is %d", len(r.entry), maxCompileNameBytes)
	case len(r.target) > maxCompileNameBytes:
		return nil, fmt.Errorf("the target name has %d bytes, the limit is %d", len(r.target), maxCompileNameBytes)
	}
	n := 2 + len(r.entry) + len(r.target) + len(r.src)
	b = binary.LittleEndian.AppendUint32(b, uint32(n))
	b = append(b, byte(len(r.entry)), byte(len(r.target)))
	b = append(b, r.entry...)
	b = append(b, r.target...)
	return append(b, r.src...), nil
}

// readCompileRequest reads one request. It returns io.EOF when the input ends before the first byte of
// a request. It verifies the length field before it allocates the request.
func readCompileRequest(r io.Reader) (compileRequest, error) {
	var head [compileRequestHeaderBytes]byte
	if _, err := io.ReadFull(r, head[:]); err != nil {
		return compileRequest{}, err
	}
	n := binary.LittleEndian.Uint32(head[:])
	if n < 2 || n > maxCompileRequestBytes {
		return compileRequest{}, fmt.Errorf("a request of %d bytes, want 2 to %d", n, maxCompileRequestBytes)
	}
	body := make([]byte, n)
	if _, err := io.ReadFull(r, body); err != nil {
		return compileRequest{}, fmt.Errorf("read a request of %d bytes: %w", n, noEOF(err))
	}
	entryLen, targetLen := int(body[0]), int(body[1])
	names := body[2:]
	if entryLen+targetLen > len(names) {
		return compileRequest{}, fmt.Errorf("the names of %d and %d bytes do not fit in a request of %d bytes", entryLen, targetLen, n)
	}
	return compileRequest{
		entry:  string(names[:entryLen]),
		target: string(names[entryLen : entryLen+targetLen]),
		src:    string(names[entryLen+targetLen:]),
	}, nil
}

// compileReply is one reply of the compiler protocol: the bytecode of a compile, or the error text of
// the compiler when failed is true.
//
// A reply is a status byte, a little-endian uint32 n, and n bytes. The status compileOK gives 1 to
// maxCompileCodeBytes bytes of bytecode. The status compileFailed gives at most maxCompileErrorBytes of
// error text.
type compileReply struct {
	code    []byte
	failed  bool
	message string
}

// appendCompileReply appends the reply of a compile with the bytecode code and the error err to b. A
// bytecode that does not fit in a reply gives an error reply. The reply keeps the start of a long error
// text, with whole UTF-8 characters.
func appendCompileReply(b, code []byte, err error) []byte {
	switch {
	case err != nil:
	case len(code) == 0:
		err = errors.New("compiler: the compiler gave no bytecode")
	case len(code) > maxCompileCodeBytes:
		err = fmt.Errorf("compiler: the bytecode has %d bytes, the limit is %d", len(code), maxCompileCodeBytes)
	default:
		b = append(b, compileOK)
		b = binary.LittleEndian.AppendUint32(b, uint32(len(code)))
		return append(b, code...)
	}
	msg := err.Error()
	if len(msg) > maxCompileErrorBytes {
		n := maxCompileErrorBytes
		for n > 0 && !utf8.RuneStart(msg[n]) {
			n--
		}
		msg = msg[:n]
	}
	b = append(b, compileFailed)
	b = binary.LittleEndian.AppendUint32(b, uint32(len(msg)))
	return append(b, msg...)
}

// readCompileReply reads one reply. It verifies the status and the length before it allocates the
// payload. The compiler process does not get trust, so a reply that breaks the frame gives an error.
func readCompileReply(r io.Reader) (compileReply, error) {
	var head [compileReplyHeaderBytes]byte
	if _, err := io.ReadFull(r, head[:]); err != nil {
		return compileReply{}, noEOF(err)
	}
	status, n := head[0], binary.LittleEndian.Uint32(head[1:])
	switch {
	case status == compileOK && (n == 0 || n > maxCompileCodeBytes):
		return compileReply{}, fmt.Errorf("a reply with %d bytes of bytecode, want 1 to %d", n, maxCompileCodeBytes)
	case status == compileFailed && n > maxCompileErrorBytes:
		return compileReply{}, fmt.Errorf("a reply with %d bytes of error text, the limit is %d", n, maxCompileErrorBytes)
	case status != compileOK && status != compileFailed:
		return compileReply{}, fmt.Errorf("a reply with the status %d", status)
	}
	payload := make([]byte, n)
	if _, err := io.ReadFull(r, payload); err != nil {
		return compileReply{}, noEOF(err)
	}
	if status == compileFailed {
		return compileReply{failed: true, message: string(payload)}, nil
	}
	return compileReply{code: payload}, nil
}

// noEOF returns io.ErrUnexpectedEOF for io.EOF, because the end came inside a frame.
func noEOF(err error) error {
	if errors.Is(err, io.EOF) {
		return io.ErrUnexpectedEOF
	}
	return err
}

// runCompiler is the compiler mode of the program. It reads requests from in, compiles each one with
// compile, and writes each reply to out. It returns gpuproto.ExitOK when in ends between two requests.
// A request that breaks the frame, or a failed write, ends it with gpuproto.ExitProtocol. The worker
// then ends the job of the process.
func runCompiler(in io.Reader, out io.Writer, compile func(src, entry, target string) ([]byte, error)) int {
	r := bufio.NewReaderSize(pipeReader{in}, readBufferBytes)
	for {
		req, err := readCompileRequest(r)
		if errors.Is(err, io.EOF) {
			return gpuproto.ExitOK
		}
		if err != nil {
			return gpuproto.ExitProtocol
		}
		code, err := compile(req.src, req.entry, req.target)
		if _, err := out.Write(appendCompileReply(nil, code, err)); err != nil {
			return gpuproto.ExitProtocol
		}
	}
}
