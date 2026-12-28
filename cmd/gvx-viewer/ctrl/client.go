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

package ctrl

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"os"
	"slices"
	"strings"
	"time"
)

// Contact is one finger of a touch list. ID names the finger across lists. X and
// Y run from 0 to MaxCoordinate over the whole screen.
type Contact struct {
	ID uint32 `json:"id"`
	X  int32  `json:"x"`
	Y  int32  `json:"y"`
}

// Error is an error that the server gives in a reply.
type Error struct {
	Code      string `json:"code"`
	Message   string `json:"message"`
	Retryable bool   `json:"retryable"`
}

// Error returns the code and the message of the server. It quotes both, so a
// control character of the server cannot change the log line of the viewer.
func (e *Error) Error() string {
	return fmt.Sprintf("ctrl: the server refused the request: code %q, message %q", e.Code, e.Message)
}

// errBadList tells that a touch list breaks a limit of input.touch. Touch then
// sends nothing.
var errBadList = errors.New("ctrl: the touch list breaks a limit")

// helloRequest is the payload of the HELLO frame of the client.
type helloRequest struct {
	Version int    `json:"version"`
	Token   string `json:"token,omitempty"`
	Client  string `json:"client"`
}

// helloReply is the part of the HELLO frame of the server that the client reads.
type helloReply struct {
	OK           bool     `json:"ok"`
	Version      int      `json:"version"`
	Capabilities []string `json:"capabilities"`
	Error        *Error   `json:"error"`
}

// touchRequest is the payload of a REQUEST frame of input.touch.
type touchRequest struct {
	Method string      `json:"method"`
	Params touchParams `json:"params"`
}

// touchParams is the params object of input.touch: the full list of contacts.
type touchParams struct {
	Contacts []Contact `json:"contacts"`
}

// reply is the payload of a RESPONSE frame. The result of input.touch is empty,
// so the client does not read it.
type reply struct {
	OK    bool   `json:"ok"`
	Error *Error `json:"error"`
}

// frame is one frame that the client read. The client reads no flags and no channel.
type frame struct {
	typ     byte
	stream  uint32
	payload []byte
}

// Client is one connection to the control socket of a sandbox. It sends one
// request at a time. Close may run during a request, and it ends the request.
type Client struct {
	nc      net.Conn
	timeout time.Duration // the limit of the handshake and of each request
	next    uint32        // the stream ID of the next request; odd
}

// Dial connects to the control socket at path and runs the handshake. The path
// can start with unix:// or unix:, as the address of the server can. Dial reads
// the token from the file of the socket path + ".token" when that file exists.
// It fails when the server does not allow input.touch.
func Dial(path string) (*Client, error) {
	return dialWith(path, func(p string) (net.Conn, error) {
		return net.DialTimeout("unix", p, Timeout)
	})
}

// dialWith removes the scheme from path, reads the token of the socket, connects
// with connect, and runs the handshake.
func dialWith(path string, connect func(string) (net.Conn, error)) (*Client, error) {
	path = socketPath(path)
	if path == "" {
		return nil, errors.New("ctrl: the socket path is empty")
	}
	token, err := ReadToken(path)
	if err != nil {
		return nil, err
	}
	nc, err := connect(path)
	if err != nil {
		return nil, fmt.Errorf("ctrl: connect: %w", err)
	}
	c, err := handshake(nc, token, Timeout)
	if err != nil {
		nc.Close()
		return nil, err
	}
	return c, nil
}

// socketPath returns path without the prefix unix:// or unix:. The control
// endpoint of gvx accepts both prefixes for a Unix socket.
func socketPath(path string) string {
	if p, ok := strings.CutPrefix(path, "unix://"); ok {
		return p
	}
	return strings.TrimPrefix(path, "unix:")
}

// ReadToken returns the token in the file path + ".token", without its line end.
// It returns an empty token when the file does not exist. A file above
// maxTokenBytes gives an error.
func ReadToken(path string) (string, error) {
	f, err := os.Open(path + ".token")
	if errors.Is(err, fs.ErrNotExist) {
		return "", nil
	}
	if err != nil {
		return "", fmt.Errorf("ctrl: read the token: %w", err)
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxTokenBytes+1))
	if err != nil {
		return "", fmt.Errorf("ctrl: read the token: %w", err)
	}
	if len(data) > maxTokenBytes {
		return "", fmt.Errorf("ctrl: the token file is above the limit of %d bytes", maxTokenBytes)
	}
	return strings.TrimRight(string(data), "\r\n"), nil
}

// handshake writes the preface and HELLO with token on nc, and reads the HELLO of
// the server. The handshake must end within timeout. The caller closes nc after
// an error.
func handshake(nc net.Conn, token string, timeout time.Duration) (*Client, error) {
	if err := nc.SetDeadline(time.Now().Add(timeout)); err != nil {
		return nil, fmt.Errorf("ctrl: set the deadline: %w", err)
	}
	p, err := json.Marshal(helloRequest{Version: protocolVersion, Token: token, Client: clientName})
	if err != nil {
		return nil, fmt.Errorf("ctrl: encode HELLO: %w", err)
	}
	msg, err := appendFrame([]byte(preface), frameHello, 0, p)
	if err != nil {
		return nil, err
	}
	if _, err := nc.Write(msg); err != nil {
		return nil, fmt.Errorf("ctrl: write HELLO: %w", err)
	}
	f, err := readFrame(nc)
	if err != nil {
		return nil, fmt.Errorf("ctrl: read HELLO: %w", err)
	}
	if f.typ != frameHello || f.stream != 0 {
		return nil, fmt.Errorf("ctrl: the server sent the frame type %#x on stream %d, want HELLO", f.typ, f.stream)
	}
	var r helloReply
	if err := json.Unmarshal(f.payload, &r); err != nil {
		return nil, fmt.Errorf("ctrl: decode HELLO: %w", err)
	}
	if !r.OK {
		if r.Error != nil {
			return nil, r.Error
		}
		return nil, errors.New("ctrl: the server refused HELLO without an error")
	}
	if r.Version != protocolVersion {
		return nil, fmt.Errorf("ctrl: the server speaks version %d, want %d", r.Version, protocolVersion)
	}
	if !slices.Contains(r.Capabilities, capTouch) {
		return nil, fmt.Errorf("ctrl: the socket does not allow %s: the sandbox has no touch screen, or the policy of the socket refuses touch input", capTouch)
	}
	return &Client{nc: nc, timeout: timeout, next: 1}, nil
}

// Touch sends one list of contacts through input.touch and waits for the reply.
// A refusal of the server gives an *Error. A list that breaks a limit of the
// list gives an error, and Touch then sends nothing. The request and its reply
// must end within the timeout of the client.
func (c *Client) Touch(contacts []Contact) error {
	if err := validateList(contacts); err != nil {
		return err
	}
	if contacts == nil {
		// A nil list encodes as null. The server accepts it, but the wire copy
		// sends the empty list that the document names.
		contacts = []Contact{}
	}
	p, err := json.Marshal(touchRequest{Method: methodTouch, Params: touchParams{Contacts: contacts}})
	if err != nil {
		return fmt.Errorf("ctrl: encode the request: %w", err)
	}
	stream := c.next
	c.next += 2
	msg, err := appendFrame(nil, frameRequest, stream, p)
	if err != nil {
		return err
	}
	if err := c.nc.SetDeadline(time.Now().Add(c.timeout)); err != nil {
		return fmt.Errorf("ctrl: set the deadline: %w", err)
	}
	if _, err := c.nc.Write(msg); err != nil {
		return fmt.Errorf("ctrl: write the request: %w", err)
	}
	return c.readReply(stream)
}

// readReply reads frames until the RESPONSE of stream. It answers a PING on
// stream 0 with a PONG. A server can also send frames that do not end the
// request. readReply skips them: DATA, EVENT, WINDOW_UPDATE, PONG, GOAWAY, and a
// RESPONSE or CANCEL of another stream. A CANCEL of stream ends the request with
// an error. HELLO, REQUEST, a PING on another stream, and an unknown type are
// errors.
func (c *Client) readReply(stream uint32) error {
	for {
		f, err := readFrame(c.nc)
		if err != nil {
			return fmt.Errorf("ctrl: read the reply: %w", err)
		}
		switch {
		case f.typ == frameResponse && f.stream == stream:
			return decodeReply(f.payload)
		case f.typ == frameCancel && f.stream == stream:
			return fmt.Errorf("ctrl: the server canceled the request: %q", f.payload)
		case f.typ == framePing && f.stream == 0:
			if err := c.pong(f.payload); err != nil {
				return err
			}
		case f.typ == frameResponse, f.typ == frameCancel, f.typ == frameData,
			f.typ == frameEvent, f.typ == frameWindowUpdate, f.typ == framePong,
			f.typ == frameGoAway:
			// The frame does not end the request.
		default:
			return fmt.Errorf("ctrl: the server sent the frame type %#x on stream %d during the request on stream %d", f.typ, f.stream, stream)
		}
	}
}

// pong answers a PING with a PONG on stream 0 that carries the same payload.
func (c *Client) pong(payload []byte) error {
	msg, err := appendFrame(nil, framePong, 0, payload)
	if err != nil {
		return err
	}
	if _, err := c.nc.Write(msg); err != nil {
		return fmt.Errorf("ctrl: write PONG: %w", err)
	}
	return nil
}

// decodeReply returns nil for a RESPONSE payload that is ok, and the error of
// the server for a refusal.
func decodeReply(payload []byte) error {
	var r reply
	if err := json.Unmarshal(payload, &r); err != nil {
		return fmt.Errorf("ctrl: decode the reply: %w", err)
	}
	if r.OK {
		return nil
	}
	if r.Error == nil {
		return errors.New("ctrl: the server refused the request without an error")
	}
	return r.Error
}

// Close closes the connection.
func (c *Client) Close() error {
	return c.nc.Close()
}

// validateList returns an error that wraps errBadList when contacts has more
// than MaxContacts contacts, a repeated ID, or a coordinate outside 0 to
// MaxCoordinate.
func validateList(contacts []Contact) error {
	if len(contacts) > MaxContacts {
		return fmt.Errorf("%w: it has %d contacts, above the limit of %d", errBadList, len(contacts), MaxContacts)
	}
	for i, k := range contacts {
		if k.X < 0 || k.X > MaxCoordinate || k.Y < 0 || k.Y > MaxCoordinate {
			return fmt.Errorf("%w: the contact %d has a coordinate outside 0 to %d", errBadList, k.ID, MaxCoordinate)
		}
		for _, earlier := range contacts[:i] {
			if earlier.ID == k.ID {
				return fmt.Errorf("%w: two contacts have the ID %d", errBadList, k.ID)
			}
		}
	}
	return nil
}

// appendFrame appends a frame of type typ on stream with the payload p to b. The
// flags and the channel are 0. A payload above maxPayload gives an error.
func appendFrame(b []byte, typ byte, stream uint32, p []byte) ([]byte, error) {
	if len(p) > maxPayload {
		return nil, fmt.Errorf("ctrl: a payload of %d bytes is above the limit of %d bytes", len(p), maxPayload)
	}
	var h [headerSize]byte
	h[offType] = typ
	binary.BigEndian.PutUint32(h[offStream:offLength], stream)
	binary.BigEndian.PutUint32(h[offLength:headerSize], uint32(len(p)))
	b = append(b, h[:]...)
	return append(b, p...), nil
}

// readFrame reads one frame from r. A payload length above maxPayload gives an
// error before the payload is read.
func readFrame(r io.Reader) (frame, error) {
	var h [headerSize]byte
	if _, err := io.ReadFull(r, h[:]); err != nil {
		return frame{}, err
	}
	n := binary.BigEndian.Uint32(h[offLength:headerSize])
	if n > maxPayload {
		return frame{}, fmt.Errorf("a payload of %d bytes is above the limit of %d bytes", n, maxPayload)
	}
	p := make([]byte, n)
	if _, err := io.ReadFull(r, p); err != nil {
		return frame{}, err
	}
	return frame{typ: h[offType], stream: binary.BigEndian.Uint32(h[offStream:offLength]), payload: p}, nil
}
