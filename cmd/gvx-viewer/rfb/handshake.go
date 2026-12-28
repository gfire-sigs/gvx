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

package rfb

import (
	"bufio"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"slices"
)

// ErrSecurity reports a server that needs a password or offers no security type that this client supports.
var ErrSecurity = errors.New("rfb: the server needs a password or an unknown security type")

// versionLen is the length of a version text such as "RFB 003.008\n".
const versionLen = 12

// setPixelFormat is the SetPixelFormat message. It asks for 32 bits per pixel
// and the bytes R, G, B, and an unused byte.
var setPixelFormat = []byte{
	0, 0, 0, 0, // message type 0 and 3 padding bytes
	0x20, 0x18, 0x00, 0x01, // 32 bits per pixel, depth 24, big-endian flag 0, true color
	0x00, 0xff, 0x00, 0xff, 0x00, 0xff, // maximum red, green, and blue: 255
	0x00, 0x08, 0x10, // shifts: red 0, green 8, blue 16
	0, 0, 0, // padding
}

// encodingsMessage returns the SetEncodings message for ZRLE, CopyRect, Raw, and DesktopSize.
func encodingsMessage() []byte {
	encs := []int32{encZRLE, encCopyRect, encRaw, encDesktopSize}
	b := []byte{2, 0, 0, 0} // message type 2 and 1 padding byte, then the count
	binary.BigEndian.PutUint16(b[2:], uint16(len(encs)))
	for _, e := range encs {
		b = binary.BigEndian.AppendUint32(b, uint32(e))
	}
	return b
}

// Handshake runs the protocol up to ServerInit, sends the pixel format and the
// encodings, and returns the connection.
func Handshake(rw io.ReadWriter) (*Conn, error) {
	c := &Conn{rw: rw, br: bufio.NewReader(rw)}
	if err := c.readVersion(); err != nil {
		return nil, err
	}
	// The client answers with the version that it chose: 3.3, 3.7, or 3.8.
	if err := c.write([]byte(fmt.Sprintf("RFB 003.%03d\n", c.version))); err != nil {
		return nil, err
	}
	if err := c.security(); err != nil {
		return nil, err
	}
	if err := c.write([]byte{1}); err != nil { // ClientInit: shared
		return nil, err
	}
	if err := c.readServerInit(); err != nil {
		return nil, err
	}
	if err := c.write(setPixelFormat); err != nil {
		return nil, err
	}
	if err := c.write(encodingsMessage()); err != nil {
		return nil, err
	}
	return c, nil
}

// readVersion reads the version text of the server and sets c.version.
func (c *Conn) readVersion() error {
	var t [versionLen]byte
	if _, err := io.ReadFull(c.br, t[:]); err != nil {
		return fmt.Errorf("rfb: read the server version: %w", err)
	}
	v, err := parseVersion(t[:])
	if err != nil {
		return err
	}
	c.version = v
	return nil
}

// parseVersion returns 3, 7, or 8 for the version text t. A major above 3,
// or a minor above 8 with major 3, uses 8. Any other text is an error.
func parseVersion(t []byte) (int, error) {
	if len(t) != versionLen || string(t[:4]) != "RFB " || t[7] != '.' || t[11] != '\n' {
		return 0, fmt.Errorf("rfb: the version text %q has the wrong form", t)
	}
	major, okMajor := decimal(t[4:7])
	minor, okMinor := decimal(t[8:11])
	if !okMajor || !okMinor {
		return 0, fmt.Errorf("rfb: the version text %q has a non-digit", t)
	}
	switch {
	case major > 3, major == 3 && minor > 8:
		return 8, nil
	case major == 3 && (minor == 3 || minor == 7 || minor == 8):
		return minor, nil
	}
	return 0, fmt.Errorf("rfb: the server version %d.%03d is not supported", major, minor)
}

// decimal returns the value of three decimal digits. It reports false for any other byte.
func decimal(d []byte) (int, bool) {
	n := 0
	for _, b := range d {
		if b < '0' || b > '9' {
			return 0, false
		}
		n = n*10 + int(b-'0')
	}
	return n, true
}

// security runs steps 3 to 5. It selects security type 1 or returns an error.
func (c *Conn) security() error {
	if c.version == 3 {
		return c.security33()
	}
	return c.securityList()
}

// security33 reads the single security type of version 3.3.
func (c *Conn) security33() error {
	t, err := readU32(c.br)
	if err != nil {
		return fmt.Errorf("rfb: read the security type: %w", err)
	}
	switch t {
	case 0:
		return c.refused()
	case 1:
		return nil
	}
	return ErrSecurity
}

// securityList runs steps 4 and 5 for the versions 3.7 and 3.8.
func (c *Conn) securityList() error {
	n, err := readU8(c.br)
	if err != nil {
		return fmt.Errorf("rfb: read the number of security types: %w", err)
	}
	if n == 0 {
		return c.refused()
	}
	types := make([]byte, n)
	if _, err := io.ReadFull(c.br, types); err != nil {
		return fmt.Errorf("rfb: read the security types: %w", err)
	}
	if !slices.Contains(types, 1) {
		return ErrSecurity
	}
	if err := c.write([]byte{1}); err != nil {
		return err
	}
	if c.version != 8 {
		return nil
	}
	result, err := readU32(c.br)
	if err != nil {
		return fmt.Errorf("rfb: read the security result: %w", err)
	}
	if result != 0 {
		return c.refused()
	}
	return nil
}

// refused reads the reason of a failure and returns it as an error. The error text
// keeps the first 256 bytes of the reason, so a long reason cannot fill a log.
func (c *Conn) refused() error {
	reason, err := readText(c.br, "reason")
	if err != nil {
		return err
	}
	return fmt.Errorf("rfb: the server refused the connection: %.256q", reason)
}

// readServerInit reads ServerInit. It validates the size before it reads the name.
func (c *Conn) readServerInit() error {
	w, err := readU16(c.br)
	if err != nil {
		return fmt.Errorf("rfb: read the width: %w", err)
	}
	h, err := readU16(c.br)
	if err != nil {
		return fmt.Errorf("rfb: read the height: %w", err)
	}
	if _, err := c.br.Discard(16); err != nil { // server pixel format, unused
		return fmt.Errorf("rfb: read the server pixel format: %w", err)
	}
	if err := checkSize(int(w), int(h)); err != nil {
		return err
	}
	name, err := readText(c.br, "desktop name")
	if err != nil {
		return err
	}
	c.Name = name
	c.smu.Lock()
	c.w, c.h = int(w), int(h)
	c.smu.Unlock()
	return nil
}

// write sends b to the server in one call. It holds wmu during the call.
func (c *Conn) write(b []byte) error {
	c.wmu.Lock()
	defer c.wmu.Unlock()
	n, err := c.rw.Write(b)
	if err != nil {
		return fmt.Errorf("rfb: write: %w", err)
	}
	if n != len(b) {
		return fmt.Errorf("rfb: write: %w", io.ErrShortWrite)
	}
	return nil
}
