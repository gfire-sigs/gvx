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
	"encoding/binary"
	"errors"
	"fmt"
	"time"
)

// errEnd tells that a file is not complete.
var errEnd = errors.New("the boxes do not end at the end of the file")

// boxes splits data into the boxes of an MP4 file and returns their contents by their
// types. The last box must end exactly at the end of data.
func boxes(data []byte) (map[string][]byte, error) {
	list := map[string][]byte{}
	for len(data) > 0 {
		if len(data) < 8 {
			return nil, errEnd
		}
		size, head := uint64(binary.BigEndian.Uint32(data)), uint64(8)
		if size == 1 && len(data) >= 16 { // a box with a long size
			size, head = binary.BigEndian.Uint64(data[8:]), 16
		}
		if size < head || size > uint64(len(data)) {
			return nil, errEnd
		}
		list[string(data[4:8])] = data[head:size]
		data = data[size:]
	}
	return list, nil
}

// videoLength returns the length of the complete MP4 file data.
func videoLength(data []byte) (time.Duration, error) {
	top, err := boxes(data)
	if err != nil {
		return 0, err
	}
	for _, name := range []string{"ftyp", "moov", "mdat"} {
		if _, ok := top[name]; !ok {
			return 0, fmt.Errorf("the file has no box %s", name)
		}
	}
	movie, err := boxes(top["moov"])
	if err != nil {
		return 0, fmt.Errorf("the box moov: %w", err)
	}
	header := movie["mvhd"]
	var scale, length uint64
	switch {
	case len(header) >= 20 && header[0] == 0:
		scale, length = uint64(binary.BigEndian.Uint32(header[12:])), uint64(binary.BigEndian.Uint32(header[16:]))
	case len(header) >= 32 && header[0] == 1:
		scale, length = uint64(binary.BigEndian.Uint32(header[20:])), binary.BigEndian.Uint64(header[24:])
	}
	if scale == 0 {
		return 0, errors.New("the file has no usable box mvhd")
	}
	return time.Duration(length) * time.Second / time.Duration(scale), nil
}
