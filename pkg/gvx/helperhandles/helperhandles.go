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

// Package helperhandles defines the environment variable that lists the
// inherited handles of a Windows helper process. The sandbox writes the value
// when it starts the helper. The helper reads the value to find its handles.
//
// The package imports only the standard library, so a helper program can use
// it without the Sentry.
package helperhandles

import (
	"errors"
	"fmt"
	"strconv"
	"strings"
)

// Env is the name of the environment variable.
const Env = "GVX_HELPER_HANDLES"

// Format returns the value of Env for handles. The value holds the handles in
// order, in decimal, separated by commas.
func Format(handles []uintptr) string {
	values := make([]string, len(handles))
	for i, h := range handles {
		values[i] = strconv.FormatUint(uint64(h), 10)
	}
	return strings.Join(values, ",")
}

// Parse returns the handles of a value of Env. It refuses an empty value, an
// empty entry, a handle of zero, and an entry that is not plain decimal.
func Parse(value string) ([]uintptr, error) {
	if value == "" {
		return nil, errors.New("helperhandles: the handle list is empty")
	}
	parts := strings.Split(value, ",")
	handles := make([]uintptr, len(parts))
	for i, part := range parts {
		v, err := strconv.ParseUint(part, 10, strconv.IntSize)
		if err != nil {
			return nil, fmt.Errorf("helperhandles: entry %d (%q) is not a decimal handle: %w", i, part, err)
		}
		if v == 0 || strconv.FormatUint(v, 10) != part {
			return nil, fmt.Errorf("helperhandles: entry %d (%q) is not a canonical non-zero handle", i, part)
		}
		handles[i] = uintptr(v)
	}
	return handles, nil
}
