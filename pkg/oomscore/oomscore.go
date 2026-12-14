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

// Package oomscore reads and raises `oom_score_adj` values.
package oomscore

import (
	"fmt"
	"os"
	"strconv"
	"strings"

	"z.gfire.dev/gvx/internal/xsys/unix"
	"z.gfire.dev/gvx/pkg/log"
)

// Get reads the `oom_score_adj` of the process `pid`.
func Get(pid int) (int, error) {
	data, err := os.ReadFile(fmt.Sprintf("/proc/%d/oom_score_adj", pid))
	if err != nil {
		return 0, err
	}
	return strconv.Atoi(strings.TrimSpace(string(data)))
}

// RaiseSelfToZero sets the `oom_score_adj` of the current process to 0
// if it is negative. Best-effort. Useful to ensure the caller process gets
// killed by the Linux OOM killer over more important host processes.
func RaiseSelfToZero() {
	if err := RaiseSelf(0); err != nil {
		log.Warningf("Failed to raise oom_score_adj to 0: %v", err)
	}
}

// RaiseSelf sets the `oom_score_adj` of the current process to at least
// `floor`.
func RaiseSelf(floor int) error {
	const path = "/proc/self/oom_score_adj"
	fd, err := unix.Open(path, unix.O_RDWR|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		return fmt.Errorf("cannot open %s: %w", path, err)
	}
	defer unix.Close(fd)
	var buf [16]byte
	n, err := unix.Read(fd, buf[:])
	if err != nil {
		return fmt.Errorf("cannot read %s: %w", path, err)
	}
	score, err := strconv.Atoi(strings.TrimSpace(string(buf[:n])))
	if err != nil {
		return fmt.Errorf("cannot parse %s: %w", path, err)
	}
	if score >= floor {
		return nil
	}
	if _, err := unix.Pwrite(fd, []byte(strconv.Itoa(floor)), 0); err != nil {
		return fmt.Errorf("cannot write %s: %w", path, err)
	}
	log.Infof("Raised oom_score_adj from %d to %d", score, floor)
	return nil
}
