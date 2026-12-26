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

//go:build linux

// Command permprobe verifies the order of the name lookup and the write
// permission test in unlink, rmdir, and rename, on the root file system of a
// guest. The probe starts as root. It builds a test tree under
// /gvx-permprobe, drops to uid 1000, and runs the calls as that user. Each step
// prints one line: "<step> ok" when it passes, or "<step> FAILED: <error>"
// when it fails. The probe exits with 0 only when every step passes.
//
// Usage:
//
//	permprobe
//
// Linux gives ENOENT for a missing name, even when the caller cannot write
// the directory. The probe verifies that gVisor gives the same errno. A missing
// name must not give EACCES, because rm -f and dpkg ignore ENOENT.
package main

import (
	"errors"
	"fmt"
	"os"
	"syscall"
)

const (
	// root is the test tree. It is on the root file system of the guest.
	root = "/gvx-permprobe"
	// dir is the directory that the user cannot write.
	dir = root + "/dir"
	// file is an existing file in dir.
	file = dir + "/file"
	// sub is an existing empty directory in dir.
	sub = dir + "/sub"
	// userID is the user that runs the calls. It is not root.
	userID = 1000
)

// failed records whether a step failed.
var failed bool

// step prints the outcome of one call. The call passes when its error is want.
func step(name string, err error, want syscall.Errno) {
	if errors.Is(err, want) {
		fmt.Println(name, "ok")
		return
	}
	failed = true
	fmt.Printf("%s FAILED: got %v, want %v\n", name, err, want)
}

// build creates the test tree as root. Root owns every entry, and dir has mode
// 0555, so the user can search dir but cannot write it.
func build() error {
	if err := os.RemoveAll(root); err != nil {
		return err
	}
	if err := os.Mkdir(root, 0o755); err != nil {
		return err
	}
	if err := os.Mkdir(dir, 0o755); err != nil {
		return err
	}
	if err := os.WriteFile(file, []byte("data"), 0o644); err != nil {
		return err
	}
	if err := os.Mkdir(sub, 0o755); err != nil {
		return err
	}
	return os.Chmod(dir, 0o555)
}

// dropToUser sets the real, effective, and saved IDs of the process to the
// test user. Go applies the change to every thread of the process.
func dropToUser() error {
	if err := syscall.Setresgid(userID, userID, userID); err != nil {
		return err
	}
	return syscall.Setresuid(userID, userID, userID)
}

func main() {
	if err := build(); err != nil {
		fmt.Println("setup FAILED:", err)
		os.Exit(1)
	}
	if err := dropToUser(); err != nil {
		fmt.Println("setuid FAILED:", err)
		os.Exit(1)
	}

	step("unlink missing", syscall.Unlink(dir+"/missing"), syscall.ENOENT)
	step("rmdir missing", syscall.Rmdir(dir+"/missing"), syscall.ENOENT)
	step("rename missing", syscall.Rename(dir+"/missing", dir+"/other"), syscall.ENOENT)

	step("unlink existing refused", syscall.Unlink(file), syscall.EACCES)
	step("rmdir existing refused", syscall.Rmdir(sub), syscall.EACCES)
	step("rename existing refused", syscall.Rename(file, dir+"/moved"), syscall.EACCES)

	if _, err := os.Stat(file); err != nil {
		fmt.Println("tree kept FAILED:", err)
		failed = true
	} else {
		fmt.Println("tree kept ok")
	}
	if failed {
		os.Exit(1)
	}
}
