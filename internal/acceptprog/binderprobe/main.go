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

// Command binderprobe runs one binder scenario per case. A case runs a server
// process and a client process on one binder device. Each process prints
// lines of the form "<case> <who> <n> <text>". The probe runs as root in a
// guest, and its output must be the same in every run.
//
// Usage:
//
//	binderprobe [-dir DIR] [-case NAME]
package main

import (
	"bytes"
	"encoding/binary"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"sync"
	"syscall"
	"time"
	"unsafe"
)

// roleLimit bounds the wait of one role for a peer step or a thread.
const roleLimit = 10 * time.Second

// caseLimit bounds the run of one case in the main process.
const caseLimit = 30 * time.Second

// env is the state of one role of one case.
type env struct {
	name string // case name
	path string // device path
	role string // server or client
	peer int    // PID of the server, for the client
	rd   *os.File
	wr   *os.File
	mu   sync.Mutex
	n    int // lines printed by this role
}

// out prints one line of this role. The line starts with the case name, the
// role, and the line number of the role.
func (e *env) out(format string, a ...any) {
	e.mu.Lock()
	e.n++
	n := e.n
	e.mu.Unlock()
	fmt.Printf("%s %s %d %s\n", e.name, e.role, n, fmt.Sprintf(format, a...))
}

// report prints the errno of a step, OK included.
func (e *env) report(err syscall.Errno) {
	e.out("errno=%s", errnoName(err))
}

// The check function prints the errno of a step only when the step fails.
func (e *env) check(err syscall.Errno) {
	if err != 0 {
		e.report(err)
	}
}

// signal sends one byte to the peer. It prints the errno when the write fails.
func (e *env) signal() {
	if _, err := e.wr.Write([]byte{1}); err != nil {
		e.report(errOf(err))
	}
}

// sendU32 sends a 4-byte little-endian value to the peer. It prints the errno
// when the write fails.
func (e *env) sendU32(v uint32) {
	if _, err := e.wr.Write(binary.LittleEndian.AppendUint32(nil, v)); err != nil {
		e.report(errOf(err))
	}
}

// waitOrExit returns the next value of ch, or the zero value when ch closes. It
// prints timeout and exits when neither comes in time.
func waitOrExit[T any](e *env, ch <-chan T) T {
	select {
	case v := <-ch:
		return v
	case <-time.After(roleLimit):
		e.out("timeout")
		os.Exit(1)
	}
	panic("unreachable")
}

// readFull reads n bytes from the peer. It returns false when the peer closed
// its end. It prints timeout and exits when the bytes do not come in time.
func (e *env) readFull(n int) ([]byte, bool) {
	type result struct {
		b  []byte
		ok bool
	}
	ch := make(chan result, 1)
	go func() {
		b := make([]byte, n)
		_, err := io.ReadFull(e.rd, b)
		ch <- result{b: b, ok: err == nil}
	}()
	r := waitOrExit(e, ch)
	return r.b, r.ok
}

// await waits for one byte from the peer. It returns false when the peer
// closed its end. It prints timeout and exits when no byte comes in time.
func (e *env) await() bool {
	_, ok := e.readFull(1)
	return ok
}

// recvU32 reads a 4-byte little-endian value from the peer.
func (e *env) recvU32() (uint32, bool) {
	b, ok := e.readFull(4)
	if !ok {
		return 0, false
	}
	return binary.LittleEndian.Uint32(b), true
}

// thread runs fn on a new locked OS thread. The returned channel closes when
// fn returns. A new thread has made no ioctl before fn runs.
func (e *env) thread(fn func()) chan struct{} {
	done := make(chan struct{})
	go func() {
		runtime.LockOSThread()
		defer close(done)
		fn()
	}()
	return done
}

// join waits for a thread from thread. It prints timeout when the thread does
// not end in time, and it returns false in that case. The role goes on.
func (e *env) join(done chan struct{}) bool {
	select {
	case <-done:
		return true
	case <-time.After(roleLimit):
		e.out("timeout")
		return false
	}
}

// openRaw opens the device and exits the role on an error. It makes no ioctl,
// so the thread that runs next is still new for the driver.
func (e *env) openRaw(nonblock bool) *dev {
	d, err := openDev(e.path, nonblock)
	if err != 0 {
		e.report(err)
		os.Exit(1)
	}
	return d
}

// open opens the device and runs BINDER_VERSION on the same thread. The
// driver then treats the thread as one that has made an ioctl before.
func (e *env) open(nonblock bool) *dev {
	d := e.openRaw(nonblock)
	if _, err := d.version(); err != 0 {
		e.report(err)
		os.Exit(1)
	}
	return d
}

// mapBuffer maps the 128 KiB buffer of a device, for the common setup.
func (e *env) mapBuffer(d *dev) {
	e.check(d.mmap(128<<10, syscall.PROT_READ))
}

// serverUp opens the device as a server, maps it, sets the context manager
// with no flags, and signals the client that the manager exists.
func (e *env) serverUp() *dev {
	d := e.open(false)
	e.mapBuffer(d)
	e.check(d.setMgrExt(0, 0x5000, 0x6000))
	e.signal()
	return d
}

// clientUp opens the device as a client, maps it, and waits for the server.
func (e *env) clientUp() *dev {
	d := e.open(false)
	e.mapBuffer(d)
	e.await()
	return d
}

// caseFor returns the case with the given name, or nil.
func caseFor(name string) *probeCase {
	for i := range cases {
		if cases[i].name == name {
			return &cases[i]
		}
	}
	return nil
}

func main() {
	dir := flag.String("dir", "/dev/binderfs", "binder file system directory")
	role := flag.String("role", "main", "main, server, or client")
	name := flag.String("case", "", "case name; empty runs every case")
	devPath := flag.String("dev", "", "device path for a server or client")
	peer := flag.Int("peer", 0, "PID of the server, for a client")
	flag.Parse()
	switch *role {
	case "main":
		runMain(*dir, *name)
	case "server", "client":
		runRole(*name, *role, *devPath, *peer)
	case "forkchild":
		runForkChild()
	default:
		fmt.Fprintf(os.Stderr, "binderprobe: unknown role %q\n", *role)
		os.Exit(2)
	}
}

// runRole runs one role of one case in this process.
func runRole(name, role, devPath string, peer int) {
	runtime.LockOSThread()
	c := caseFor(name)
	if c == nil {
		fatal("unknown case %q", name)
	}
	e := &env{
		name: name,
		path: devPath,
		role: role,
		peer: peer,
		rd:   os.NewFile(3, "peer-read"),
		wr:   os.NewFile(4, "peer-write"),
	}
	if role == "server" {
		c.server(e)
	} else {
		c.client(e)
	}
}

// runMain creates the devices and runs each selected case. Each case gets the
// device probe-N, and the second device of two-devices is probe-N-b. Main
// unmounts binderfs at the end when it mounted it.
func runMain(dir, only string) {
	runtime.LockOSThread()
	if err := os.MkdirAll(dir, 0o755); err != nil {
		fatal("create %s: %v", dir, err)
	}
	mounted := ensureBinderfs(dir)
	ctl, errno := openDev(filepath.Join(dir, "binder-control"), false)
	if errno != 0 {
		fatal("open binder-control: %v", errno)
	}
	addDevices(ctl, dir)
	count := 0
	for i := range cases {
		if only != "" && cases[i].name != only {
			continue
		}
		count++
		runCase(cases[i].name, filepath.Join(dir, fmt.Sprintf("probe-%d", i+1)))
	}
	if only != "" && count == 0 {
		fatal("unknown case %q", only)
	}
	_ = syscall.Close(ctl.fd)
	if mounted {
		if err := syscall.Unmount(dir, 0); err != nil {
			fmt.Fprintf(os.Stderr, "binderprobe: unmount %s: %v\n", dir, err)
		}
	}
	fmt.Printf("BINDERPROBE-DONE %d\n", count)
}

// ensureBinderfs mounts binderfs on dir when dir has no binder-control. It
// reports whether it mounted it.
func ensureBinderfs(dir string) bool {
	if _, err := os.Stat(filepath.Join(dir, "binder-control")); err == nil {
		return false
	}
	if err := syscall.Mount("binder", dir, "binder", 0, ""); err != nil {
		fatal("mount binder on %s: %v", dir, err)
	}
	return true
}

// addDevices creates the two devices of each case through the control device
// ctl of the binderfs at dir. Every user can open them.
func addDevices(ctl *dev, dir string) {
	for i := range cases {
		for _, suffix := range []string{"", "-b"} {
			name := fmt.Sprintf("probe-%d%s", i+1, suffix)
			var dv BinderFSDevice
			copy(dv.Name[:], name)
			if e := ctl.ioctl(BINDER_CTL_ADD, unsafe.Pointer(&dv)); e != 0 {
				fatal("BINDER_CTL_ADD %s: %v", name, e)
			}
			if err := os.Chmod(filepath.Join(dir, name), 0o666); err != nil {
				fatal("chmod %s: %v", name, err)
			}
		}
	}
}

// forkChildFD is the descriptor of the device in the fork-share child.
const forkChildFD = 3

// runForkChild is the child of the fork-share case. It uses the device on
// descriptor 3 and prints plain lines. The client prints each line again.
func runForkChild() {
	runtime.LockOSThread()
	d := &dev{fd: forkChildFD}
	if _, err := d.version(); err != 0 {
		fmt.Printf("errno=%s\n", errnoName(err))
		return
	}
	fmt.Printf("errno=%s\n", errnoName(d.mmap(128<<10, syscall.PROT_READ)))
	buf := newBuf(256)
	_, rc, err := d.writeRead(call16(), buf, 0)
	if err != 0 {
		fmt.Printf("errno=%s\n", errnoName(err))
		return
	}
	fmt.Println(d.describeAll(decodeRead(buf, rc)))
}

// runCase starts the server and the client of one case, and prints their
// output in order: the server lines, then the client lines, then the exit
// codes that are not 0.
func runCase(name, devPath string) {
	self := "/proc/self/exe"
	aR, aW, err := os.Pipe() // server to client
	if err != nil {
		fatal("pipe: %v", err)
	}
	bR, bW, err := os.Pipe() // client to server
	if err != nil {
		fatal("pipe: %v", err)
	}
	var sOut, cOut bytes.Buffer
	srv := exec.Command(self, "-role", "server", "-case", name, "-dev", devPath)
	srv.ExtraFiles = []*os.File{bR, aW}
	srv.Stdout = &sOut
	srv.Stderr = os.Stderr
	if err := srv.Start(); err != nil {
		fatal("start server: %v", err)
	}
	_ = bR.Close()
	_ = aW.Close()
	cli := exec.Command(self, "-role", "client", "-case", name, "-dev", devPath,
		"-peer", strconv.Itoa(srv.Process.Pid))
	cli.ExtraFiles = []*os.File{aR, bW}
	cli.Stdout = &cOut
	cli.Stderr = os.Stderr
	if err := cli.Start(); err != nil {
		fatal("start client: %v", err)
	}
	_ = aR.Close()
	_ = bW.Close()

	waitAll([]*exec.Cmd{srv, cli}, caseLimit)
	_, _ = os.Stdout.Write(sOut.Bytes())
	_, _ = os.Stdout.Write(cOut.Bytes())
	for _, p := range []struct {
		who string
		cmd *exec.Cmd
	}{{"server", srv}, {"client", cli}} {
		if code := exitCode(p.cmd); code != 0 {
			fmt.Printf("%s main 1 %s exit=%d\n", name, p.who, code)
		}
	}
}

// waitAll waits for every command. It kills them when the limit passes.
func waitAll(cmds []*exec.Cmd, limit time.Duration) {
	var wg sync.WaitGroup
	for _, c := range cmds {
		wg.Go(func() {
			_ = c.Wait()
		})
	}
	done := make(chan struct{})
	go func() {
		wg.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(limit):
		for _, c := range cmds {
			_ = c.Process.Kill()
		}
		<-done
	}
}

// exitCode returns the exit code of a waited command, or -1 when unknown.
func exitCode(c *exec.Cmd) int {
	if c.ProcessState == nil {
		return -1
	}
	return c.ProcessState.ExitCode()
}
