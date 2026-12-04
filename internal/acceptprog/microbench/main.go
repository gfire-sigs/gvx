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

//go:build linux && (amd64 || arm64)

// Command microbench is a static guest program that measures the cost of the
// operations that decide how fast a backend feels: a cheap system call, a file
// open and close, a pipe round trip between two threads, a futex round trip
// between two threads, a fork, and a fork with exec. It prints one JSON line for
// each benchmark. The e2e test TestE2EMicroBench runs it on every backend and
// prints the results, so the backends can be compared with one program.
//
// The cases that start with uring_ measure io_uring (see iouring.go). Each one
// has a plain system call case that does the same work: getpid, pread4k,
// pwrite4k, or pipe_pingpong. When the sandbox has no io_uring, the program
// prints "MICROBENCH_SKIP <name>: <reason>" for each uring_ case.
//
// The program uses raw system calls and locked threads, so each number counts
// the backend and not the Go scheduler.
package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"runtime"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"
)

// result is one line of output.
type result struct {
	Name    string  `json:"name"`
	Iters   int     `json:"iters"`
	TotalNs int64   `json:"total_ns"`
	NsPerOp float64 `json:"ns_per_op"`
}

// measure calibrates the count of op, then runs op once more with that count
// and reports the second run alone. The calibration runs grow the count until
// one run takes at least a quarter of minDur or reaches maxIters; they also
// warm the caches of the backend. The measured run aims at minDur. It sits
// between a MICROBENCH_WINDOW_START line and the MICROBENCH result line, so the
// host harness counts host CPU time over the measured run alone.
func measure(name string, minDur time.Duration, maxIters int, op func(n int) error) {
	timed := func(n int) (time.Duration, error) {
		start := time.Now()
		err := op(n)
		return time.Since(start), err
	}
	calib := minDur / 4
	n := 1
	var elapsed time.Duration
	for {
		var err error
		if elapsed, err = timed(n); err != nil {
			fmt.Printf("MICROBENCH_ERR %s: %v\n", name, err)
			return
		}
		if elapsed >= calib || n >= maxIters {
			break
		}
		// Aim for calib in the next run, with a factor of two at least and 16 at most.
		next := n * 2
		if elapsed > 0 {
			if want := int(float64(n) * float64(calib) / float64(elapsed) * 1.2); want > next {
				next = min(want, n*16)
			}
		}
		n = min(next, maxIters)
	}
	if n < maxIters && elapsed > 0 {
		n = min(maxIters, max(n, int(float64(n)*float64(minDur)/float64(elapsed))))
	}
	fmt.Println("MICROBENCH_WINDOW_START")
	elapsed, err := timed(n)
	if err != nil {
		fmt.Printf("MICROBENCH_ERR %s: %v\n", name, err)
		return
	}
	r := result{Name: name, Iters: n, TotalNs: elapsed.Nanoseconds(), NsPerOp: float64(elapsed.Nanoseconds()) / float64(n)}
	line, _ := json.Marshal(r)
	fmt.Printf("MICROBENCH %s\n", line)
}

// measureSetup runs setup, measures the operation it returns, and runs the
// teardown. The fixtures stay out of the measured time.
func measureSetup(name string, minDur time.Duration, maxIters int, setup benchSetup) {
	op, cleanup, err := setup()
	if err != nil {
		fmt.Printf("MICROBENCH_ERR %s: setup: %v\n", name, err)
		return
	}
	defer cleanup()
	enterStats.reset()
	measure(name, minDur, maxIters, op)
	enterStats.report(name)
}

func getpid(n int) error {
	for range n {
		syscall.RawSyscall(syscall.SYS_GETPID, 0, 0, 0)
	}
	return nil
}

// openClose opens and closes one file. Each iteration makes two system calls.
func openClose(path string) func(n int) error {
	return func(n int) error {
		for range n {
			fd, err := syscall.Open(path, syscall.O_RDONLY, 0)
			if err != nil {
				return err
			}
			if err := syscall.Close(fd); err != nil {
				return err
			}
		}
		return nil
	}
}

// pingPong runs fn on two threads that each own an OS thread, and waits for
// both.
func pingPong(a, b func() error) error {
	var wg sync.WaitGroup
	errs := make([]error, 2)
	for i, fn := range []func() error{a, b} {
		wg.Add(1)
		go func() {
			defer wg.Done()
			runtime.LockOSThread()
			errs[i] = fn()
		}()
	}
	wg.Wait()
	for _, err := range errs {
		if err != nil {
			return err
		}
	}
	return nil
}

// pingPongMsgLen is the size of one ping-pong message. It is below PIPE_BUF,
// so each write is atomic and each read gets the whole message.
const pingPongMsgLen = 64

// pingPongPipes holds the two pipes of a ping-pong case: the first thread
// writes to p1 and reads from p2, and the second thread does the reverse.
// pipe_pingpong and uring_pipe_pingpong share it, so both cases create and
// close the same pipes outside the measured pass.
type pingPongPipes struct {
	p1, p2 [2]int

	failOnce sync.Once
	firstErr error
}

func openPingPongPipes() (*pingPongPipes, error) {
	pp := &pingPongPipes{p1: [2]int{-1, -1}, p2: [2]int{-1, -1}}
	if err := syscall.Pipe(pp.p1[:]); err != nil {
		return nil, err
	}
	if err := syscall.Pipe(pp.p2[:]); err != nil {
		pp.close()
		return nil, err
	}
	return pp, nil
}

func closeFD(fd *int) {
	if *fd >= 0 {
		syscall.Close(*fd)
		*fd = -1
	}
}

func (pp *pingPongPipes) close() {
	for _, fd := range []*int{&pp.p1[0], &pp.p1[1], &pp.p2[0], &pp.p2[1]} {
		closeFD(fd)
	}
}

// fail records the first error of either thread and closes both write ends.
// A thread that waits in a read of the other pipe then gets end of file and
// stops, so the case fails at once with the first error, not after the outer
// test timeout. The case cannot run again after that.
func (pp *pingPongPipes) fail(err error) error {
	pp.failOnce.Do(func() {
		pp.firstErr = err
		closeFD(&pp.p1[1])
		closeFD(&pp.p2[1])
	})
	return err
}

// run starts a and b on two locked threads, as pingPong does, and returns
// the first error that either side passed to fail. The sides must read the
// descriptors before run starts them, because fail changes them.
func (pp *pingPongPipes) run(a, b func() error) error {
	if pp.p1[1] < 0 || pp.p2[1] < 0 {
		return fmt.Errorf("an earlier run failed: %w", pp.firstErr)
	}
	err := pingPong(a, b)
	if pp.firstErr != nil {
		return pp.firstErr
	}
	return err
}

// fillRound writes the content of round trip k into msg: k in the first 8
// bytes, then a pattern that moves with k.
func fillRound(msg []byte, k int) {
	for j := range msg {
		msg[j] = byte(k + 3*j)
	}
	*(*uint64)(unsafe.Pointer(&msg[0])) = uint64(k)
}

// checkRound verifies that msg holds the content of round trip k.
func checkRound(msg []byte, k int) error {
	if got := *(*uint64)(unsafe.Pointer(&msg[0])); got != uint64(k) {
		return fmt.Errorf("round trip %d: message carries round trip %d", k, got)
	}
	for j := 8; j < len(msg); j++ {
		if want := byte(k + 3*j); msg[j] != want {
			return fmt.Errorf("round trip %d: byte %d is %#x, want %#x", k, j, msg[j], want)
		}
	}
	return nil
}

// pipePingPong sends 64 bytes through one pipe and gets them back through
// another. One iteration is one round trip: two writes, two reads, and two
// switches between the threads. Each side verifies the content it reads. The
// pipes and buffers exist before calibration; each pass starts two threads,
// as uring_pipe_pingpong does.
func pipePingPong() (func(n int) error, func(), error) {
	pp, err := openPingPongPipes()
	if err != nil {
		return nil, nil, err
	}
	// The first thread sends from sendA and receives the echo in recvA, so a
	// read that reports 64 bytes without writing them fails the check.
	bufs := make([]byte, 3*pingPongMsgLen)
	sendA := bufs[:pingPongMsgLen]
	recvA := bufs[pingPongMsgLen : 2*pingPongMsgLen]
	bufB := bufs[2*pingPongMsgLen:]
	xfer := func(fn func(int, []byte) (int, error), fd int, buf []byte) error {
		n, err := fn(fd, buf)
		if err != nil {
			return err
		}
		if n != len(buf) {
			return fmt.Errorf("transferred %d bytes, want %d", n, len(buf))
		}
		return nil
	}
	op := func(n int) error {
		aw, ar, br, bw := pp.p1[1], pp.p2[0], pp.p1[0], pp.p2[1]
		return pp.run(
			func() error {
				for k := range n {
					fillRound(sendA, k)
					clear(recvA)
					if err := xfer(syscall.Write, aw, sendA); err != nil {
						return pp.fail(err)
					}
					if err := xfer(syscall.Read, ar, recvA); err != nil {
						return pp.fail(err)
					}
					if err := checkRound(recvA, k); err != nil {
						return pp.fail(err)
					}
				}
				return nil
			},
			func() error {
				for k := range n {
					if err := xfer(syscall.Read, br, bufB); err != nil {
						return pp.fail(err)
					}
					if err := checkRound(bufB, k); err != nil {
						return pp.fail(err)
					}
					if err := xfer(syscall.Write, bw, bufB); err != nil {
						return pp.fail(err)
					}
				}
				return nil
			},
		)
	}
	return op, pp.close, nil
}

const (
	futexWait = 128 // FUTEX_WAIT | FUTEX_PRIVATE_FLAG
	futexWake = 129 // FUTEX_WAKE | FUTEX_PRIVATE_FLAG
)

func futex(addr *uint32, op int, val uint32) {
	syscall.Syscall6(syscall.SYS_FUTEX, uintptr(unsafe.Pointer(addr)), uintptr(op), uintptr(val), 0, 0, 0)
}

// futexPingPong wakes a thread with FUTEX_WAKE, waits for the answer with
// FUTEX_WAIT, and repeats. One iteration is one round trip.
func futexPingPong(n int) error {
	var w [2]uint32
	return pingPong(
		func() error {
			for range n {
				atomic.StoreUint32(&w[0], 1)
				futex(&w[0], futexWake, 1)
				for atomic.LoadUint32(&w[1]) == 0 {
					futex(&w[1], futexWait, 0)
				}
				atomic.StoreUint32(&w[1], 0)
			}
			return nil
		},
		func() error {
			for range n {
				for atomic.LoadUint32(&w[0]) == 0 {
					futex(&w[0], futexWait, 0)
				}
				atomic.StoreUint32(&w[0], 0)
				atomic.StoreUint32(&w[1], 1)
				futex(&w[1], futexWake, 1)
			}
			return nil
		},
	)
}

// forkExit makes a copy of the process that exits at once. The child runs no
// Go code beyond the return of the system call, so it needs neither the
// scheduler nor the garbage collector.
//
//go:nosplit
func forkExit() (pid uintptr, errno syscall.Errno) {
	pid, _, errno = syscall.RawSyscall(syscall.SYS_CLONE, uintptr(syscall.SIGCHLD), 0, 0)
	if errno == 0 && pid == 0 {
		for {
			syscall.RawSyscall(syscall.SYS_EXIT_GROUP, 0, 0, 0)
		}
	}
	return pid, errno
}

func wait(pid int) error {
	var ws syscall.WaitStatus
	if _, err := syscall.Wait4(pid, &ws, 0, nil); err != nil {
		return err
	}
	if !ws.Exited() || ws.ExitStatus() != 0 {
		return fmt.Errorf("child status %v", ws)
	}
	return nil
}

// forkWait forks a child that exits and waits for it.
func forkWait(n int) error {
	for range n {
		pid, errno := forkExit()
		if errno != 0 {
			return errno
		}
		if err := wait(int(pid)); err != nil {
			return err
		}
	}
	return nil
}

// forkExecTrue starts the executable at path, which exits with status 0 at
// once, and waits for it.
func forkExecTrue(path string) func(n int) error {
	return func(n int) error {
		for range n {
			pid, err := syscall.ForkExec(path, []string{path}, &syscall.ProcAttr{})
			if err != nil {
				return err
			}
			if err := wait(pid); err != nil {
				return err
			}
		}
		return nil
	}
}

// shmSparseIdle maps 256 MiB, faults one page every 64 KiB, and sleeps for two
// seconds so the host harness can measure idle CPU usage over the sleep window.
func shmSparseIdle() {
	const (
		mapSize = 256 << 20
		stride  = 64 << 10
		idleDur = 2 * time.Second
	)
	data, err := syscall.Mmap(-1, 0, mapSize, syscall.PROT_READ|syscall.PROT_WRITE, syscall.MAP_SHARED|syscall.MAP_ANONYMOUS)
	if err != nil {
		fmt.Printf("MICROBENCH_ERR shm_sparse_idle: mmap: %v\n", err)
		return
	}
	defer syscall.Munmap(data)
	for off := 0; off < len(data); off += stride {
		data[off] = 1
	}
	time.Sleep(300 * time.Millisecond)
	fmt.Println("MICROBENCH_WINDOW_START")
	start := time.Now()
	time.Sleep(idleDur)
	elapsed := time.Since(start)
	r := result{Name: "shm_sparse_idle", Iters: 1, TotalNs: elapsed.Nanoseconds(), NsPerOp: float64(elapsed.Nanoseconds())}
	line, _ := json.Marshal(r)
	fmt.Printf("MICROBENCH %s\n", line)
}

// scratchDir returns the first directory in dirs that the guest can write.
func scratchDir(dirs ...string) string {
	for _, d := range dirs {
		if st, err := os.Stat(d); err == nil && st.IsDir() {
			probe := d + "/mb.probe"
			if f, err := os.Create(probe); err == nil {
				f.Close()
				os.Remove(probe)
				return d
			}
		}
	}
	return ""
}

func main() {
	fmt.Printf("MICROBENCH_INFO {\"gomaxprocs\":%d,\"numcpu\":%d,\"arch\":%q,\"args\":%q}\n", runtime.GOMAXPROCS(0), runtime.NumCPU(), runtime.GOARCH, os.Args)
	want := map[string]bool{}
	for _, a := range os.Args[1:] {
		want[a] = true
	}
	run := func(name string) bool { return len(want) == 0 || want[name] }

	dir := scratchDir("/tmp", "/dev/shm", "/workspace")
	var dataFile, trueFile string
	if dir != "" {
		dataFile = dir + "/mb.dat"
		trueFile = dir + "/mbtrue"
		if err := os.WriteFile(dataFile, []byte("x"), 0o644); err != nil {
			fmt.Printf("MICROBENCH_ERR setup: %v\n", err)
			dataFile = ""
		}
		if err := os.WriteFile(trueFile, trueELF(), 0o755); err != nil {
			fmt.Printf("MICROBENCH_ERR setup: %v\n", err)
			trueFile = ""
		}
	}

	if run("getpid") {
		measure("getpid", 400*time.Millisecond, 5_000_000, getpid)
	}
	if run("open_close") && dataFile != "" {
		measure("open_close", 400*time.Millisecond, 1_000_000, openClose(dataFile))
	}
	if run("pipe_pingpong") {
		measureSetup("pipe_pingpong", 600*time.Millisecond, 500_000, pipePingPong)
	}
	if run("futex_pingpong") {
		measure("futex_pingpong", 600*time.Millisecond, 500_000, futexPingPong)
	}
	if run("fork_wait") {
		measure("fork_wait", 1500*time.Millisecond, 400, forkWait)
	}
	if run("fork_exec_true") && trueFile != "" {
		measure("fork_exec_true", 1500*time.Millisecond, 400, forkExecTrue(trueFile))
	}
	if run("shm_sparse_idle") {
		shmSparseIdle()
	}

	// The 4 KiB file cases use a tmpfs file. In a gvx guest /dev/shm is tmpfs,
	// while /tmp is on the root overlay, where the io_uring engine sends file
	// I/O to worker goroutines. Without a writable directory, the cases fail
	// to open the file and print MICROBENCH_ERR.
	ioDir := scratchDir("/dev/shm", "/tmp", "/workspace")
	ioFilePath := ioDir + "/mb.io"
	fmt.Printf("MICROBENCH_INFO {\"io_dir\":%q}\n", ioDir)
	if run("pread4k") {
		measureSetup("pread4k", 400*time.Millisecond, 2_000_000, pread4k(ioFilePath))
	}
	if run("pwrite4k") {
		measureSetup("pwrite4k", 400*time.Millisecond, 2_000_000, pwrite4k(ioFilePath))
	}
	uringCases := []struct {
		name     string
		minDur   time.Duration
		maxIters int
		setup    benchSetup
	}{
		{"uring_nop_b1", 400 * time.Millisecond, 5_000_000, uringNop(1)},
		{"uring_nop_b32", 400 * time.Millisecond, 20_000_000, uringNop(32)},
		{"uring_pread4k_qd1", 400 * time.Millisecond, 2_000_000, uringFile(ioFilePath, uringFileOpts{qd: 1})},
		{"uring_pread4k_qd32", 400 * time.Millisecond, 4_000_000, uringFile(ioFilePath, uringFileOpts{qd: ioSlots})},
		{"uring_pwrite4k_qd1", 400 * time.Millisecond, 2_000_000, uringFile(ioFilePath, uringFileOpts{write: true, qd: 1})},
		{"uring_sqpoll_pread4k_qd32", 400 * time.Millisecond, 4_000_000, uringFile(ioFilePath, uringFileOpts{qd: ioSlots, sqpoll: true})},
		{"uring_fixed_pread4k_qd32", 400 * time.Millisecond, 4_000_000, uringFile(ioFilePath, uringFileOpts{qd: ioSlots, fixed: true})},
		{"uring_pipe_pingpong", 600 * time.Millisecond, 500_000, uringPipePingPong},
	}
	var uringErr error
	uringChecked := false
	for _, c := range uringCases {
		if !run(c.name) {
			continue
		}
		if !uringChecked {
			uringErr = ioUringAvailable()
			uringChecked = true
		}
		switch {
		case errors.Is(uringErr, errNoIOUring):
			fmt.Printf("MICROBENCH_SKIP %s: %v\n", c.name, uringErr)
		case uringErr != nil:
			fmt.Printf("MICROBENCH_ERR %s: %v\n", c.name, uringErr)
		default:
			measureSetup(c.name, c.minDur, c.maxIters, c.setup)
		}
	}
}
