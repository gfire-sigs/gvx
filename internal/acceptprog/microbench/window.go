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

package main

import (
	"encoding/binary"
	"encoding/json"
	"fmt"
	"sync"
	"syscall"
	"time"
)

const (
	// ioSize is the size of one file operation.
	ioSize = 4096
	// ioSlots is the number of blocks in the file and of buffers.
	ioSlots = 32
	// ioFilePath is on tmpfs in a gvx guest. /tmp is on the root overlay, where
	// the io_uring engine sends file I/O to worker goroutines.
	ioFilePath = "/dev/shm/mb.io"
	// echoLen is the size of one echo message. It is below PIPE_BUF, so each
	// write is atomic and each read gets the whole message.
	echoLen = 64
)

// benchSetup prepares the fixtures of one benchmark outside the measured time.
// It returns the measured operation and the teardown.
type benchSetup func() (op func(n int) error, cleanup func(), err error)

// windowCase is a benchmark that measureWindow runs.
type windowCase struct {
	name     string
	minDur   time.Duration
	maxIters int
	setup    benchSetup
}

// windowCases lists the io_uring benchmarks and their plain system call
// baselines. The cases in main keep their own method, so that their history
// stays comparable.
var windowCases = []windowCase{
	{"pread4k", 400 * time.Millisecond, 2_000_000, syscallFile(syscall.Pread)},
	{"pwrite4k", 400 * time.Millisecond, 2_000_000, syscallFile(syscall.Pwrite)},
	{"pipe_echo", 600 * time.Millisecond, 500_000, pipeEcho},
	{"uring_nop_b1", 400 * time.Millisecond, 5_000_000, uringNop(1)},
	{"uring_nop_b32", 400 * time.Millisecond, 20_000_000, uringNop(ioSlots)},
	{"uring_pread4k_qd1", 400 * time.Millisecond, 2_000_000, uringFile(uringFileOpts{opcode: ioRingOpRead, qd: 1})},
	{"uring_pread4k_qd32", 400 * time.Millisecond, 4_000_000, uringFile(uringFileOpts{opcode: ioRingOpRead, qd: ioSlots})},
	{"uring_pwrite4k_qd1", 400 * time.Millisecond, 2_000_000, uringFile(uringFileOpts{opcode: ioRingOpWrite, qd: 1})},
	{"uring_sqpoll_pread4k_qd32", 400 * time.Millisecond, 4_000_000, uringFile(uringFileOpts{opcode: ioRingOpRead, qd: ioSlots, setupFlags: ioRingSetupSQPoll})},
	{"uring_fixed_pread4k_qd32", 400 * time.Millisecond, 4_000_000, uringFile(uringFileOpts{opcode: ioRingOpReadFixed, qd: ioSlots})},
	{"uring_pipe_echo", 600 * time.Millisecond, 500_000, uringPipeEcho},
}

// measureWindow calibrates the count of an operation, runs the operation once
// more with that count, and reports only that run. The run lies between a
// MICROBENCH_WINDOW_START line and the result line, so the host harness counts
// host CPU time over the same span.
func measureWindow(c windowCase) error {
	op, cleanup, err := c.setup()
	if err != nil {
		return fmt.Errorf("setup: %w", err)
	}
	defer cleanup()
	n, err := calibrate(c.minDur, c.maxIters, op)
	if err != nil {
		return err
	}
	fmt.Println("MICROBENCH_WINDOW_START")
	start := time.Now()
	if err := op(n); err != nil {
		return err
	}
	elapsed := time.Since(start)
	line, err := json.Marshal(result{Name: c.name, Iters: n, TotalNs: elapsed.Nanoseconds(), NsPerOp: float64(elapsed.Nanoseconds()) / float64(n)})
	if err != nil {
		return err
	}
	_, err = fmt.Printf("MICROBENCH %s\n", line)
	return err
}

// calibrate returns the count for which op takes about minDur, up to maxIters.
// It grows the count until one run takes a quarter of minDur, which also warms
// the caches of the backend.
func calibrate(minDur time.Duration, maxIters int, op func(n int) error) (int, error) {
	for n := 1; ; n = min(n*4, maxIters) {
		start := time.Now()
		if err := op(n); err != nil {
			return 0, err
		}
		elapsed := time.Since(start)
		if n == maxIters || elapsed >= minDur/4 {
			scaled := float64(n) * float64(minDur) / float64(max(elapsed, 1))
			return int(min(max(scaled, 1), float64(maxIters))), nil
		}
	}
}

// mmapBuf maps size bytes of anonymous memory. The kernel uses io_uring buffers
// after io_uring_enter returns, so they live outside the Go heap and stacks,
// where nothing moves them.
func mmapBuf(size int) ([]byte, error) {
	mem, err := syscall.Mmap(-1, 0, size, syscall.PROT_READ|syscall.PROT_WRITE, syscall.MAP_PRIVATE|syscall.MAP_ANON)
	if err != nil {
		return nil, fmt.Errorf("mmap %d bytes: %w", size, err)
	}
	return mem, nil
}

// ioFile is a file of ioSlots blocks and one buffer for each block.
type ioFile struct {
	fd   int
	bufs []byte
}

func openIOFile() (*ioFile, error) {
	bufs, err := mmapBuf(ioSlots * ioSize)
	if err != nil {
		return nil, err
	}
	for i := range bufs {
		bufs[i] = byte(i)
	}
	fd, err := syscall.Open(ioFilePath, syscall.O_RDWR|syscall.O_CREAT|syscall.O_TRUNC, 0o644)
	if err != nil {
		syscall.Munmap(bufs)
		return nil, fmt.Errorf("open %s: %w", ioFilePath, err)
	}
	f := &ioFile{fd: fd, bufs: bufs}
	if n, err := syscall.Pwrite(fd, bufs, 0); err != nil || n != len(bufs) {
		f.close()
		return nil, fmt.Errorf("fill %s = (%d, %w), want %d", ioFilePath, n, err, len(bufs))
	}
	return f, nil
}

func (f *ioFile) buf(slot int) []byte {
	return f.bufs[slot*ioSize : (slot+1)*ioSize]
}

func (f *ioFile) close() {
	syscall.Close(f.fd)
	syscall.Munmap(f.bufs)
}

// syscallFile runs transfer, which is Pread or Pwrite, on 4 KiB blocks. Op i
// uses block and buffer i mod ioSlots.
func syscallFile(transfer func(fd int, p []byte, off int64) (int, error)) benchSetup {
	return func() (func(n int) error, func(), error) {
		f, err := openIOFile()
		if err != nil {
			return nil, nil, err
		}
		return func(n int) error {
			for i := range n {
				slot := i % ioSlots
				got, err := transfer(f.fd, f.buf(slot), int64(slot*ioSize))
				if err != nil || got != ioSize {
					return fmt.Errorf("transfer = (%d, %w), want %d", got, err, ioSize)
				}
			}
			return nil
		}, f.close, nil
	}
}

// echoPipes holds the pipes and buffers of an echo case. The first thread
// writes to p1 and reads the echo from p2; the second thread does the reverse.
type echoPipes struct {
	p1, p2 [2]int
	mem    []byte
	// The first thread sends from send and receives in recv, so a read that
	// reports echoLen bytes without writing them fails the check.
	send, recv, echo []byte

	failOnce sync.Once
	firstErr error
}

func openEchoPipes() (*echoPipes, error) {
	mem, err := mmapBuf(ioSize)
	if err != nil {
		return nil, err
	}
	p := &echoPipes{
		p1: [2]int{-1, -1}, p2: [2]int{-1, -1},
		mem: mem, send: mem[:echoLen], recv: mem[1024:][:echoLen], echo: mem[2048:][:echoLen],
	}
	for _, fds := range []*[2]int{&p.p1, &p.p2} {
		if err := syscall.Pipe(fds[:]); err != nil {
			p.close()
			return nil, err
		}
	}
	return p, nil
}

func (p *echoPipes) close() {
	for _, fd := range []*int{&p.p1[0], &p.p1[1], &p.p2[0], &p.p2[1]} {
		closeFD(fd)
	}
	syscall.Munmap(p.mem)
}

func closeFD(fd *int) {
	if *fd >= 0 {
		syscall.Close(*fd)
		*fd = -1
	}
}

// run starts both sides on two locked threads and returns the first error. An
// error of one side closes both write ends, so the other side reads end of file
// and stops. The sides must read the descriptors before run starts them.
func (p *echoPipes) run(a, b func() error) error {
	stopPeer := func(side func() error) func() error {
		return func() error {
			err := side()
			if err != nil {
				p.failOnce.Do(func() {
					p.firstErr = err
					closeFD(&p.p1[1])
					closeFD(&p.p2[1])
				})
			}
			return err
		}
	}
	if err := pingPong(stopPeer(a), stopPeer(b)); err != nil {
		return p.firstErr
	}
	return nil
}

// fillRound writes the content of round trip k into msg.
func fillRound(msg []byte, k int) {
	for j := range msg {
		msg[j] = byte(k + 3*j)
	}
	binary.LittleEndian.PutUint64(msg, uint64(k))
}

// checkRound verifies that msg holds the content of round trip k.
func checkRound(msg []byte, k int) error {
	var want [echoLen]byte
	fillRound(want[:], k)
	if [echoLen]byte(msg) != want {
		return fmt.Errorf("round trip %d: message = %x, want %x", k, msg, want)
	}
	return nil
}

// pipeEcho sends echoLen bytes through one pipe and gets them back through
// another. One iteration is one round trip. Each side verifies what it reads.
// It is the baseline of uringPipeEcho; pipe_pingpong creates its pipes inside
// the measured time and verifies nothing.
func pipeEcho() (func(n int) error, func(), error) {
	p, err := openEchoPipes()
	if err != nil {
		return nil, nil, err
	}
	xfer := func(fn func(int, []byte) (int, error), fd int, buf []byte) error {
		if n, err := fn(fd, buf); err != nil || n != len(buf) {
			return fmt.Errorf("transfer = (%d, %w), want %d", n, err, len(buf))
		}
		return nil
	}
	return func(n int) error {
		aw, ar, br, bw := p.p1[1], p.p2[0], p.p1[0], p.p2[1]
		return p.run(func() error {
			for k := range n {
				fillRound(p.send, k)
				clear(p.recv)
				if err := xfer(syscall.Write, aw, p.send); err != nil {
					return err
				}
				if err := xfer(syscall.Read, ar, p.recv); err != nil {
					return err
				}
				if err := checkRound(p.recv, k); err != nil {
					return err
				}
			}
			return nil
		}, func() error {
			for k := range n {
				if err := xfer(syscall.Read, br, p.echo); err != nil {
					return err
				}
				if err := checkRound(p.echo, k); err != nil {
					return err
				}
				if err := xfer(syscall.Write, bw, p.echo); err != nil {
					return err
				}
			}
			return nil
		})
	}, p.close, nil
}
