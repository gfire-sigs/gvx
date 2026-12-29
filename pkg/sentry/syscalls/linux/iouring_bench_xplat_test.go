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

package linux

// The benchmarks in this file measure the io_uring engine inside one process,
// with a real kernel, task, tmpfs file, and ring. No hypervisor runs, so a
// number shows the cost of the engine and of the Sentry file code without a
// guest trap. BenchmarkSyscallFile4K and BenchmarkSyscallRoundTrip do the same
// work with plain system calls.
//
// One op is one SQE, or one system call for a baseline. For a pipe or an
// eventfd, one op is one round trip: one write and one read.
//
// Section 12.3 of docs/components/io-uring.md has the measurement procedure.

import (
	"errors"
	"fmt"
	"testing"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
)

// benchIssue selects where the engine issues a file SQE.
type benchIssue string

const (
	issueInline benchIssue = "inline" // In io_uring_enter on the submitter task.
	issueAsync  benchIssue = "async"  // IOSQE_ASYNC: on a worker goroutine.
	issueSQPoll benchIssue = "sqpoll" // On the SQPOLL goroutine.
)

// setupFlags returns the setup flags of the ring that i needs.
func (i benchIssue) setupFlags() uint32 {
	if i == issueSQPoll {
		return linux.IORING_SETUP_SQPOLL
	}
	return 0
}

// benchFileRes selects the resources that a file SQE names.
type benchFileRes string

const (
	resFD       benchFileRes = "fd"       // Plain descriptor and buffer address.
	resRegFile  benchFileRes = "regfile"  // Registered file, buffer address.
	resFixedBuf benchFileRes = "fixedbuf" // Registered file and fixed buffer.
)

// fileCase is one sub-benchmark of BenchmarkIOUringFile4K.
type fileCase struct {
	write bool
	qd    int
	issue benchIssue
	res   benchFileRes
}

func (c fileCase) name() string {
	op := "read"
	if c.write {
		op = "write"
	}
	return fmt.Sprintf("op=%s/qd=%d/issue=%s/res=%s", op, c.qd, c.issue, c.res)
}

// fileCases returns every combination except SQPOLL writes.
func fileCases() []fileCase {
	var cases []fileCase
	for _, write := range []bool{false, true} {
		for _, qd := range []int{1, benchMaxQD} {
			for _, issue := range []benchIssue{issueInline, issueAsync, issueSQPoll} {
				if write && issue == issueSQPoll {
					continue
				}
				for _, res := range []benchFileRes{resFD, resRegFile, resFixedBuf} {
					cases = append(cases, fileCase{write, qd, issue, res})
				}
			}
		}
	}
	return cases
}

// sqe returns the SQE of op seq. It uses block, buffer, and registered buffer
// seq mod benchMaxQD, as BenchmarkSyscallFile4K does.
func (c fileCase) sqe(f *benchFile, seq int) rawIOUringSQE {
	i := seq % benchMaxQD
	sqe := rawIOUringSQE{
		opcode:   linux.IORING_OP_READ,
		fd:       f.fd,
		off:      uint64(i * benchIOSize),
		addr:     uint64(f.buf(i)),
		length:   benchIOSize,
		userData: uint64(seq),
	}
	if c.write {
		sqe.opcode = linux.IORING_OP_WRITE
	}
	if c.res != resFD {
		sqe.fd = 0
		sqe.flags |= linux.IOSQE_FIXED_FILE
	}
	if c.res == resFixedBuf {
		sqe.opcode = linux.IORING_OP_READ_FIXED
		if c.write {
			sqe.opcode = linux.IORING_OP_WRITE_FIXED
		}
		sqe.bufIndex = uint16(i)
	}
	if c.issue == issueAsync {
		sqe.flags |= linux.IOSQE_ASYNC
	}
	return sqe
}

// register registers the file and the buffers that c names.
func (c fileCase) register(r *benchRing, f *benchFile, scratch hostarch.Addr) error {
	if c.res == resFD {
		return nil
	}
	arena := newUserArena(r.task, scratch)
	fds := arena.put(hostarch.ByteOrder.AppendUint32(nil, uint32(f.fd)))
	var raw []byte
	for i := range benchMaxQD {
		raw = hostarch.ByteOrder.AppendUint64(raw, uint64(f.buf(i)))
		raw = hostarch.ByteOrder.AppendUint64(raw, benchIOSize)
	}
	iovs := arena.put(raw)
	if arena.err != nil {
		return arena.err
	}
	if err := registerIOUringOp(r.task, r.fd, linux.IORING_REGISTER_FILES, hostarch.Addr(fds), 1); err != nil {
		return fmt.Errorf("IORING_REGISTER_FILES: %w", err)
	}
	if c.res != resFixedBuf {
		return nil
	}
	if err := registerIOUringOp(r.task, r.fd, linux.IORING_REGISTER_BUFFERS, hostarch.Addr(iovs), benchMaxQD); err != nil {
		return fmt.Errorf("IORING_REGISTER_BUFFERS: %w", err)
	}
	return nil
}

// body prepares the file and the ring of c.
func (c fileCase) body(task *kernel.Task, scratch hostarch.Addr) (func(int) error, func(), error) {
	f, err := newBenchFile(task, "/bench-file")
	if err != nil {
		return nil, nil, err
	}
	r, err := newBenchRing(task, scratch, c.issue.setupFlags())
	if err != nil {
		f.close()
		return nil, nil, err
	}
	release := func() {
		r.close()
		f.close()
	}
	if err := c.register(r, f, scratch); err != nil {
		release()
		return nil, nil, err
	}
	return func(n int) error {
		return runBatches(n, c.qd, func(first, count int) error {
			for i := range count {
				r.push(c.sqe(f, first+i))
			}
			if err := r.submitAndWait(uint32(count)); err != nil {
				return err
			}
			return r.reap(uint32(count), benchIOSize)
		})
	}, release, nil
}

// nopBody submits and reaps NOP SQEs in batches.
func nopBody(issue benchIssue, batch int) benchBody {
	return func(task *kernel.Task, scratch hostarch.Addr) (func(int) error, func(), error) {
		r, err := newBenchRing(task, scratch, issue.setupFlags())
		if err != nil {
			return nil, nil, err
		}
		return func(n int) error {
			return runBatches(n, batch, func(first, count int) error {
				for i := range count {
					r.push(rawIOUringSQE{opcode: linux.IORING_OP_NOP, userData: uint64(first + i)})
				}
				if err := r.submitAndWait(uint32(count)); err != nil {
					return err
				}
				return r.reap(uint32(count), 0)
			})
		}, r.close, nil
	}
}

// BenchmarkIOUringNop measures NOP SQEs, so ns/op is the engine cost of one SQE.
func BenchmarkIOUringNop(b *testing.B) {
	h := bootBenchTask(b, "bench-iouring-nop")
	for _, issue := range []benchIssue{issueInline, issueSQPoll} {
		for _, batch := range []int{1, 8, benchMaxQD} {
			runTaskBench(b, h, fmt.Sprintf("issue=%s/batch=%d", issue, batch), 0, nopBody(issue, batch))
		}
	}
}

// BenchmarkIOUringFile4K reads or writes 4 KiB blocks of a tmpfs file. qd is
// the number of SQEs in flight for each io_uring_enter call.
func BenchmarkIOUringFile4K(b *testing.B) {
	h := bootBenchTask(b, "bench-iouring-file")
	for _, c := range fileCases() {
		runTaskBench(b, h, c.name(), benchIOSize, c.body)
	}
}

// syscallFileBody runs fn, which is Pread64 or Pwrite64, on the blocks that
// fileCase.sqe uses.
func syscallFileBody(fn kernel.SyscallFn) benchBody {
	return func(task *kernel.Task, _ hostarch.Addr) (func(int) error, func(), error) {
		f, err := newBenchFile(task, "/bench-file")
		if err != nil {
			return nil, nil, err
		}
		return func(n int) error {
			for i := range n {
				if err := f.transfer(fn, i%benchMaxQD); err != nil {
					return err
				}
			}
			return nil
		}, f.close, nil
	}
}

// BenchmarkSyscallFile4K is the baseline of BenchmarkIOUringFile4K.
func BenchmarkSyscallFile4K(b *testing.B) {
	h := bootBenchTask(b, "bench-syscall-file")
	runTaskBench(b, h, "op=read", benchIOSize, syscallFileBody(Pread64))
	runTaskBench(b, h, "op=write", benchIOSize, syscallFileBody(Pwrite64))
}

// roundTripBody writes and reads back a message of kind with one READ SQE and
// one WRITE SQE in one io_uring_enter call.
func roundTripBody(kind string, readFirst bool) benchBody {
	return func(task *kernel.Task, scratch hostarch.Addr) (func(int) error, func(), error) {
		p, err := newBenchPair(task, scratch, kind)
		if err != nil {
			return nil, nil, err
		}
		r, err := newBenchRing(task, scratch, 0)
		if err != nil {
			p.close()
			return nil, nil, err
		}
		first := rawIOUringSQE{opcode: linux.IORING_OP_WRITE, fd: p.wfd, addr: uint64(p.wbuf), length: p.size, userData: 1}
		second := rawIOUringSQE{opcode: linux.IORING_OP_READ, fd: p.rfd, addr: uint64(p.rbuf), length: p.size, userData: 2}
		if readFirst {
			first, second = second, first
		}
		release := func() {
			r.close()
			p.close()
		}
		return func(n int) error {
			for range n {
				r.push(first)
				r.push(second)
				if err := r.submitAndWait(2); err != nil {
					return err
				}
				if err := r.reap(2, int32(p.size)); err != nil {
					return err
				}
			}
			return nil
		}, release, nil
	}
}

// BenchmarkIOUringRoundTrip writes bytes to a pipe or an eventfd and reads them
// back. With order=read_first the READ finds no data, arms a readiness wait,
// and completes through task work after the WRITE. With order=write_first both
// complete inline.
func BenchmarkIOUringRoundTrip(b *testing.B) {
	h := bootBenchTask(b, "bench-iouring-roundtrip")
	for _, kind := range []string{"pipe", "eventfd"} {
		runTaskBench(b, h, "file="+kind+"/order=read_first", 0, roundTripBody(kind, true))
		runTaskBench(b, h, "file="+kind+"/order=write_first", 0, roundTripBody(kind, false))
	}
}

// syscallRoundTripBody makes the round trips of roundTripBody with one write
// and one read system call.
func syscallRoundTripBody(kind string) benchBody {
	return func(task *kernel.Task, scratch hostarch.Addr) (func(int) error, func(), error) {
		p, err := newBenchPair(task, scratch, kind)
		if err != nil {
			return nil, nil, err
		}
		return func(n int) error {
			for range n {
				if err := p.roundTrip(); err != nil {
					return err
				}
			}
			return nil
		}, p.close, nil
	}
}

// BenchmarkSyscallRoundTrip is the baseline of BenchmarkIOUringRoundTrip.
func BenchmarkSyscallRoundTrip(b *testing.B) {
	h := bootBenchTask(b, "bench-syscall-roundtrip")
	for _, kind := range []string{"pipe", "eventfd"} {
		runTaskBench(b, h, "file="+kind, 0, syscallRoundTripBody(kind))
	}
}

// TestIOUringBenchFixturesRelease verifies that every kind of benchmark body
// runs and leaves no descriptor and no mapping in the shared task, and that a
// failed constructor leaves none either.
func TestIOUringBenchFixturesRelease(t *testing.T) {
	h := bootIOUringTestTask(t, "bench-iouring-release")
	h.run(t, func(task *kernel.Task) error {
		type usage struct {
			fds int
			vm  uint64
		}
		current := func() usage {
			return usage{len(task.FDTable().GetFDs(task)), task.MemoryManager().VirtualMemorySize()}
		}
		want := current()

		if _, err := newBenchPair(task, h.scratch, "unknown"); err == nil {
			return errors.New("newBenchPair(unknown) succeeded")
		}
		if _, err := newBenchRing(task, h.scratch, 1<<31); err == nil {
			return errors.New("newBenchRing with an unknown setup flag succeeded")
		}
		if got := current(); got != want {
			return fmt.Errorf("usage after failed constructors = %+v, want %+v", got, want)
		}

		bodies := map[string]benchBody{
			"nop":           nopBody(issueInline, benchMaxQD),
			"nop sqpoll":    nopBody(issueSQPoll, 1),
			"syscall read":  syscallFileBody(Pread64),
			"syscall write": syscallFileBody(Pwrite64),
		}
		for _, kind := range []string{"pipe", "eventfd"} {
			bodies[kind+" read first"] = roundTripBody(kind, true)
			bodies[kind+" write first"] = roundTripBody(kind, false)
			bodies[kind+" syscall"] = syscallRoundTripBody(kind)
		}
		for _, c := range fileCases() {
			bodies[c.name()] = c.body
		}
		for name, body := range bodies {
			loop, release, err := body(task, h.scratch)
			if err != nil {
				return fmt.Errorf("%s: %w", name, err)
			}
			err = loop(benchMaxQD + 1)
			release()
			if err != nil {
				return fmt.Errorf("%s: %w", name, err)
			}
			if got := current(); got != want {
				return fmt.Errorf("usage after %s = %+v, want %+v", name, got, want)
			}
		}
		return nil
	})
}
