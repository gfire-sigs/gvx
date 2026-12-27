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

import (
	"bytes"
	"fmt"
	"io"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/sentry/iouring"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
	"z.gfire.dev/gvx/pkg/usermem"
	"z.gfire.dev/gvx/pkg/waiter"
)

// countedFD is a file without a poll method that counts its reads. Like fuse
// regularFileFD, a read reports no byte if a copy fails.
type countedFD struct {
	vfsfd vfs.FileDescription
	vfs.FileDescriptionDefaultImpl
	vfs.DentryMetadataFileDescriptionImpl
	vfs.NoLockFD

	size    int64        // The length of the file; 0 means that it has no end.
	refuses bool         // Reads and writes fail with ErrWouldBlock.
	off     atomic.Int64 // The file position of reads.
	reads   atomic.Int64
	polls   atomic.Int64 // Calls of Epollable: one or more for each attempt.
}

// Epollable implements vfs.FileDescriptionImpl.Epollable.
func (f *countedFD) Epollable() bool {
	f.polls.Add(1)
	return false
}

func (*countedFD) Release(context.Context) {}

func (*countedFD) Sync(context.Context, vfs.SyncOptions) error { return nil }

func (f *countedFD) Read(ctx context.Context, dst usermem.IOSequence, _ vfs.ReadOptions) (int64, error) {
	f.reads.Add(1)
	if f.refuses {
		return 0, linuxerr.ErrWouldBlock
	}
	off, n := f.off.Load(), dst.NumBytes()
	if f.size != 0 {
		n = min(n, f.size-off)
	}
	if n == 0 {
		return 0, io.EOF
	}
	data := make([]byte, n)
	for i := range data {
		data[i] = countedByte(off + int64(i))
	}
	if _, err := dst.CopyOut(ctx, data); err != nil {
		return 0, err
	}
	f.off.Add(n)
	return n, nil
}

// countedByte is the content of a countedFD at off. It is never fillByte.
func countedByte(off int64) byte { return byte(off % 251) }

const fillByte = 0xff

func (f *countedFD) Write(ctx context.Context, src usermem.IOSequence, _ vfs.WriteOptions) (int64, error) {
	if f.refuses {
		return 0, linuxerr.ErrWouldBlock
	}
	n, err := src.CopyIn(ctx, make([]byte, src.NumBytes()))
	return int64(n), err
}

// newCountedFD installs a countedFD on task.
func newCountedFD(task *kernel.Task) (*countedFD, int32, error) {
	f := &countedFD{}
	fd, err := installAnonFD(task, &f.vfsfd, f)
	return f, fd, err
}

// installAnonFD initializes vfsfd with impl and installs it on task.
func installAnonFD(task *kernel.Task, vfsfd *vfs.FileDescription, impl vfs.FileDescriptionImpl) (int32, error) {
	vd := task.Kernel().VFS().NewAnonVirtualDentry("[test]")
	defer vd.DecRef(task)
	if err := vfsfd.Init(impl, linux.O_RDWR, task.Credentials(), vd.Mount(), vd.Dentry(), &vfs.FileDescriptionOptions{
		UseDentryMetadata: true,
	}); err != nil {
		return -1, err
	}
	defer vfsfd.DecRef(task)
	return task.NewFDFrom(0, vfsfd, kernel.FDFlags{})
}

// oneWorkerRig is a ring in a sandbox with one worker, and a countedFD.
type oneWorkerRig struct {
	*ringRig

	file *countedFD
	fd   int32
}

func newOneWorkerRig(h *ioUringTaskHarness, task *kernel.Task) (*oneWorkerRig, error) {
	if err := iouring.SetLimits(h.k, iouring.Limits{MaxWorkers: 1}); err != nil {
		return nil, err
	}
	r, err := newRingRig(h, task, 0)
	if err != nil {
		return nil, err
	}
	f, fd, err := newCountedFD(task)
	return &oneWorkerRig{ringRig: r, file: f, fd: fd}, err
}

func runOneWorkerTest(t *testing.T, name string, fn func(*oneWorkerRig) error) {
	t.Helper()
	h := bootIOUringTestTask(t, name)
	h.run(t, func(task *kernel.Task) error {
		r, err := newOneWorkerRig(h, task)
		if err != nil {
			return err
		}
		if err := fn(r); err != nil {
			return err
		}
		return r.arena.err
	})
}

// fsyncData is the user data of the FSYNCs of settle.
const fsyncData = 99

// settle runs FSYNCs, which need the only worker. They complete, and no other
// request does, only if every earlier request left the worker to wait.
func (r *oneWorkerRig) settle(step string) error {
	for range 4 {
		sqe := rawIOUringSQE{opcode: linux.IORING_OP_FSYNC, fd: r.fd, userData: fsyncData}
		if err := r.expectCQE(step+": FSYNC on the only worker", sqe, cqeWant{}); err != nil {
			return err
		}
	}
	return r.expectIdle(step)
}

// expectIdle verifies that no request completes and that no request on the
// file runs again without an event. A loop between task work and a worker
// makes attempts all the time.
func (r *oneWorkerRig) expectIdle(step string) error {
	n, err := r.countAttempts(step)
	if err == nil && n != 0 {
		err = fmt.Errorf("%s: the file was tested %d times without an event, want 0", step, n)
	}
	return err
}

// countAttempts runs task work for 10 milliseconds or more, and returns how
// often a request tested the file. No request may complete.
func (r *oneWorkerRig) countAttempts(step string) (int64, error) {
	before := r.file.polls.Load()
	for range 10 {
		if err := r.expectPending(step); err != nil {
			return 0, err
		}
		// Run task work, which a loop needs.
		if _, err := ioUringEnterBounded(r.task, r.ringFD, 0, 0, linux.IORING_ENTER_GETEVENTS); err != nil {
			return 0, err
		}
		time.Sleep(time.Millisecond)
	}
	return r.file.polls.Load() - before, nil
}

// becomeIdle waits until no request tests the file. It is settle for a ring
// with several workers, where an FSYNC does not wait for an earlier attempt.
// A loop never becomes idle.
func (r *oneWorkerRig) becomeIdle(step string) error {
	var n int64
	for range 100 {
		var err error
		if n, err = r.countAttempts(step); err != nil || n == 0 {
			return err
		}
	}
	return fmt.Errorf("%s: the file was still tested %d times without an event", step, n)
}

// nearlyFullRoom is the room that nearlyFullPipe leaves.
const nearlyFullRoom = 100

// nearlyFullPipe returns a pipe with nearlyFullRoom free bytes, and its length.
func (r *oneWorkerRig) nearlyFullPipe() (rfd, wfd int32, queued int, err error) {
	if rfd, wfd, err = r.pipe(0); err != nil {
		return 0, 0, 0, err
	}
	if queued, err = fillPipe(r.task, wfd); err != nil {
		return 0, 0, 0, err
	}
	queued -= nearlyFullRoom
	return rfd, wfd, queued, drainPipe(r.task, rfd, nearlyFullRoom)
}

// TestIOUringNearlyFullPipe verifies requests that write PIPE_BUF bytes to a
// pipe with less room. Such a pipe reports writable but refuses the atomic
// write. The request must wait for a reader without a worker and without
// another read of the file.
func TestIOUringNearlyFullPipe(t *testing.T) {
	const (
		n     = pipeBuf
		short = 3000
	)
	for _, tc := range []struct {
		name string
		want int32
		sqe  func(r *oneWorkerRig, wfd int32) (rawIOUringSQE, error)
	}{
		{"SPLICE of more than PIPE_BUF from a file", 2 * n, func(r *oneWorkerRig, wfd int32) (rawIOUringSQE, error) {
			return spliceSQE(r.fd, wfd, 2*n), nil
		}},
		{"SPLICE of more than PIPE_BUF from a short file", short, func(r *oneWorkerRig, wfd int32) (rawIOUringSQE, error) {
			r.file.size = short
			return spliceSQE(r.fd, wfd, 2*n), nil
		}},
		{"SPLICE from a file", n, func(r *oneWorkerRig, wfd int32) (rawIOUringSQE, error) {
			return spliceSQE(r.fd, wfd, n), nil
		}},
		{"SPLICE from a pipe", n, func(r *oneWorkerRig, wfd int32) (rawIOUringSQE, error) {
			src, err := r.filledPipe(n)
			return spliceSQE(src, wfd, n), err
		}},
		{"TEE", n, func(r *oneWorkerRig, wfd int32) (rawIOUringSQE, error) {
			src, err := r.filledPipe(n)
			return teeSQE(src, wfd, n), err
		}},
		{"WRITE", n, func(r *oneWorkerRig, wfd int32) (rawIOUringSQE, error) {
			page, err := r.pages(1)
			return rawIOUringSQE{opcode: linux.IORING_OP_WRITE, fd: wfd, off: noOffset, addr: uint64(page), length: n}, err
		}},
		{"WRITE_FIXED", n, func(r *oneWorkerRig, wfd int32) (rawIOUringSQE, error) {
			page, err := r.pages(1)
			if err != nil {
				return rawIOUringSQE{}, err
			}
			return fixedSQE(linux.IORING_OP_WRITE_FIXED, wfd, uint64(page), n, 0), r.registerBuffers(pageIovec(page, 0))
		}},
	} {
		for _, async := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s async=%v", tc.name, async), func(t *testing.T) {
				runOneWorkerTest(t, "iouring-nearly-full", func(r *oneWorkerRig) error {
					rfd, wfd, queued, err := r.nearlyFullPipe()
					if err != nil {
						return err
					}
					sqe, err := tc.sqe(r, wfd)
					if err != nil {
						return err
					}
					if async {
						sqe = withAsync(sqe)
					}
					return r.expectWaitsForRoom(withUserData(sqe, 1), rfd, queued, tc.want)
				})
			})
		}
	}
}

// filledPipe returns the read end of a pipe with n bytes.
func (r *oneWorkerRig) filledPipe(n int) (int32, error) {
	rfd, wfd, err := r.pipe(0)
	if err != nil {
		return -1, err
	}
	return rfd, writeTaskFD(r.task, wfd, string(make([]byte, n)))
}

// expectWaitsForRoom submits sqe, which writes to the nearly full pipe behind
// rfd. A read that leaves too little room must not complete it. An empty pipe
// must complete it with want.
func (r *oneWorkerRig) expectWaitsForRoom(sqe rawIOUringSQE, rfd int32, queued int, want int32) error {
	if err := r.submitOnly(sqe); err != nil {
		return err
	}
	if err := r.settle("no room"); err != nil {
		return err
	}
	const part = 1000
	if err := drainPipe(r.task, rfd, part); err != nil {
		return err
	}
	if err := r.settle("too little room"); err != nil {
		return err
	}
	if reads := r.file.reads.Load(); reads != 0 {
		return fmt.Errorf("%d reads of the file before the pipe had room, want 0", reads)
	}
	if err := drainPipe(r.task, rfd, queued-part); err != nil {
		return err
	}
	return r.expectNext("after the drain", sqe.userData, cqeWant{res: want})
}

// TestIOUringSpliceLosersFreeWorker verifies SPLICEs from one pipe that wake
// for the same byte. The losers must wait again without a worker, as they did
// while the pipe was empty.
func TestIOUringSpliceLosersFreeWorker(t *testing.T) {
	runOneWorkerTest(t, "iouring-splice-losers", func(r *oneWorkerRig) error {
		rfd, wfd, err := r.pipe(0)
		if err != nil {
			return err
		}
		const splices = 4
		for range splices {
			if err := r.submitOnly(withUserData(spliceSQE(rfd, r.fd, 2*pipeBuf), 1)); err != nil {
				return err
			}
		}
		if err := r.settle("empty pipe"); err != nil {
			return err
		}
		for i := range splices {
			if err := writeTaskFD(r.task, wfd, "x"); err != nil {
				return err
			}
			if err := r.expectNext("the winner", 1, cqeWant{res: 1}); err != nil {
				return err
			}
			if err := r.settle(fmt.Sprintf("after winner %d", i+1)); err != nil {
				return err
			}
		}
		return nil
	})
}

// TestIOUringSpliceFileRefuses verifies a file without readiness events that
// refuses a transfer. No event can wake the request, so it must fail with
// EAGAIN and must not wait.
func TestIOUringSpliceFileRefuses(t *testing.T) {
	runOneWorkerTest(t, "iouring-splice-refuses", func(r *oneWorkerRig) error {
		r.file.refuses = true
		rfd, err := r.filledPipe(4)
		if err != nil {
			return err
		}
		_, wfd, err := r.pipe(0)
		if err != nil {
			return err
		}
		want := cqeWant{res: errRes(linuxerr.EAGAIN)}
		if err := r.expectCQE("SPLICE from the file", withUserData(spliceSQE(r.fd, wfd, 4), 1), want); err != nil {
			return err
		}
		return r.expectCQE("SPLICE to the file", withUserData(spliceSQE(rfd, r.fd, 4), 2), want)
	})
}

// TestIOUringSpliceNoDuplicate verifies SPLICEs of more than PIPE_BUF bytes
// while another writer takes the room of the pipe. The file reports no byte of
// a read whose copy fails, as fuse does. A copy that the pipe cut off would
// therefore put the same bytes into the pipe again.
func TestIOUringSpliceNoDuplicate(t *testing.T) {
	runOneWorkerTest(t, "iouring-splice-duplicate", func(r *oneWorkerRig) error {
		rfd, wfd, err := r.pipe(0)
		if err != nil {
			return err
		}
		rf, wf := r.task.GetFile(rfd), r.task.GetFile(wfd)
		defer rf.DecRef(r.task)
		defer wf.DecRef(r.task)
		noise := newPipeNoise(r.h.k.SupervisorContext(), rf, wf)
		var sent int64
		for i := range uint64(300) {
			if err := r.submitOnly(withUserData(spliceSQE(r.fd, wfd, 2*pipeBuf), i)); err != nil {
				noise.stop()
				return err
			}
			cqe, err := r.waitOne()
			if err != nil || cqe.Res <= 0 {
				noise.stop()
				return fmt.Errorf("SPLICE %d: CQE = %+v, error %w", i, cqe, err)
			}
			sent += int64(cqe.Res)
		}
		got, err := noise.stop()
		if err != nil {
			return err
		}
		if got != sent {
			return fmt.Errorf("%d bytes of the file arrived, want %d", got, sent)
		}
		return nil
	})
}

// messageFD is a file with a poll method that delivers one message in one
// copy. It keeps the message if the copy fails. Its first read of the message
// fails, as if another reader held the file.
type messageFD struct {
	countedFD

	queue   waiter.Queue
	message []byte
	refused bool   // The first read of the message failed.
	race    func() // Runs once, in the readiness test after that read.
}

func (*messageFD) Epollable() bool { return true }

func (f *messageFD) Readiness(mask waiter.EventMask) waiter.EventMask {
	if len(f.message) == 0 {
		return 0
	}
	if fn := f.race; fn != nil && f.refused {
		f.race = nil
		fn()
	}
	return mask & waiter.ReadableEvents
}

func (f *messageFD) EventRegister(e *waiter.Entry) error {
	f.queue.EventRegister(e)
	return nil
}

func (f *messageFD) EventUnregister(e *waiter.Entry) { f.queue.EventUnregister(e) }

func (f *messageFD) Read(ctx context.Context, dst usermem.IOSequence, _ vfs.ReadOptions) (int64, error) {
	if len(f.message) == 0 {
		return 0, linuxerr.ErrWouldBlock
	}
	if !f.refused {
		f.refused = true
		return 0, linuxerr.ErrWouldBlock
	}
	n, err := dst.CopyOut(ctx, f.message)
	if n > 0 {
		f.message = nil
	}
	return int64(n), err
}

// TestIOUringSpliceMessageRace verifies a SPLICE of more than PIPE_BUF bytes
// from a file that polls. Another writer nearly fills the pipe between two
// attempts, and the pipe then refuses the message. The request must wait for
// the pipe, because the source sends no other event.
func TestIOUringSpliceMessageRace(t *testing.T) {
	runOneWorkerTest(t, "iouring-splice-message", func(r *oneWorkerRig) error {
		const length = 3000
		f := &messageFD{}
		fd, err := installAnonFD(r.task, &f.vfsfd, f)
		if err != nil {
			return err
		}
		rfd, wfd, err := r.pipe(0)
		if err != nil {
			return err
		}
		wf := r.task.GetFile(wfd)
		defer wf.DecRef(r.task)
		if err := r.submitOnly(withUserData(spliceSQE(fd, wfd, 2*pipeBuf), 1)); err != nil {
			return err
		}
		if err := r.expectPending("SPLICE without a message"); err != nil {
			return err
		}

		var queued int64
		var fillErr error
		f.race = func() {
			fill := usermem.BytesIOSequence(make([]byte, 1<<16-nearlyFullRoom))
			queued, fillErr = wf.Write(r.task, fill, vfs.WriteOptions{})
		}
		f.message = make([]byte, length)
		f.queue.Notify(waiter.ReadableEvents)
		if _, err := ioUringEnterBounded(r.task, r.ringFD, 0, 0, linux.IORING_ENTER_GETEVENTS); err != nil {
			return err
		}
		if queued != 1<<16-nearlyFullRoom || fillErr != nil {
			return fmt.Errorf("the other writer = (%d, %w)", queued, fillErr)
		}
		if err := r.expectPending("SPLICE to a nearly full pipe"); err != nil {
			return err
		}
		if err := drainPipe(r.task, rfd, int(queued)); err != nil {
			return err
		}
		return r.expectNext("SPLICE after the pipe is empty", 1, cqeWant{res: length})
	})
}

// pipeNoise fills a pipe with fillByte and reads it empty. The reader verifies
// that the other bytes are the content of a countedFD in order.
type pipeNoise struct {
	done atomic.Bool
	wg   sync.WaitGroup
	got  int64
	err  error
}

func newPipeNoise(ctx context.Context, rf, wf *vfs.FileDescription) *pipeNoise {
	p := &pipeNoise{}
	p.wg.Go(func() {
		fill := bytes.Repeat([]byte{fillByte}, 5000)
		for !p.done.Load() {
			// A full pipe refuses the write; the next one tries again.
			_, _ = wf.Write(ctx, usermem.BytesIOSequence(fill), vfs.WriteOptions{})
		}
	})
	p.wg.Go(func() {
		buf := make([]byte, 1<<16)
		for {
			last := p.done.Load()
			n, err := rf.Read(ctx, usermem.BytesIOSequence(buf), vfs.ReadOptions{})
			p.check(buf[:n])
			if last && err != nil {
				return
			}
		}
	})
	return p
}

func (p *pipeNoise) check(data []byte) {
	for _, b := range data {
		if b == fillByte {
			continue
		}
		if want := countedByte(p.got); b != want && p.err == nil {
			p.err = fmt.Errorf("byte %d of the file = %d, want %d", p.got, b, want)
		}
		p.got++
	}
}

// stop returns the number of bytes that came from the file.
func (p *pipeNoise) stop() (int64, error) {
	p.done.Store(true)
	p.wg.Wait()
	return p.got, p.err
}

// TestIOUringSpliceOwnerExit verifies SPLICEs on a DEFER_TASKRUN ring that hold
// workers while the last thread of their owner exits. They find no data
// after the exit sweep. They must not park, because that would keep the
// descriptor table and the ring alive.
func TestIOUringSpliceOwnerExit(t *testing.T) {
	h := bootIOUringTestTask(t, "iouring-splice-exit")
	peer := spawnPeerTaskWithCreds(t, h, h.task.Credentials())
	var (
		gate *gatedFD
		wf   *vfs.FileDescription
	)
	peer.run(t, func(task *kernel.Task) error {
		r, err := newRingRig(peer, task, linux.IORING_SETUP_DEFER_TASKRUN|linux.IORING_SETUP_SINGLE_ISSUER)
		if err != nil {
			return err
		}
		var gateFD int32
		if gate, gateFD, err = newGatedFD(task); err != nil {
			return err
		}
		f, file, err := newCountedFD(task)
		if err != nil {
			return err
		}
		rfd, wfd, err := r.pipe(0)
		if err != nil {
			return err
		}
		// A pipe without writers would end the SPLICEs after the exit.
		wf = task.GetFile(wfd)
		if err := r.submitOnly(withUserData(spliceSQE(gateFD, wfd, 4), 1)); err != nil {
			return err
		}
		if err := gate.awaitStart(r); err != nil {
			return err
		}
		// Each SPLICE tests the file once at its submission and once on its
		// worker, just before it waits for the lock of the pipe.
		const splices, tests = 2, 2
		for i := range uint64(splices) {
			if err := r.submitOnly(withUserData(spliceSQE(rfd, file, 4), 2+i)); err != nil {
				return err
			}
		}
		for deadline := time.Now().Add(5 * time.Second); f.polls.Load() < splices*tests; time.Sleep(time.Millisecond) {
			if time.Now().After(deadline) {
				return fmt.Errorf("the SPLICEs tested the file %d times, want %d", f.polls.Load(), splices*tests)
			}
		}
		return nil
	})
	defer wf.DecRef(h.k.SupervisorContext())
	killPeer(t, peer)
	close(gate.release)
	waitRingsReleased(t, h.k)
}

// TestIOUringSpliceBusyPipe verifies that a SPLICE or a TEE on a pipe does not
// block its submitter while a worker holds that pipe during a slow file read.
func TestIOUringSpliceBusyPipe(t *testing.T) {
	for _, tc := range []struct {
		name string
		sqe  func(file, rfd, wfd, otherW int32) rawIOUringSQE
	}{
		{"SPLICE from a file", func(file, _, wfd, _ int32) rawIOUringSQE { return spliceSQE(file, wfd, 4) }},
		{"SPLICE to a file", func(file, rfd, _, _ int32) rawIOUringSQE { return spliceSQE(rfd, file, 4) }},
		{"SPLICE to a pipe", func(_, rfd, _, otherW int32) rawIOUringSQE { return spliceSQE(rfd, otherW, 4) }},
		{"TEE", func(_, rfd, _, otherW int32) rawIOUringSQE { return teeSQE(rfd, otherW, 4) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			runRingTest(t, "iouring-splice-busy", 0, func(r *ringRig) error {
				gate, gateFD, err := newGatedFD(r.task)
				if err != nil {
					return err
				}
				// A regression blocks the task on the pipe; let it end.
				timer := time.AfterFunc(3*time.Second, func() { close(gate.release) })
				defer timer.Stop()
				_, file, err := newCountedFD(r.task)
				if err != nil {
					return err
				}
				rfd, wfd, err := r.pipe(0)
				if err != nil {
					return err
				}
				_, otherW, err := r.pipe(0)
				if err != nil {
					return err
				}
				if err := r.submitOnly(withUserData(spliceSQE(gateFD, wfd, 4), 1)); err != nil {
					return err
				}
				if err := gate.awaitStart(r); err != nil {
					return err
				}
				if err := r.submitOnly(withUserData(tc.sqe(file, rfd, wfd, otherW), 2)); err != nil {
					return err
				}
				if !timer.Stop() {
					return fmt.Errorf("the submitter waited for the pipe")
				}
				close(gate.release)
				return r.expectAll("after the release", map[uint64]int32{1: 4, 2: 4})
			})
		})
	}
}

// TestIOUringSpliceWaitSurvivesQuiesce verifies that a checkpoint quiesce does
// not end a SPLICE that lost the data of its pipe. The guest sent no signal, so
// it must not see EINTR.
func TestIOUringSpliceWaitSurvivesQuiesce(t *testing.T) {
	h := bootIOUringTestTask(t, "iouring-splice-quiesce")
	var (
		r   *oneWorkerRig
		wfd int32
	)
	h.run(t, func(task *kernel.Task) error {
		var err error
		if r, err = newOneWorkerRig(h, task); err != nil {
			return err
		}
		// The loser must reach its wait on a worker of its own.
		if err := iouring.SetLimits(h.k, iouring.Limits{MaxWorkers: 4}); err != nil {
			return err
		}
		var rfd int32
		if rfd, wfd, err = r.pipe(0); err != nil {
			return err
		}
		for range 2 {
			if err := r.submitOnly(withUserData(spliceSQE(rfd, r.fd, 4), 1)); err != nil {
				return err
			}
		}
		if err := writeTaskFD(task, wfd, "x"); err != nil {
			return err
		}
		if err := r.expectNext("the winner", 1, cqeWant{res: 1}); err != nil {
			return err
		}
		return r.becomeIdle("the loser")
	})
	const timeout = 5 * time.Second
	if err := iouring.PreQuiesceForSave(t.Context(), h.k, timeout); err != nil {
		t.Fatalf("PreQuiesceForSave: %v", err)
	}
	h.k.Pause()
	err := iouring.QuiesceForSave(t.Context(), h.k, timeout)
	iouring.ResumeAfterSave(h.k)
	h.k.Unpause()
	if err != nil {
		t.Fatalf("QuiesceForSave: %v", err)
	}
	h.run(t, func(task *kernel.Task) error {
		if err := r.becomeIdle("the loser after the resume"); err != nil {
			return err
		}
		if err := writeTaskFD(task, wfd, "yy"); err != nil {
			return err
		}
		return r.expectNext("the loser after a write", 1, cqeWant{res: 2})
	})
}
