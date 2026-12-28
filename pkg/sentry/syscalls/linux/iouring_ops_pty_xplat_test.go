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
	"errors"
	"fmt"
	"testing"
	"time"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/fspath"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/sentry/devices/ttydev"
	"z.gfire.dev/gvx/pkg/sentry/fsimpl/devpts"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/sentry/kernel/auth"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
	"z.gfire.dev/gvx/pkg/usermem"
	"z.gfire.dev/gvx/pkg/waiter"
)

const testReplicaPath = "/pts/0"

// mountTestDevpts mounts devpts at /pts.
func mountTestDevpts(task *kernel.Task) error {
	if err := makeTaskDir(task, "/pts", 0o755); err != nil {
		return err
	}
	vfsObj := task.Kernel().VFS()
	vfsObj.MustRegisterFilesystemType(devpts.Name, &devpts.FilesystemType{}, &vfs.RegisterFilesystemTypeOptions{AllowUserMount: true})
	root := task.FSContext().RootDirectory()
	defer root.DecRef(task)
	pop := &vfs.PathOperation{Root: root, Start: root, Path: fspath.Parse("/pts")}
	if _, err := vfsObj.MountAt(task, task.Credentials(), devpts.Name, pop, devpts.Name, &vfs.MountOptions{}); err != nil {
		return fmt.Errorf("mount devpts: %w", err)
	}
	return nil
}

// openTaskTTY opens path as open(2) does. The caller owns the reference.
func openTaskTTY(task *kernel.Task, path string, flags uint32) (*vfs.FileDescription, error) {
	root := task.FSContext().RootDirectory()
	defer root.DecRef(task)
	pop := &vfs.PathOperation{Root: root, Start: root, Path: fspath.Parse(path)}
	return task.Kernel().VFS().OpenAt(task, task.Credentials(), pop, &vfs.OpenOptions{Flags: flags})
}

// ptyIO is one terminal pair and a ring that opens its replica.
type ptyIO struct {
	task   *kernel.Task
	arena  *userArena
	master *vfs.FileDescription
	// submit runs one request and returns its CQE.
	submit func(rawIOUringSQE) (linux.IOUringCqe, error)
}

func (p *ptyIO) expect(step string, sqe rawIOUringSQE, want int32) error {
	cqe, err := p.submit(sqe)
	if err != nil {
		return fmt.Errorf("%s: %w", step, err)
	}
	if cqe.Res != want {
		return fmt.Errorf("%s: CQE = %+v, want res %d", step, cqe, want)
	}
	return nil
}

func (p *ptyIO) open(flags uint32) rawIOUringSQE {
	return openatSQE(p.arena.str(testReplicaPath), flags)
}

func (p *ptyIO) rw(opcode uint8, fd int32, addr uint64, n int) rawIOUringSQE {
	return rawIOUringSQE{opcode: opcode, fd: fd, addr: addr, length: uint32(n)}
}

func (p *ptyIO) masterWrite(data string) error {
	if n, err := p.master.Write(p.task, usermem.BytesIOSequence([]byte(data)), vfs.WriteOptions{}); err != nil || n != int64(len(data)) {
		return fmt.Errorf("master write = (%d, %w), want %d", n, err, len(data))
	}
	return nil
}

func (p *ptyIO) masterRead(want string) error {
	got := make([]byte, len(want)+1)
	n, err := p.master.Read(p.task, usermem.BytesIOSequence(got), vfs.ReadOptions{})
	if err != nil {
		return fmt.Errorf("master read: %w", err)
	}
	if string(got[:n]) != want {
		return fmt.Errorf("master read = %q, want %q", got[:n], want)
	}
	return nil
}

// exchange opens the replica through the ring and moves data in both
// directions.
func (p *ptyIO) exchange() (int32, error) {
	cqe, err := p.submit(p.open(linux.O_RDWR))
	if err != nil {
		return -1, fmt.Errorf("OPENAT: %w", err)
	}
	if cqe.Res < 0 {
		return -1, fmt.Errorf("OPENAT: CQE = %+v, want a descriptor", cqe)
	}
	fd := cqe.Res
	file := p.task.GetFile(fd)
	if file == nil {
		return -1, fmt.Errorf("descriptor %d is not in the FDTable", fd)
	}
	defer file.DecRef(p.task)
	if file.Credentials() != p.task.Credentials() {
		return -1, errors.New("the terminal does not have the credentials of the submitter")
	}
	if p.task.ThreadGroup().TTY() != nil {
		return -1, errors.New("OPENAT on a worker set the controlling terminal")
	}
	if err := p.expect("WRITE", p.rw(linux.IORING_OP_WRITE, fd, p.arena.put([]byte("ping")), 4), 4); err != nil {
		return -1, err
	}
	if err := p.masterRead("ping"); err != nil {
		return -1, err
	}
	if err := p.masterWrite("pong\n"); err != nil {
		return -1, err
	}
	buf := p.arena.reserve(16)
	if err := p.expect("READ", p.rw(linux.IORING_OP_READ, fd, buf, 16), 5); err != nil {
		return -1, err
	}
	if err := expectUserBytes(p.task, "READ", buf, "pong\n"); err != nil {
		return -1, err
	}
	return fd, p.masterRead("pong\r\n")
}

// closeReplica closes the only replica fd, which hangs up the master. The worker
// of an earlier request can hold the file a little longer than its CQE.
func (p *ptyIO) closeReplica(fd int32) error {
	w, hungUp := waiter.NewChannelEntry(waiter.EventHUp)
	if err := p.master.EventRegister(&w); err != nil {
		return fmt.Errorf("EventRegister: %w", err)
	}
	defer p.master.EventUnregister(&w)
	if p.master.Readiness(waiter.EventHUp)&waiter.EventHUp != 0 {
		return errors.New("the master is hung up while a replica is open")
	}
	closeTaskFD(p.task, fd)
	if p.master.Readiness(waiter.EventHUp)&waiter.EventHUp != 0 {
		return nil
	}
	select {
	case <-hungUp:
		return nil
	case <-time.After(10 * time.Second):
		return errors.New("the close of the last replica did not hang up the master")
	}
}

// hangUp closes the master. The open replica then reads end of file and
// refuses a write, and the path no longer exists, as for open(2).
func (p *ptyIO) hangUp(fd int32) error {
	p.master.DecRef(p.task)
	p.master = nil
	buf := p.arena.reserve(16)
	if err := p.expect("READ after hangup", p.rw(linux.IORING_OP_READ, fd, buf, 16), 0); err != nil {
		return err
	}
	if err := p.expect("WRITE after hangup", p.rw(linux.IORING_OP_WRITE, fd, buf, 1), -int32(kernel.ExtractErrno(linuxerr.EIO, -1))); err != nil {
		return err
	}
	file, err := openTaskTTY(p.task, testReplicaPath, linux.O_RDWR|linux.O_NOCTTY)
	if err == nil {
		file.DecRef(p.task)
		return errors.New("open(2) of a replica without a master succeeded")
	}
	return p.expect("OPENAT after hangup", p.open(linux.O_RDWR), -int32(kernel.ExtractErrno(err, -1)))
}

func runPTYExchange(task *kernel.Task, scratch hostarch.Addr, newSubmit ptySubmitter) error {
	if err := mountTestDevpts(task); err != nil {
		return err
	}
	submit, err := newSubmit(task, scratch)
	if err != nil {
		return err
	}
	master, err := openTaskTTY(task, "/pts/ptmx", linux.O_RDWR|linux.O_NOCTTY)
	if err != nil {
		return fmt.Errorf("open ptmx: %w", err)
	}
	p := &ptyIO{task: task, arena: newUserArena(task, scratch), master: master, submit: submit}
	defer func() {
		if p.master != nil {
			p.master.DecRef(task)
		}
	}()
	fd, err := p.exchange()
	if err != nil {
		return err
	}
	if err := p.closeReplica(fd); err != nil {
		return err
	}
	if fd, err = p.exchange(); err != nil {
		return fmt.Errorf("second replica: %w", err)
	}
	return errors.Join(p.hangUp(fd), p.arena.err)
}

// ptySubmitter creates a ring and returns the function that runs one request.
type ptySubmitter func(task *kernel.Task, scratch hostarch.Addr) (func(rawIOUringSQE) (linux.IOUringCqe, error), error)

func submitPTYWorker(task *kernel.Task, scratch hostarch.Addr) (func(rawIOUringSQE) (linux.IOUringCqe, error), error) {
	ring, err := newTaskRingHelper(task, scratch, 16, 0)
	if err != nil {
		return nil, err
	}
	return ring.submitAndWait, nil
}

func submitPTYAsync(task *kernel.Task, scratch hostarch.Addr) (func(rawIOUringSQE) (linux.IOUringCqe, error), error) {
	submit, err := submitPTYWorker(task, scratch)
	if err != nil {
		return nil, err
	}
	return func(sqe rawIOUringSQE) (linux.IOUringCqe, error) { return submit(withAsync(sqe)) }, nil
}

// submitSQPollOne queues sqe on an SQPOLL ring, wakes an idle poller while
// waiting for its CQE in a single io_uring_enter call, and advances cqHead.
func submitSQPollOne(ring *taskRingHelper, sqe rawIOUringSQE) (linux.IOUringCqe, error) {
	if err := putUserSQERaw(ring.task, ring.sqesAddr, ring.sqTail&(ring.params.SqEntries-1), sqe); err != nil {
		return linux.IOUringCqe{}, err
	}
	ring.sqTail++
	if err := putUserU32(ring.task, ring.ringsAddr+hostarch.Addr(ring.params.SqOff.Tail), ring.sqTail); err != nil {
		return linux.IOUringCqe{}, err
	}
	if _, err := ioUringEnterBounded(ring.task, ring.ringFD, 0, 1, linux.IORING_ENTER_SQ_WAKEUP); err != nil {
		return linux.IOUringCqe{}, fmt.Errorf("SQPOLL enter: %w", err)
	}
	cqe, err := getUserCQE(ring.task, ring.ringsAddr, ring.params, ring.cqHead)
	if err != nil {
		return linux.IOUringCqe{}, err
	}
	ring.cqHead++
	if err := putUserU32(ring.task, ring.ringsAddr+hostarch.Addr(ring.params.CqOff.Head), ring.cqHead); err != nil {
		return linux.IOUringCqe{}, err
	}
	return cqe, nil
}

func submitPTYSQPoll(task *kernel.Task, scratch hostarch.Addr) (func(rawIOUringSQE) (linux.IOUringCqe, error), error) {
	ring, err := newTaskSQPollRing(task, scratch, 16, 1)
	if err != nil {
		return nil, err
	}
	return func(sqe rawIOUringSQE) (linux.IOUringCqe, error) { return submitSQPollOne(ring, sqe) }, nil
}

// TestIOUringOpenTerminal opens a devpts replica without a task, reads and
// writes it, and hangs it up. The controlling terminal stays unset, although
// the submitter is a session leader without one.
func TestIOUringOpenTerminal(t *testing.T) {
	for _, tc := range []struct {
		name   string
		submit ptySubmitter
	}{
		{name: "worker", submit: submitPTYWorker},
		{name: "async", submit: submitPTYAsync},
		{name: "sqpoll", submit: submitPTYSQPoll},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := bootIOUringTestTask(t, "iouring-open-terminal")
			h.run(t, func(task *kernel.Task) error {
				if err := runPTYExchange(task, h.scratch, tc.submit); err != nil {
					return err
				}
				return expectLeaderAcquiresTTY(task)
			})
		})
	}
}

// expectLeaderAcquiresTTY checks that open(2) by the same task sets the
// controlling terminal, so the task was able to acquire one.
func expectLeaderAcquiresTTY(task *kernel.Task) error {
	master, err := openTaskTTY(task, "/pts/ptmx", linux.O_RDWR|linux.O_NOCTTY)
	if err != nil {
		return fmt.Errorf("open ptmx: %w", err)
	}
	defer master.DecRef(task)
	replica, err := openTaskTTY(task, "/pts/1", linux.O_RDWR)
	if err != nil {
		return fmt.Errorf("open replica: %w", err)
	}
	defer replica.DecRef(task)
	if task.ThreadGroup().TTY() == nil {
		return errors.New("open(2) did not set the controlling terminal")
	}
	return nil
}

// expectReplicaStat0600Root checks that path is a mode-0600 root-owned node.
func expectReplicaStat0600Root(task *kernel.Task, path string) error {
	root := task.FSContext().RootDirectory()
	defer root.DecRef(task)
	pop := &vfs.PathOperation{Root: root, Start: root, Path: fspath.Parse(path)}
	st, err := task.Kernel().VFS().StatAt(task, task.Credentials(), pop, &vfs.StatOptions{
		Mask: linux.STATX_MODE | linux.STATX_UID | linux.STATX_GID,
	})
	if err != nil {
		return fmt.Errorf("stat %s: %w", path, err)
	}
	if got := st.Mode & 0o777; got != 0o600 {
		return fmt.Errorf("%s mode = %#o, want 0600", path, got)
	}
	if st.UID != 0 || st.GID != 0 {
		return fmt.Errorf("%s owner = %d:%d, want 0:0", path, st.UID, st.GID)
	}
	return nil
}

// expectOpenTerminalWithCreds submits openSQE, checks that the new terminal
// file description carries wantCreds without setting a controlling terminal,
// and closes the descriptor.
func expectOpenTerminalWithCreds(task *kernel.Task, step string, submit func(rawIOUringSQE) (linux.IOUringCqe, error), openSQE rawIOUringSQE, wantCreds *auth.Credentials) error {
	cqe, err := submit(openSQE)
	if err != nil {
		return fmt.Errorf("%s: %w", step, err)
	}
	if cqe.Res < 0 {
		return fmt.Errorf("%s: CQE = %+v, want a descriptor", step, cqe)
	}
	fd := cqe.Res
	file := task.GetFile(fd)
	if file == nil {
		return fmt.Errorf("%s: descriptor %d is not in the FDTable", step, fd)
	}
	defer file.DecRef(task)
	if file.Credentials() != wantCreds {
		return fmt.Errorf("%s: file credentials = %p, want personality credentials %p", step, file.Credentials(), wantCreds)
	}
	if task.ThreadGroup().TTY() != nil {
		return fmt.Errorf("%s: OPENAT set the controlling terminal", step)
	}
	closeTaskFD(task, fd)
	return nil
}

// expectOpenTerminalErr submits openSQE and checks that it fails with want.
func expectOpenTerminalErr(step string, submit func(rawIOUringSQE) (linux.IOUringCqe, error), openSQE rawIOUringSQE, want error) error {
	cqe, err := submit(openSQE)
	if err != nil {
		return fmt.Errorf("%s: %w", step, err)
	}
	if wantRes := errRes(want); cqe.Res != wantRes {
		return fmt.Errorf("%s: CQE = %+v, want res %d", step, cqe, wantRes)
	}
	return nil
}

// setupRootOwnedReplica mounts devpts and opens a root-owned mode-0600 replica
// at testReplicaPath. The caller must release the returned master.
func setupRootOwnedReplica(t *testing.T, root *ioUringTaskHarness) (*vfs.FileDescription, *auth.Credentials) {
	t.Helper()
	var (
		master    *vfs.FileDescription
		rootCreds *auth.Credentials
	)
	root.run(t, func(task *kernel.Task) error {
		if err := mountTestDevpts(task); err != nil {
			return err
		}
		var err error
		master, err = openTaskTTY(task, "/pts/ptmx", linux.O_RDWR|linux.O_NOCTTY)
		if err != nil {
			return fmt.Errorf("open ptmx: %w", err)
		}
		if err := expectReplicaStat0600Root(task, testReplicaPath); err != nil {
			master.DecRef(task)
			master = nil
			return err
		}
		rootCreds = task.Credentials()
		return nil
	})
	return master, rootCreds
}

// TestIOUringOpenTerminalPersonality verifies that OPENAT of a mode-0600
// root-owned devpts replica enforces registered personality credentials and
// initializes the opened terminal file description with those credentials.
func TestIOUringOpenTerminalPersonality(t *testing.T) {
	for _, tc := range []struct {
		name  string
		async bool
	}{
		{name: "worker"},
		{name: "async", async: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := bootIOUringTestTask(t, "iouring-open-pty-personality")
			master, rootCreds := setupRootOwnedReplica(t, root)
			defer master.DecRef(root.k.SupervisorContext())

			user := spawnUser(t, root)
			var ring *taskRingHelper
			root.run(t, func(task *kernel.Task) (err error) {
				ring, err = newTaskRingHelper(task, root.scratch, 16, 0)
				return err
			})
			ringFile := shareRing(t, root, ring)
			defer ringFile.DecRef(root.k.SupervisorContext())

			rootID := registerPersonality(t, root, ringFile)
			userID := registerPersonality(t, user, ringFile)
			if rootID == userID {
				t.Fatalf("both personalities have ID %d", rootID)
			}

			wrap := func(sqe rawIOUringSQE) rawIOUringSQE {
				if tc.async {
					return withAsync(sqe)
				}
				return sqe
			}

			// Unprivileged submitter: default and user personality fail with
			// EACCES; root personality succeeds with root credentials.
			user.run(t, func(task *kernel.Task) error {
				if task.Credentials() == rootCreds {
					return errors.New("unprivileged task unexpectedly has root credentials")
				}
				r, err := attachRig(user, task, ringFile, ring.params)
				if err != nil {
					return err
				}
				openSQE := wrap(openatSQE(r.arena.str(testReplicaPath), linux.O_RDWR))
				if err := expectOpenTerminalErr("user without personality", r.submitAndWait, openSQE, linuxerr.EACCES); err != nil {
					return err
				}
				if err := expectOpenTerminalErr("user with unprivileged personality", r.submitAndWait, asPersonality(openSQE, userID), linuxerr.EACCES); err != nil {
					return err
				}
				if err := expectOpenTerminalWithCreds(task, "user with owner personality", r.submitAndWait, asPersonality(openSQE, rootID), rootCreds); err != nil {
					return err
				}
				return r.arena.err
			})

			// Root submitter: unprivileged personality fails with EACCES; root
			// personality succeeds with root credentials.
			root.run(t, func(task *kernel.Task) error {
				r, err := attachRig(root, task, ringFile, ring.params)
				if err != nil {
					return err
				}
				openSQE := wrap(openatSQE(r.arena.str(testReplicaPath), linux.O_RDWR))
				if err := expectOpenTerminalErr("root with unprivileged personality", r.submitAndWait, asPersonality(openSQE, userID), linuxerr.EACCES); err != nil {
					return err
				}
				if err := expectOpenTerminalWithCreds(task, "root with owner personality", r.submitAndWait, asPersonality(openSQE, rootID), rootCreds); err != nil {
					return err
				}
				return r.arena.err
			})
		})
	}

	t.Run("sqpoll-user-creator", func(t *testing.T) {
		root := bootIOUringTestTask(t, "iouring-sqpoll-user-pty-personality")
		master, rootCreds := setupRootOwnedReplica(t, root)
		defer master.DecRef(root.k.SupervisorContext())

		user := spawnUser(t, root)
		var ring *taskRingHelper
		user.run(t, func(task *kernel.Task) (err error) {
			ring, err = newTaskSQPollRing(task, user.scratch, 16, 1)
			return err
		})
		ringFile := shareRing(t, user, ring)
		defer ringFile.DecRef(root.k.SupervisorContext())

		rootID := registerPersonality(t, root, ringFile)
		userID := registerPersonality(t, user, ringFile)
		if rootID == userID {
			t.Fatalf("both personalities have ID %d", rootID)
		}

		user.run(t, func(task *kernel.Task) error {
			if task.Credentials() == rootCreds {
				return errors.New("unprivileged task unexpectedly has root credentials")
			}
			arena := newUserArena(task, user.scratch)
			submit := func(sqe rawIOUringSQE) (linux.IOUringCqe, error) { return submitSQPollOne(ring, sqe) }
			openSQE := openatSQE(arena.str(testReplicaPath), linux.O_RDWR)
			if err := expectOpenTerminalErr("SQPOLL user without personality", submit, openSQE, linuxerr.EACCES); err != nil {
				return err
			}
			if err := expectOpenTerminalErr("SQPOLL user with unprivileged personality", submit, asPersonality(openSQE, userID), linuxerr.EACCES); err != nil {
				return err
			}
			if err := expectOpenTerminalWithCreds(task, "SQPOLL user with owner personality", submit, asPersonality(openSQE, rootID), rootCreds); err != nil {
				return err
			}
			return arena.err
		})
	})

	t.Run("sqpoll-root-creator", func(t *testing.T) {
		root := bootIOUringTestTask(t, "iouring-sqpoll-root-pty-personality")
		master, rootCreds := setupRootOwnedReplica(t, root)
		defer master.DecRef(root.k.SupervisorContext())

		user := spawnUser(t, root)
		var ring *taskRingHelper
		root.run(t, func(task *kernel.Task) (err error) {
			ring, err = newTaskSQPollRing(task, root.scratch, 16, 1)
			return err
		})
		ringFile := shareRing(t, root, ring)
		defer ringFile.DecRef(root.k.SupervisorContext())

		rootID := registerPersonality(t, root, ringFile)
		userID := registerPersonality(t, user, ringFile)
		if rootID == userID {
			t.Fatalf("both personalities have ID %d", rootID)
		}

		root.run(t, func(task *kernel.Task) error {
			arena := newUserArena(task, root.scratch)
			submit := func(sqe rawIOUringSQE) (linux.IOUringCqe, error) { return submitSQPollOne(ring, sqe) }
			openSQE := openatSQE(arena.str(testReplicaPath), linux.O_RDWR)
			if err := expectOpenTerminalErr("SQPOLL root with unprivileged personality", submit, asPersonality(openSQE, userID), linuxerr.EACCES); err != nil {
				return err
			}
			if err := expectOpenTerminalWithCreds(task, "SQPOLL root with owner personality", submit, asPersonality(openSQE, rootID), rootCreds); err != nil {
				return err
			}
			return arena.err
		})
	})
}

// mountTestDevTTY registers the /dev/tty device and creates its node on tmpfs.
func mountTestDevTTY(task *kernel.Task) error {
	vfsObj := task.Kernel().VFS()
	if err := ttydev.Register(vfsObj); err != nil {
		return fmt.Errorf("register ttydev: %w", err)
	}
	if err := makeTaskDir(task, "/dev", 0o755); err != nil {
		return err
	}
	root := task.FSContext().RootDirectory()
	defer root.DecRef(task)
	pop := &vfs.PathOperation{Root: root, Start: root, Path: fspath.Parse("/dev/tty")}
	if err := vfsObj.MknodAt(task, task.Credentials(), pop, &vfs.MknodOptions{
		Mode:     linux.ModeCharacterDevice | 0o666,
		DevMajor: linux.TTYAUX_MAJOR,
		DevMinor: 0,
	}); err != nil {
		return fmt.Errorf("mknod /dev/tty: %w", err)
	}
	return nil
}

// TestIOUringOpenTerminalDevTTY verifies that OPENAT of /dev/tty fails with
// ENXIO even when the submitting task has a controlling terminal and open(2) of
// /dev/tty succeeds (docs/components/io-uring.md, Section 11.7).
func TestIOUringOpenTerminalDevTTY(t *testing.T) {
	for _, tc := range []struct {
		name   string
		submit ptySubmitter
	}{
		{name: "worker", submit: submitPTYWorker},
		{name: "async", submit: submitPTYAsync},
		{name: "sqpoll", submit: submitPTYSQPoll},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := bootIOUringTestTask(t, "iouring-open-dev-tty")
			h.run(t, func(task *kernel.Task) error {
				if err := mountTestDevpts(task); err != nil {
					return err
				}
				if err := mountTestDevTTY(task); err != nil {
					return err
				}
				master, err := openTaskTTY(task, "/pts/ptmx", linux.O_RDWR|linux.O_NOCTTY)
				if err != nil {
					return fmt.Errorf("open ptmx: %w", err)
				}
				defer master.DecRef(task)
				replica, err := openTaskTTY(task, testReplicaPath, linux.O_RDWR)
				if err != nil {
					return fmt.Errorf("open replica: %w", err)
				}
				defer replica.DecRef(task)
				if task.ThreadGroup().TTY() == nil {
					return errors.New("open(2) of replica did not set the controlling terminal")
				}
				ctty, err := openTaskTTY(task, "/dev/tty", linux.O_RDWR)
				if err != nil {
					return fmt.Errorf("open(2) /dev/tty with controlling terminal: %w", err)
				}
				ctty.DecRef(task)

				submit, err := tc.submit(task, h.scratch)
				if err != nil {
					return err
				}
				arena := newUserArena(task, h.scratch)
				pathAddr := arena.str("/dev/tty")
				if err := expectOpenTerminalErr("OPENAT /dev/tty", submit, openatSQE(pathAddr, linux.O_RDWR), linuxerr.ENXIO); err != nil {
					return err
				}
				if err := expectOpenTerminalErr("OPENAT /dev/tty O_NOCTTY", submit, openatSQE(pathAddr, linux.O_RDWR|linux.O_NOCTTY), linuxerr.ENXIO); err != nil {
					return err
				}
				return arena.err
			})
		})
	}
}
