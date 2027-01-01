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

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/fspath"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/sentry/kernel/auth"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
)

// openSite is a way to run a path opcode away from the task goroutine.
type openSite struct {
	name string
	ring *taskRingHelper
	mod  func(rawIOUringSQE) rawIOUringSQE
}

// offTaskSites returns a worker of a default ring, a worker that IOSQE_ASYNC
// selects, and an SQPOLL ring of task.
func offTaskSites(task *kernel.Task, scratch hostarch.Addr) ([]openSite, error) {
	ring, err := newTaskRingHelper(task, scratch, 16, 0)
	if err != nil {
		return nil, err
	}
	poller, err := newTaskSQPollRing(task, scratch+hostarch.Addr(hostarch.PageSize), 16, 1)
	if err != nil {
		return nil, err
	}
	same := func(sqe rawIOUringSQE) rawIOUringSQE { return sqe }
	return []openSite{{"worker", ring, same}, {"IOSQE_ASYNC", ring, withAsync}, {"SQPOLL", poller, same}}, nil
}

// expectOpenData opens path with OPENAT and OPENAT2 at every site, and reads
// want from each descriptor.
func expectOpenData(task *kernel.Task, scratch hostarch.Addr, sites []openSite, path, want string) error {
	arena := newUserArena(task, scratch)
	name, how := arena.str(path), arena.openHow(linux.OpenHow{Flags: linux.O_RDONLY})
	if arena.err != nil {
		return arena.err
	}
	for _, site := range sites {
		for _, op := range []struct {
			name string
			sqe  rawIOUringSQE
		}{
			{"OPENAT", openatSQE(name, linux.O_RDONLY)},
			{"OPENAT2", openat2SQE(linux.AT_FDCWD, name, how)},
		} {
			step := fmt.Sprintf("%s %s of %s", site.name, op.name, path)
			fd, err := site.ring.expectFD(step, site.mod(op.sqe))
			if err != nil {
				return err
			}
			if err := expectFDData(task, step, fd, want); err != nil {
				return err
			}
		}
	}
	return nil
}

// makeTaskSymlink creates a symlink at path to target.
func makeTaskSymlink(task *kernel.Task, target, path string) error {
	pop, release := taskPathOp(task, path)
	defer release()
	return task.Kernel().VFS().SymlinkAt(task, task.Credentials(), pop, target)
}

// taskPathOp returns an operation on path in the root of task.
func taskPathOp(task *kernel.Task, path string) (*vfs.PathOperation, func()) {
	root := task.FSContext().RootDirectory()
	return &vfs.PathOperation{Root: root, Start: root, Path: fspath.Parse(path)}, func() { root.DecRef(task) }
}

// TestIOUringPathProcSelfNamesSubmitter verifies that a worker and the SQPOLL
// thread resolve /proc/self, /proc/thread-self, and the /dev/fd links as the
// submitter does, also for a thread that does not lead its group.
func TestIOUringPathProcSelfNamesSubmitter(t *testing.T) {
	h := bootIOUringTestTask(t, "iouring-proc-self")
	other := spawnPeerTaskWithCreds(t, h, auth.NewRootCredentials(h.k.RootUserNamespace()))
	other.run(t, func(task *kernel.Task) error {
		task.SetName("other")
		return nil
	})
	h.run(t, func(task *kernel.Task) error {
		if err := mountTestProc(task); err != nil {
			return err
		}
		task.SetName("leader")
		if err := makeTaskDir(task, "/dev", 0o755); err != nil {
			return err
		}
		for _, link := range [][2]string{{"/proc/self/fd", "/dev/fd"}, {"/proc/self/fd/0", "/dev/stdin"}} {
			if err := makeTaskSymlink(task, link[0], link[1]); err != nil {
				return err
			}
		}
		// The first descriptor of the process is 0.
		fd, err := createTaskRegularFD(task, "/data", []byte("payload"))
		if err != nil {
			return err
		}
		if fd != 0 {
			return fmt.Errorf("first descriptor = %d, want 0", fd)
		}
		sites, err := offTaskSites(task, h.scratch)
		if err != nil {
			return err
		}
		for _, f := range [][2]string{
			{"/proc/self/comm", "leader\n"},
			{"/proc/thread-self/comm", "leader\n"},
			{"/proc/self/fd/0", "payload"},
			{"/dev/fd/0", "payload"},
			{"/dev/stdin", "payload"},
		} {
			if err := expectOpenData(task, h.scratch, sites, f[0], f[1]); err != nil {
				return err
			}
		}
		return nil
	})
	runExitingSibling(t, h, func(task *kernel.Task) error {
		task.SetName("sibling")
		sites, err := offTaskSites(task, h.scratch)
		if err != nil {
			return err
		}
		if err := expectOpenData(task, h.scratch, sites, "/proc/self/comm", "leader\n"); err != nil {
			return err
		}
		if err := expectOpenData(task, h.scratch, sites, "/proc/thread-self/comm", "sibling\n"); err != nil {
			return err
		}
		return renameLeaderOnWorker(task, h.scratch, sites[1])
	})
}

// renameLeaderOnWorker writes the name of the group leader from a worker of
// another thread of the group. Only a thread of the group may write the name.
func renameLeaderOnWorker(task *kernel.Task, scratch hostarch.Addr, site openSite) error {
	arena := newUserArena(task, scratch)
	comm, name := arena.str("/proc/self/comm"), arena.str("renamed")
	if arena.err != nil {
		return arena.err
	}
	fd, err := site.ring.expectFD("OPENAT of comm for writing", openatSQE(comm, linux.O_WRONLY))
	if err != nil {
		return err
	}
	write := rawIOUringSQE{opcode: linux.IORING_OP_WRITE, fd: fd, addr: name, length: uint32(len("renamed"))}
	if err := site.ring.expect("WRITE of comm", site.mod(write), int32(len("renamed"))); err != nil {
		return err
	}
	if got := task.ThreadGroup().Leader().Name(); got != "renamed" {
		return fmt.Errorf("name of the leader = %q, want %q", got, "renamed")
	}
	return nil
}

// TestIOUringPathProcSelfAllOpcodes verifies every other path opcode with a path
// through /proc/self/cwd.
func TestIOUringPathProcSelfAllOpcodes(t *testing.T) {
	h := bootIOUringTestTask(t, "iouring-proc-self-ops")
	h.run(t, func(task *kernel.Task) error {
		if err := mountTestProc(task); err != nil {
			return err
		}
		if _, err := createTaskRegularFD(task, "/file", []byte("payload")); err != nil {
			return err
		}
		ring, err := newTaskRingHelper(task, h.scratch, 16, 0)
		if err != nil {
			return err
		}
		const cwd = linux.AT_FDCWD
		var (
			arena = newUserArena(task, h.scratch)
			file  = arena.str("/proc/self/cwd/file")
			dir   = arena.str("/proc/self/cwd/dir")
			hard  = arena.str("/proc/self/cwd/hard")
			sym   = arena.str("/proc/thread-self/cwd/sym")
			moved = arena.str("/proc/thread-self/cwd/moved")
			buf   = arena.reserve(linux.SizeOfStatx)
			attr  = xattrArgs{name: arena.str("user.a"), val: arena.str("val"), n: 3}
		)
		if arena.err != nil {
			return arena.err
		}
		cwdFD := int32(cwd)
		unlink := func(path uint64, flags uint32) rawIOUringSQE {
			return rawIOUringSQE{opcode: linux.IORING_OP_UNLINKAT, fd: cwd, addr: path, opFlags: flags}
		}
		return ring.expectSteps([]ringStep{
			{"STATX", statxSQE(cwd, file, buf, 0), 0},
			{"MKDIRAT", mkdiratSQE(dir), 0},
			{"SYMLINKAT", rawIOUringSQE{opcode: linux.IORING_OP_SYMLINKAT, fd: cwd, addr: file, off: sym}, 0},
			{"LINKAT", linkatSQE(cwd, file, hard, 0), 0},
			{"RENAMEAT", rawIOUringSQE{opcode: linux.IORING_OP_RENAMEAT, fd: cwd, addr: hard, length: uint32(cwdFD), off: moved}, 0},
			{"UNLINKAT of a file", unlink(moved, 0), 0},
			{"UNLINKAT of a symlink", unlink(sym, 0), 0},
			{"UNLINKAT of a directory", unlink(dir, linux.AT_REMOVEDIR), 0},
			{"SETXATTR", setxattrSQE(file, attr), 0},
			{"GETXATTR", getxattrSQE(file, attr), 3},
		})
	})
}

// TestIOUringPathProcSelfPersonality verifies that a personality selects the
// credentials of the walk, and that /proc/self still names the submitter. As on
// Linux, the thread group may search its own fd directory with any credentials.
func TestIOUringPathProcSelfPersonality(t *testing.T) {
	h := bootIOUringTestTask(t, "iouring-proc-self-pers")
	user := spawnUser(t, h)
	var (
		ring             *taskRingHelper
		openFD, secretFD int32
	)
	h.run(t, func(task *kernel.Task) error {
		if err := mountTestProc(task); err != nil {
			return err
		}
		var err error
		if secretFD, err = createTaskRegularFD(task, "/secret", []byte("secret")); err != nil {
			return err
		}
		if openFD, err = openTmpfsFileFD(task, "/open", linux.O_CREAT|linux.O_RDWR); err != nil {
			return err
		}
		ring, err = newTaskRingHelper(task, h.scratch, 16, 0)
		return err
	})
	ringFile := shareRing(t, h, ring)
	defer ringFile.DecRef(h.k.SupervisorContext())
	personality := registerPersonality(t, user, ringFile)
	h.run(t, func(task *kernel.Task) error {
		arena := newUserArena(task, h.scratch)
		readable := openatSQE(arena.str(fmt.Sprintf("/proc/self/fd/%d", openFD)), linux.O_RDONLY)
		secret := openatSQE(arena.str(fmt.Sprintf("/proc/self/fd/%d", secretFD)), linux.O_RDONLY)
		if arena.err != nil {
			return arena.err
		}
		if _, err := ring.expectFD("root OPENAT of the secret file", secret); err != nil {
			return err
		}
		comm := openatSQE(arena.str("/proc/self/comm"), linux.O_WRONLY)
		if arena.err != nil {
			return arena.err
		}
		readable.personality, secret.personality, comm.personality = personality, personality, personality
		// Root owns the file with mode 0644, so only the thread group allows this.
		if _, err := ring.expectFD("user OPENAT of comm for writing", comm); err != nil {
			return err
		}
		if _, err := ring.expectFD("user OPENAT of the readable file", readable); err != nil {
			return err
		}
		return ring.expect("user OPENAT of the secret file", secret, errRes(linuxerr.EACCES))
	})
}

// TestIOUringPathProcSelfPIDNamespace verifies that /proc/self has the ID of the
// submitter in the PID namespace of the proc mount.
func TestIOUringPathProcSelfPIDNamespace(t *testing.T) {
	h := bootIOUringTestTask(t, "iouring-proc-self-pidns")
	creds := auth.NewRootCredentials(h.k.RootUserNamespace())
	sctx := h.k.SupervisorContext()
	pidns := h.k.RootPIDNamespace().NewChild(sctx, h.k, creds.UserNamespace)
	defer pidns.DecRef(sctx)
	h.run(t, func(task *kernel.Task) error {
		task.SetName("root-init")
		return mountTestProc(task)
	})
	child := spawnPeerTaskInPIDNS(t, h, creds, pidns)
	child.run(t, func(task *kernel.Task) error {
		task.SetName("child-init")
		if err := mountTestProcAt(task, "/child-proc"); err != nil {
			return err
		}
		sites, err := offTaskSites(task, child.scratch)
		if err != nil {
			return err
		}
		for _, path := range []string{"/proc/self/comm", "/child-proc/self/comm", "/child-proc/1/comm", "/child-proc/thread-self/comm"} {
			if err := expectOpenData(task, child.scratch, sites, path, "child-init\n"); err != nil {
				return err
			}
		}
		return nil
	})
	// The child namespace does not contain the first process.
	h.run(t, func(task *kernel.Task) error {
		ring, err := newTaskRingHelper(task, h.scratch, 16, 0)
		if err != nil {
			return err
		}
		arena := newUserArena(task, h.scratch)
		self, threadSelf := arena.str("/child-proc/self/comm"), arena.str("/child-proc/thread-self/comm")
		if arena.err != nil {
			return arena.err
		}
		return ring.expectSteps([]ringStep{
			{"OPENAT of self in a foreign proc", openatSQE(self, linux.O_RDONLY), errRes(linuxerr.ENOENT)},
			{"OPENAT of thread-self in a foreign proc", openatSQE(threadSelf, linux.O_RDONLY), errRes(linuxerr.ENOENT)},
		})
	})
}

// TestIOUringPathProcSelfAfterCreatorExit verifies an SQPOLL ring whose creator
// thread has exited while its process lives. /proc/thread-self then names the
// leader of the thread group.
func TestIOUringPathProcSelfAfterCreatorExit(t *testing.T) {
	h := bootIOUringTestTask(t, "iouring-proc-self-exit")
	h.run(t, func(task *kernel.Task) error {
		task.SetName("leader")
		return mountTestProc(task)
	})
	var poller *taskRingHelper
	runExitingSibling(t, h, func(task *kernel.Task) error {
		task.SetName("sibling")
		var err error
		poller, err = newTaskSQPollRing(task, h.scratch, 16, 50)
		return err
	})
	h.run(t, func(task *kernel.Task) error {
		poller.task = task
		sites := []openSite{{"SQPOLL", poller, func(sqe rawIOUringSQE) rawIOUringSQE { return sqe }}}
		for _, path := range []string{"/proc/self/comm", "/proc/thread-self/comm"} {
			if err := expectOpenData(task, h.scratch, sites, path, "leader\n"); err != nil {
				return err
			}
		}
		return nil
	})
}

// endingAccess is a context whose access to a process ends at the first access
// check. The check still passes, and change then runs, as if the process called
// execve and its new image changed its state.
type endingAccess struct {
	*kernel.Task
	change func()
	ended  bool
}

// Value implements context.Context.Value.
func (c *endingAccess) Value(key any) any {
	if key != kernel.CtxCanTrace {
		return c.Task.Value(key)
	}
	return func(*kernel.Task, bool) bool {
		if c.ended {
			return false
		}
		c.ended = true
		c.change()
		return true
	}
}

// TestProcLinksNeverShowStateAfterAccessEnds verifies that a magic link of
// /proc/[pid] never leads to state that the process sets after the access check.
func TestProcLinksNeverShowStateAfterAccessEnds(t *testing.T) {
	h := bootIOUringTestTask(t, "proc-links-access")
	h.run(t, func(task *kernel.Task) error {
		if err := mountTestProc(task); err != nil {
			return err
		}
		for _, dir := range []string{"/old", "/new"} {
			if err := makeTaskDir(task, dir, 0o755); err != nil {
				return err
			}
		}
		var errs []error
		for _, link := range []struct {
			path string
			set  func(vfs.VirtualDentry)
		}{
			{"/proc/self/cwd", func(vd vfs.VirtualDentry) { task.FSContext().SetWorkingDirectory(task, vd) }},
			{"/proc/self/root", func(vd vfs.VirtualDentry) { task.FSContext().SetRootDirectory(task, vd) }},
		} {
			errs = append(errs, expectNoStateAfterAccess(task, link.path, link.set))
		}
		errs = append(errs, expectNoFDAfterAccess(task))
		return errors.Join(errs...)
	})
}

// endingIdentity is a context without a task whose credentials have a Landlock
// domain. Its identity ends after the first check, as if the process called
// execve while a worker reads state of the process.
type endingIdentity struct {
	*kernel.Task
	id     kernel.ThreadIdentity
	creds  *auth.Credentials
	checks int
}

// Value implements context.Context.Value.
func (c *endingIdentity) Value(key any) any {
	switch key {
	case kernel.CtxTask:
		return nil
	case auth.CtxCredentials:
		return c.creds
	case kernel.CtxThreadIdentity:
		c.checks++
		if c.checks > 1 {
			return kernel.ThreadIdentity{}
		}
		return c.id
	default:
		return c.Task.Value(key)
	}
}

// TestProcNamespaceLinkChecksAccessAfterRead verifies that a namespace link of
// /proc/[pid] refuses a caller whose access ends while procfs reads the link.
func TestProcNamespaceLinkChecksAccessAfterRead(t *testing.T) {
	h := bootIOUringTestTask(t, "proc-ns-link-access")
	h.run(t, mountTestProc)
	rules := h.k.VFS().NewLandlockRuleset(linux.LANDLOCK_ACCESS_FS_MAKE_SOCK)
	defer rules.Release(h.k.SupervisorContext())
	domain, err := vfs.StackLandlockDomain(nil, rules)
	if err != nil {
		t.Fatalf("StackLandlockDomain: %v", err)
	}
	defer domain.DecRef(h.k.SupervisorContext())
	h.run(t, func(task *kernel.Task) error {
		pop, put := taskPathOp(task, fmt.Sprintf("/proc/%d/ns/uts", task.ThreadGroup().ID()))
		defer put()
		creds := task.Credentials().Fork()
		creds.LandlockDomain = domain
		newCtx := func() *endingIdentity {
			return &endingIdentity{Task: task, id: task.ThreadIdentity(), creds: creds}
		}
		v := task.Kernel().VFS()
		ctx := newCtx()
		_, readErr := v.ReadlinkAt(ctx, creds, pop)
		// The first check passes, and the second one follows the read.
		if ctx.checks != 2 {
			return fmt.Errorf("readlink: %d access checks, want 2", ctx.checks)
		}
		ctx = newCtx()
		pop.FollowFinalSymlink = true
		vd, followErr := v.GetDentryAt(ctx, creds, pop, &vfs.GetDentryOptions{})
		if followErr == nil {
			vd.DecRef(task)
		}
		if ctx.checks != 2 {
			return fmt.Errorf("walk through the link: %d access checks, want 2", ctx.checks)
		}
		return errors.Join(
			expectErr("readlink", readErr, linuxerr.EACCES),
			expectErr("walk through the link", followErr, linuxerr.EACCES),
		)
	})
}

// taskDentry returns the dentry at path. The caller owns a reference.
func taskDentry(task *kernel.Task, path string) (vfs.VirtualDentry, error) {
	pop, put := taskPathOp(task, path)
	defer put()
	return task.Kernel().VFS().GetDentryAt(task, task.Credentials(), pop, &vfs.GetDentryOptions{})
}

// expectNoStateAfterAccess follows link while set changes its target from /old
// to /new after the access check. The link must not lead to /new.
func expectNoStateAfterAccess(task *kernel.Task, link string, set func(vfs.VirtualDentry)) error {
	// Resolve every path before set can change the root of the task.
	pop, put := taskPathOp(task, link)
	defer put()
	pop.FollowFinalSymlink = true
	initial, err := taskDentry(task, "/")
	if err != nil {
		return err
	}
	defer initial.DecRef(task)
	oldVD, err := taskDentry(task, "/old")
	if err != nil {
		return err
	}
	defer oldVD.DecRef(task)
	newVD, err := taskDentry(task, "/new")
	if err != nil {
		return err
	}
	defer newVD.DecRef(task)
	defer set(initial)

	set(oldVD)
	ctx := &endingAccess{Task: task, change: func() { set(newVD) }}
	got, err := task.Kernel().VFS().GetDentryAt(ctx, task.Credentials(), pop, &vfs.GetDentryOptions{})
	if err == nil {
		defer got.DecRef(task)
	}
	switch {
	case !ctx.ended:
		return fmt.Errorf("%s: no access check ran", link)
	case err == nil && got != oldVD:
		return fmt.Errorf("%s leads to state that the process set after the access check", link)
	case err != nil && !linuxerr.Equals(linuxerr.EACCES, err):
		return fmt.Errorf("%s: err = %w, want EACCES", link, err)
	}
	return nil
}

// expectNoFDAfterAccess is expectNoStateAfterAccess for a descriptor.
func expectNoFDAfterAccess(task *kernel.Task) error {
	fd, err := createTaskRegularFD(task, "/old-file", nil)
	if err != nil {
		return err
	}
	return expectNoStateAfterAccess(task, fmt.Sprintf("/proc/self/fd/%d", fd), func(vd vfs.VirtualDentry) {
		pop := &vfs.PathOperation{Root: vd, Start: vd}
		f, err := task.Kernel().VFS().OpenAt(task, task.Credentials(), pop, &vfs.OpenOptions{Flags: linux.O_RDONLY | linux.O_DIRECTORY})
		if err != nil {
			panic(fmt.Sprintf("open directory: %v", err))
		}
		defer f.DecRef(task)
		replaced, err := task.FDTable().NewFDAt(task, fd, f, kernel.FDFlags{})
		if err != nil {
			panic(fmt.Sprintf("replace descriptor %d: %v", fd, err))
		}
		if replaced != nil {
			replaced.DecRef(task)
		}
	})
}
