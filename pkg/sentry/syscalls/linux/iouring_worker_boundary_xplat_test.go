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
	"io"
	"strings"
	"testing"
	"time"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/fspath"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/sentry/fsimpl/cgroup2fs"
	"z.gfire.dev/gvx/pkg/sentry/fsimpl/cgroupfs"
	"z.gfire.dev/gvx/pkg/sentry/fsimpl/sys"
	"z.gfire.dev/gvx/pkg/sentry/inet"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/sentry/kernel/auth"
	"z.gfire.dev/gvx/pkg/sentry/socket/netstack"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
	"z.gfire.dev/gvx/pkg/tcpip/link/loopback"
	"z.gfire.dev/gvx/pkg/tcpip/stack"
	"z.gfire.dev/gvx/pkg/usermem"
)

// The tests in this file compare a request that runs off the task with the
// system call of the same task. The system call is the control.

// boundaryRing runs requests of one task off that task: on a worker, or on the
// SQPOLL poller and the workers behind it.
type boundaryRing struct {
	*taskRingHelper
	name   string
	sqpoll bool
}

// newBoundaryRings returns a ring of each kind. It uses two pages of scratch.
func newBoundaryRings(task *kernel.Task, scratch hostarch.Addr) ([]boundaryRing, error) {
	worker, err := newTaskRingHelper(task, scratch, 16, 0)
	if err != nil {
		return nil, err
	}
	poller, err := newTaskSQPollRing(task, scratch+hostarch.Addr(hostarch.PageSize), 16, 1)
	if err != nil {
		return nil, err
	}
	return []boundaryRing{
		{taskRingHelper: worker, name: "worker"},
		{taskRingHelper: poller, name: "SQPOLL", sqpoll: true},
	}, nil
}

// do runs sqe with IOSQE_ASYNC and returns its result.
func (r boundaryRing) do(sqe rawIOUringSQE) (int32, error) {
	return r.issue(withAsync(sqe))
}

// issue runs sqe and returns its result. The poller of an SQPOLL ring itself
// makes the first attempt at a request for a file with readiness events.
func (r boundaryRing) issue(sqe rawIOUringSQE) (int32, error) {
	if !r.sqpoll {
		cqe, err := r.submitAndWait(sqe)
		return cqe.Res, err
	}
	if err := putUserSQERaw(r.task, r.sqesAddr, r.sqTail&(r.params.SqEntries-1), sqe); err != nil {
		return 0, err
	}
	r.sqTail++
	if err := putUserU32(r.task, r.ringsAddr+hostarch.Addr(r.params.SqOff.Tail), r.sqTail); err != nil {
		return 0, err
	}
	if _, err := ioUringEnterBounded(r.task, r.ringFD, 0, 1, linux.IORING_ENTER_SQ_WAKEUP); err != nil {
		return 0, err
	}
	cqe, err := r.waitOne()
	return cqe.Res, err
}

// open opens path on r.
func (r boundaryRing) open(a *userArena, path string, flags uint32) (int32, error) {
	res, err := r.do(openatSQE(a.str(path), flags))
	if err == nil && res < 0 {
		err = fmt.Errorf("%s OPENAT %s = %d", r.name, path, res)
	}
	return res, err
}

// mountTaskFS mounts filesystem type fs at the new directory dir.
func mountTaskFS(task *kernel.Task, fs, dir, data string) error {
	if err := makeTaskDir(task, dir, 0o755); err != nil {
		return err
	}
	root := task.FSContext().RootDirectory()
	defer root.DecRef(task)
	pop := &vfs.PathOperation{Root: root, Start: root, Path: fspath.Parse(dir)}
	if _, err := task.Kernel().VFS().MountAt(task, task.Credentials(), fs, pop, fs, &vfs.MountOptions{
		GetFilesystemOptions: vfs.GetFilesystemOptions{Data: data},
	}); err != nil {
		return fmt.Errorf("mount %s at %s: %w", fs, dir, err)
	}
	return nil
}

// openWriteTask opens path and writes data to it with system calls of task.
func openWriteTask(task *kernel.Task, path, data string) error {
	fd, err := openTmpfsFileFD(task, path, linux.O_WRONLY)
	if err != nil {
		return fmt.Errorf("open %s: %w", path, err)
	}
	return writeTaskFD(task, fd, data)
}

// expectErr reports an error other than want.
func expectErr(step string, err, want error) error {
	if !errors.Is(err, want) {
		return errors.Join(errors.New(step+": unexpected result, want "+fmt.Sprint(want)), err)
	}
	return nil
}

// newCgroupBoundary boots a kernel with a cgroup2 mount at /cg that has
// nsdelegate, and returns a process in child PID and cgroup namespaces. The
// root of its cgroup namespace is /cg/box, whose pids.max is 10. /cg/out is
// outside that namespace, and /cg/box/in is inside.
func newCgroupBoundary(t *testing.T, name string) (h, peer *ioUringTaskHarness) {
	t.Helper()
	h = bootIOUringTestTask(t, name)
	h.k.VFS().MustRegisterFilesystemType("cgroup2", cgroup2fs.FilesystemType{}, &vfs.RegisterFilesystemTypeOptions{AllowUserMount: true})
	h.run(t, func(task *kernel.Task) error {
		if err := mountTestProc(task); err != nil {
			return err
		}
		return mountTaskFS(task, "cgroup2", "/cg", "nsdelegate")
	})
	creds := auth.NewRootCredentials(h.k.RootUserNamespace())
	pidns := h.k.RootPIDNamespace().NewChild(h.k.SupervisorContext(), h.k, creds.UserNamespace)
	defer pidns.DecRef(h.k.SupervisorContext())
	peer = spawnPeerTaskInPIDNS(t, h, creds, pidns)
	h.run(t, func(task *kernel.Task) error {
		if err := openWriteTask(task, "/cg/cgroup.subtree_control", "+pids"); err != nil {
			return err
		}
		for _, dir := range []string{"/cg/box", "/cg/out", "/cg/box/in"} {
			if err := makeTaskDir(task, dir, 0o755); err != nil {
				return err
			}
		}
		if err := openWriteTask(task, "/cg/box/pids.max", "10"); err != nil {
			return err
		}
		pid := h.k.RootPIDNamespace().IDOfThreadGroup(peer.task.ThreadGroup())
		return openWriteTask(task, "/cg/box/cgroup.procs", fmt.Sprint(pid))
	})
	peer.run(t, func(task *kernel.Task) error { return task.Unshare(linux.CLONE_NEWCGROUP) })
	return h, peer
}

// expectCgroup reports a cgroup of task other than want.
func expectCgroup(task *kernel.Task, step, want string) error {
	if got := task.Cgroup2().Path(); got != want {
		return fmt.Errorf("%s: cgroup = %s, want %s", step, got, want)
	}
	return nil
}

// TestIOUringCgroupOpenDelegation verifies that a cgroup2 file that a ring
// opens keeps the delegation boundary of its opener.
func TestIOUringCgroupOpenDelegation(t *testing.T) {
	_, peer := newCgroupBoundary(t, "iouring-cgroup-open")
	peer.run(t, func(task *kernel.Task) error {
		rings, err := newBoundaryRings(task, peer.scratch)
		if err != nil {
			return err
		}
		if err := errors.Join(
			expectErr("write(2) pids.max", openWriteTask(task, "/cg/box/pids.max", "max"), linuxerr.EPERM),
			expectErr("write(2) cgroup.procs outside", openWriteTask(task, "/cg/out/cgroup.procs", "0"), linuxerr.ENOENT),
		); err != nil {
			return err
		}
		for _, r := range rings {
			a := newUserArena(task, peer.scratch)
			limit, err := r.open(a, "/cg/box/pids.max", linux.O_RDWR)
			if err != nil {
				return err
			}
			outside, err := r.open(a, "/cg/out/cgroup.procs", linux.O_WRONLY)
			if err != nil {
				return err
			}
			inside, err := r.open(a, "/cg/box/in/cgroup.procs", linux.O_WRONLY)
			if err != nil {
				return err
			}
			if err := errors.Join(
				a.err,
				expectErr(r.name+" pids.max", writeTaskFD(task, limit, "max"), linuxerr.EPERM),
				expectFDData(task, r.name+" pids.max", limit, "10\n"),
				expectErr(r.name+" cgroup.procs outside", writeTaskFD(task, outside, "0"), linuxerr.ENOENT),
				expectCgroup(task, r.name+" cgroup.procs outside", "/box"),
				writeTaskFD(task, inside, "0"),
				expectCgroup(task, r.name+" cgroup.procs inside", "/box/in"),
				openWriteTask(task, "/cg/box/cgroup.procs", "0"),
			); err != nil {
				return err
			}
		}
		return nil
	})
}

// readTaskPath opens and reads path with system calls of task.
func readTaskPath(task *kernel.Task, path string) (string, error) {
	fd, err := openTmpfsFileFD(task, path, linux.O_RDONLY)
	if err != nil {
		return "", fmt.Errorf("open %s: %w", path, err)
	}
	f := task.GetFile(fd)
	defer f.DecRef(task)
	data := make([]byte, 256)
	n, err := f.Read(task, usermem.BytesIOSequence(data), vfs.ReadOptions{})
	if err != nil && !errors.Is(err, io.EOF) {
		return "", fmt.Errorf("read %s: %w", path, err)
	}
	return string(data[:n]), nil
}

// readString runs a READ of fd on r and returns the data.
func (r boundaryRing) readString(a *userArena, fd int32) (string, error) {
	const size = 256
	buf := a.reserve(size)
	res, err := r.do(rawIOUringSQE{opcode: linux.IORING_OP_READ, fd: fd, addr: buf, length: size})
	if err != nil {
		return "", err
	}
	if res < 0 {
		return "", fmt.Errorf("%s READ = %d", r.name, res)
	}
	data := make([]byte, res)
	_, err = r.task.CopyInBytes(hostarch.Addr(buf), data)
	return string(data), errors.Join(a.err, err)
}

// expectSameRead opens path with a system call, and reports a READ on r whose
// data differs from read(2) or from want.
func (r boundaryRing) expectSameRead(a *userArena, path, want string) error {
	control, err := readTaskPath(r.task, path)
	if err != nil {
		return err
	}
	if control != want {
		return fmt.Errorf("read(2) %s = %q, want %q", path, control, want)
	}
	fd, err := openTmpfsFileFD(r.task, path, linux.O_RDONLY)
	if err != nil {
		return fmt.Errorf("open %s: %w", path, err)
	}
	got, err := r.readString(a, fd)
	if err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	if got != want {
		return fmt.Errorf("%s READ %s = %q, want %q", r.name, path, got, want)
	}
	return nil
}

// TestIOUringCgroupProcsRead verifies that a READ of cgroup.procs off the task
// lists only the processes of the PID namespace of the submitter.
func TestIOUringCgroupProcsRead(t *testing.T) {
	_, peer := newCgroupBoundary(t, "iouring-cgroup-procs-read")
	peer.run(t, func(task *kernel.Task) error {
		rings, err := newBoundaryRings(task, peer.scratch)
		if err != nil {
			return err
		}
		for _, r := range rings {
			a := newUserArena(task, peer.scratch)
			if err := errors.Join(
				r.expectSameRead(a, "/cg/cgroup.procs", ""),
				r.expectSameRead(a, "/cg/box/cgroup.procs", "1\n"),
			); err != nil {
				return err
			}
		}
		return nil
	})
}

// TestIOUringCgroupV1Procs verifies that requests off the task read and write
// the membership files of a cgroup v1 hierarchy as the system calls do. Only an
// embedder that registers cgroupfs has such a hierarchy.
func TestIOUringCgroupV1Procs(t *testing.T) {
	h, peer := newCgroupBoundary(t, "iouring-cgroup-v1-procs")
	h.k.VFS().MustRegisterFilesystemType(cgroupfs.Name, cgroupfs.FilesystemType{}, &vfs.RegisterFilesystemTypeOptions{AllowUserMount: true})
	h.run(t, func(task *kernel.Task) error {
		if err := mountTaskFS(task, cgroupfs.Name, "/v1", "none,name=probe"); err != nil {
			return err
		}
		return makeTaskDir(task, "/v1/child", 0o755)
	})
	peer.run(t, func(task *kernel.Task) error {
		rings, err := newBoundaryRings(task, peer.scratch)
		if err != nil {
			return err
		}
		for _, r := range rings {
			for _, tc := range []struct {
				path, id string
				err      error
				members  string
			}{
				{path: "/v1/child/cgroup.procs", id: "0", members: "1\n"},
				{path: "/v1/child/cgroup.procs", id: "1", members: "1\n"},
				{path: "/v1/child/cgroup.procs", id: "77", err: linuxerr.EINVAL},
				{path: "/v1/child/tasks", id: "1", members: "1\n"},
				{path: "/v1/child/tasks", id: "0", err: linuxerr.EINVAL},
			} {
				a := newUserArena(task, peer.scratch)
				step := fmt.Sprintf("%s WRITE %q to %s", r.name, tc.id, tc.path)
				if err := openWriteTask(task, "/v1/cgroup.procs", "0"); err != nil {
					return fmt.Errorf("%s: reset: %w", step, err)
				}
				fd, err := openTmpfsFileFD(task, tc.path, linux.O_WRONLY)
				if err != nil {
					return err
				}
				want := int32(len(tc.id))
				if tc.err != nil {
					want = netErrno(tc.err)
				}
				res, err := r.do(rawIOUringSQE{opcode: linux.IORING_OP_WRITE, fd: fd, addr: a.str(tc.id), length: uint32(len(tc.id))})
				if err := errors.Join(a.err, err); err != nil {
					return fmt.Errorf("%s: %w", step, err)
				}
				if res != want {
					return fmt.Errorf("%s = %d, want %d", step, res, want)
				}
				for _, file := range []string{"/v1/child/cgroup.procs", "/v1/child/tasks"} {
					if err := r.expectSameRead(a, file, tc.members); err != nil {
						return fmt.Errorf("after %s: %w", step, err)
					}
				}
			}
		}
		return nil
	})
}

// TestIOUringCgroupProcsWrite verifies that a WRITE to cgroup.procs off the task
// moves the process that write(2) moves, and obeys the same boundary.
func TestIOUringCgroupProcsWrite(t *testing.T) {
	h, peer := newCgroupBoundary(t, "iouring-cgroup-procs-write")
	peer.run(t, func(task *kernel.Task) error {
		rings, err := newBoundaryRings(task, peer.scratch)
		if err != nil {
			return err
		}
		if err := expectErr("write(2) of an unknown PID", openWriteTask(task, "/cg/box/in/cgroup.procs", "77"), linuxerr.ESRCH); err != nil {
			return err
		}
		inside, err := openTmpfsFileFD(task, "/cg/box/in/cgroup.procs", linux.O_WRONLY)
		if err != nil {
			return err
		}
		outside, err := openTmpfsFileFD(task, "/cg/out/cgroup.procs", linux.O_WRONLY)
		if err != nil {
			return err
		}
		for _, r := range rings {
			a := newUserArena(task, peer.scratch)
			for _, tc := range []struct {
				fd     int32
				pid    string
				err    error
				cgroup string
			}{
				{fd: inside, pid: "0", cgroup: "/box/in"},
				{fd: inside, pid: "1", cgroup: "/box/in"},
				{fd: inside, pid: "77", err: linuxerr.ESRCH, cgroup: "/box"},
				{fd: outside, pid: "0", err: linuxerr.ENOENT, cgroup: "/box"},
				{fd: outside, pid: "1", err: linuxerr.ENOENT, cgroup: "/box"},
			} {
				step := fmt.Sprintf("%s WRITE %q to descriptor %d", r.name, tc.pid, tc.fd)
				want := int32(len(tc.pid))
				if tc.err != nil {
					want = netErrno(tc.err)
				}
				res, err := r.do(rawIOUringSQE{opcode: linux.IORING_OP_WRITE, fd: tc.fd, addr: a.str(tc.pid), length: uint32(len(tc.pid))})
				if err := errors.Join(a.err, err); err != nil {
					return fmt.Errorf("%s: %w", step, err)
				}
				if res != want {
					return fmt.Errorf("%s = %d, want %d", step, res, want)
				}
				if err := errors.Join(
					expectCgroup(task, step, tc.cgroup),
					openWriteTask(task, "/cg/box/cgroup.procs", "0"),
				); err != nil {
					return err
				}
			}
		}
		return nil
	})
	if got := h.task.Cgroup2().Path(); got != "/" {
		t.Errorf("cgroup of the other process = %s, want /", got)
	}
}

// writeCgroupKill writes 1 to /cg/box/in/cgroup.kill with a WRITE on r.
func (r *boundaryRing) writeCgroupKill(task *kernel.Task, a *userArena) error {
	fd, err := openTmpfsFileFD(task, "/cg/box/in/cgroup.kill", linux.O_WRONLY)
	if err != nil {
		return err
	}
	res, err := r.do(rawIOUringSQE{opcode: linux.IORING_OP_WRITE, fd: fd, addr: a.str("1"), length: 1})
	if err := errors.Join(a.err, err); err != nil {
		return err
	}
	if res != 1 {
		return fmt.Errorf("%s WRITE to cgroup.kill = %d, want 1", r.name, res)
	}
	return nil
}

// TestIOUringCgroupKillInit verifies the sender of a WRITE to cgroup.kill off
// the task under SignalUnkillableLinux. The init process of a PID namespace
// survives a write from that namespace, as with write(2), and does not survive
// a write from the parent namespace.
func TestIOUringCgroupKillInit(t *testing.T) {
	h, peer := newCgroupBoundary(t, "iouring-cgroup-kill")
	h.k.SetSignalUnkillablePolicy(kernel.SignalUnkillableLinux)
	survives := func(step string) error {
		if peer.task.FatalSignalPending() {
			return fmt.Errorf("%s killed the init process of its PID namespace", step)
		}
		return nil
	}
	peer.run(t, func(task *kernel.Task) error {
		if err := errors.Join(
			openWriteTask(task, "/cg/box/in/cgroup.procs", "0"),
			openWriteTask(task, "/cg/box/in/cgroup.kill", "1"),
			survives("write(2)"),
		); err != nil {
			return err
		}
		rings, err := newBoundaryRings(task, peer.scratch)
		if err != nil {
			return err
		}
		for _, r := range rings {
			if err := errors.Join(r.writeCgroupKill(task, newUserArena(task, peer.scratch)), survives(r.name)); err != nil {
				return err
			}
		}
		return nil
	})
	if t.Failed() {
		return
	}
	h.run(t, func(task *kernel.Task) error {
		rings, err := newBoundaryRings(task, h.scratch)
		if err != nil {
			return err
		}
		return rings[0].writeCgroupKill(task, newUserArena(task, h.scratch))
	})
	for deadline := time.Now().Add(10 * time.Second); peer.task.ExitState() == kernel.TaskExitNone; time.Sleep(time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("a WRITE from the parent PID namespace did not kill the init process")
		}
	}
}

// TestIOUringCgroupPaths verifies that procfs shows cgroup paths relative to the
// cgroup namespace of the submitter to a READ off the task.
func TestIOUringCgroupPaths(t *testing.T) {
	h, peer := newCgroupBoundary(t, "iouring-cgroup-paths")
	h.run(t, func(task *kernel.Task) error {
		return openWriteTask(task, "/cg/out/cgroup.procs", "0")
	})
	peer.run(t, func(task *kernel.Task) error {
		rings, err := newBoundaryRings(task, peer.scratch)
		if err != nil {
			return err
		}
		mounts, err := readTaskPath(task, "/proc/2/mountinfo")
		if err != nil {
			return err
		}
		if !strings.Contains(mounts, " /.. /cg ") {
			return fmt.Errorf("read(2) mountinfo = %q, want the root /.. for /cg", mounts)
		}
		for _, r := range rings {
			a := newUserArena(task, peer.scratch)
			if err := errors.Join(
				r.expectSameRead(a, "/proc/1/cgroup", "0::/../out\n"),
				r.expectSameRead(a, "/proc/2/cgroup", "0::/\n"),
				r.expectSameRead(a, "/proc/2/mountinfo", mounts),
			); err != nil {
				return err
			}
		}
		return nil
	})
}

// TestIOUringSysClassNetNamespace verifies that /sys/class/net shows only the
// links of the network namespace of the submitter to a request off the task.
func TestIOUringSysClassNetNamespace(t *testing.T) {
	h := bootIOUringTestTask(t, "iouring-sys-class-net", withIOUringTestNetwork(t))
	h.k.VFS().MustRegisterFilesystemType("sysfs", sys.FilesystemType{}, &vfs.RegisterFilesystemTypeOptions{AllowUserMount: true})
	addLink := func(ns *inet.Namespace, name string) {
		t.Helper()
		st := ns.Stack().(*netstack.Stack)
		if err := st.Stack.CreateNICWithOptions(77, loopback.New(), stack.NICOptions{Name: name}); err != nil {
			t.Fatalf("CreateNIC(%s): %v", name, err)
		}
	}
	addLink(h.k.RootNetworkNamespace(), "outer0")
	h.run(t, func(task *kernel.Task) error {
		if err := mountTaskFS(task, "sysfs", "/sys", ""); err != nil {
			return err
		}
		return task.Unshare(linux.CLONE_NEWNET)
	})
	addLink(h.task.NetworkNamespace(), "inner0")
	h.run(t, func(task *kernel.Task) error {
		rings, err := newBoundaryRings(task, h.scratch)
		if err != nil {
			return err
		}
		_, err = openTmpfsFileFD(task, "/sys/class/net/outer0/ifindex", linux.O_RDONLY)
		if err := expectErr("open(2) of a link outside", err, linuxerr.ENOENT); err != nil {
			return err
		}
		for _, r := range rings {
			a := newUserArena(task, h.scratch)
			res, err := r.do(openatSQE(a.str("/sys/class/net/outer0/ifindex"), linux.O_RDONLY))
			if err != nil {
				return err
			}
			if want := netErrno(linuxerr.ENOENT); res != want {
				return fmt.Errorf("%s OPENAT of a link outside = %d, want %d", r.name, res, want)
			}
			if _, err := r.open(a, "/sys/class/net/inner0/ifindex", linux.O_RDONLY); err != nil {
				return err
			}
			if err := r.expectSameRead(a, "/sys/class/net/inner0/ifindex", "77\n"); err != nil {
				return err
			}
		}
		return nil
	})
}

// TestIOUringLandlockTaskAccess verifies that the Landlock domain in the
// credentials of a request restricts its access to /proc/[pid] of other
// processes, and that its own process stays reachable.
func TestIOUringLandlockTaskAccess(t *testing.T) {
	h := bootIOUringTestTask(t, "iouring-landlock-task")
	h.run(t, mountTestProc)
	peer := spawnPeerTaskWithCreds(t, h, auth.NewRootCredentials(h.k.RootUserNamespace()))
	rules := h.k.VFS().NewLandlockRuleset(linux.LANDLOCK_ACCESS_FS_MAKE_SOCK)
	defer rules.Release(h.k.SupervisorContext())
	domain, err := vfs.StackLandlockDomain(nil, rules)
	if err != nil {
		t.Fatalf("StackLandlockDomain: %v", err)
	}
	other := fmt.Sprintf("/proc/%d", h.task.ThreadGroup().ID())
	own := fmt.Sprintf("/proc/%d", peer.task.ThreadGroup().ID())
	peer.run(t, func(task *kernel.Task) error {
		openNS := func(dir string) error {
			root := task.FSContext().RootDirectory()
			defer root.DecRef(task)
			pop := &vfs.PathOperation{Root: root, Start: root, Path: fspath.Parse(dir + "/ns/uts"), FollowFinalSymlink: true}
			file, err := task.Kernel().VFS().OpenAt(task, task.Credentials(), pop, &vfs.OpenOptions{Flags: linux.O_RDONLY})
			if err != nil {
				return err
			}
			file.DecRef(task)
			return nil
		}
		ioFD, err := openTmpfsFileFD(task, other+"/io", linux.O_RDONLY)
		if err != nil {
			return err
		}
		task.SetLandlockDomain(domain)
		if err := errors.Join(
			expectErr("open(2) of another process", openNS(other), linuxerr.EACCES),
			expectErr("open(2) of the own process", openNS(own), nil),
		); err != nil {
			return err
		}
		rings, err := newBoundaryRings(task, peer.scratch)
		if err != nil {
			return err
		}
		want := netErrno(linuxerr.EACCES)
		for _, r := range rings {
			a := newUserArena(task, peer.scratch)
			res, err := r.do(openatSQE(a.str(other+"/ns/uts"), linux.O_RDONLY))
			if err != nil {
				return err
			}
			if res != want {
				return fmt.Errorf("%s OPENAT of another process = %d, want %d", r.name, res, want)
			}
			res, err = r.do(rawIOUringSQE{opcode: linux.IORING_OP_READ, fd: ioFD, addr: a.reserve(256), length: 256})
			if err != nil {
				return err
			}
			if res != want {
				return fmt.Errorf("%s READ of io of another process = %d, want %d", r.name, res, want)
			}
			if _, err := r.open(a, own+"/ns/uts", linux.O_RDONLY); err != nil {
				return err
			}
		}
		return nil
	})
}

// terminalFile is a terminal whose read and write apply job control, as the
// host terminal of fsimpl/host does with TOSTOP.
type terminalFile struct {
	vfsfd vfs.FileDescription
	vfs.FileDescriptionDefaultImpl
	vfs.DentryMetadataFileDescriptionImpl
	vfs.NoLockFD

	tty *kernel.TTY
}

func (*terminalFile) Release(context.Context) {}

// OpenTTY implements kernel.TTYOperations.OpenTTY.
func (*terminalFile) OpenTTY(context.Context, *vfs.Mount, *vfs.Dentry, vfs.OpenOptions) (*vfs.FileDescription, error) {
	return nil, linuxerr.ENXIO
}

// IncRef implements kernel.TTYOperations.IncRef.
func (*terminalFile) IncRef() {}

// DecRef implements kernel.TTYOperations.DecRef.
func (*terminalFile) DecRef(context.Context) {}

func (f *terminalFile) Read(ctx context.Context, dst usermem.IOSequence, _ vfs.ReadOptions) (int64, error) {
	if err := f.tty.CheckChange(ctx, linux.SIGTTIN); err != nil {
		return 0, err
	}
	n, err := dst.CopyOut(ctx, []byte("x"))
	return int64(n), err
}

func (f *terminalFile) Write(ctx context.Context, src usermem.IOSequence, _ vfs.WriteOptions) (int64, error) {
	if err := f.tty.CheckChange(ctx, linux.SIGTTOU); err != nil {
		return 0, err
	}
	return src.NumBytes(), nil
}

// makeBackground makes tty the controlling terminal of a new session of task,
// and moves the process group of task to the background behind a child.
func makeBackground(task *kernel.Task, tty *kernel.TTY) error {
	tg := task.ThreadGroup()
	if err := tg.SetControllingTTY(task, tty, false, true); err != nil {
		return fmt.Errorf("set the controlling terminal: %w", err)
	}
	tid, _, err := task.Clone(&linux.CloneArgs{ExitSignal: uint64(linux.SIGCHLD)})
	if err != nil {
		return fmt.Errorf("clone: %w", err)
	}
	child := task.PIDNamespace().TaskWithID(tid).ThreadGroup()
	if err := child.CreateProcessGroup(); err != nil {
		return fmt.Errorf("create a process group: %w", err)
	}
	return tg.SetForegroundProcessGroupID(task, tty, task.PIDNamespace().IDOfProcessGroup(child.ProcessGroup()))
}

// TestIOUringTerminalJobControl verifies that a background process cannot read
// its terminal off the task. A write passes, because Linux blocks SIGTTOU on
// the threads of io_uring.
func TestIOUringTerminalJobControl(t *testing.T) {
	h := bootIOUringTestTask(t, "iouring-terminal")
	term := &terminalFile{}
	term.tty = kernel.NewTTY(0, term)
	h.run(t, func(task *kernel.Task) error {
		fd, err := installAnonFD(task, &term.vfsfd, term)
		if err != nil {
			return err
		}
		ring, err := newTaskSQPollRing(task, h.scratch, 16, 1)
		if err != nil {
			return err
		}
		r := boundaryRing{taskRingHelper: ring, name: "SQPOLL", sqpoll: true}
		a := newUserArena(task, h.scratch)
		read := rawIOUringSQE{opcode: linux.IORING_OP_READ, fd: fd, addr: a.reserve(8), length: 1, off: ^uint64(0)}
		write := rawIOUringSQE{opcode: linux.IORING_OP_WRITE, fd: fd, addr: a.str("x"), length: 1, off: ^uint64(0)}
		expect := func(step string, sqe rawIOUringSQE, want int32) error {
			res, err := r.issue(sqe)
			if err == nil && res != want {
				err = fmt.Errorf("%s = %d, want %d", step, res, want)
			}
			return err
		}
		if err := errors.Join(
			expect("foreground READ", read, 1),
			makeBackground(task, term.tty),
		); err != nil {
			return err
		}
		if err := errors.Join(
			a.err,
			expect("background READ", read, netErrno(linuxerr.EIO)),
			expect("background WRITE", write, 1),
		); err != nil {
			return err
		}
		// The control blocks the signals, as Linux does on a worker.
		task.SetSignalMask(linux.MakeSignalSet(linux.SIGTTIN, linux.SIGTTOU))
		_, readErr := term.Read(task, usermem.BytesIOSequence(make([]byte, 1)), vfs.ReadOptions{})
		_, writeErr := term.Write(task, usermem.BytesIOSequence([]byte("x")), vfs.WriteOptions{})
		return errors.Join(
			expectErr("background read(2)", readErr, linuxerr.EIO),
			expectErr("background write(2)", writeErr, nil),
		)
	})
}

// anonymousContext is a context that hides the task and the cgroup namespace of
// its base.
type anonymousContext struct{ context.Context }

// Value implements context.Context.Value.
func (c anonymousContext) Value(key any) any {
	if key == kernel.CtxTask || key == kernel.CtxCgroupNamespace {
		return nil
	}
	return c.Context.Value(key)
}

// TestCgroupOpenWithoutNamespace verifies that delegation refuses a write
// through a file whose opener had no cgroup namespace.
func TestCgroupOpenWithoutNamespace(t *testing.T) {
	_, peer := newCgroupBoundary(t, "cgroup-open-anonymous")
	peer.run(t, func(task *kernel.Task) error {
		open := func(path string) (int32, error) {
			root := task.FSContext().RootDirectory()
			defer root.DecRef(task)
			pop := &vfs.PathOperation{Root: root, Start: root, Path: fspath.Parse(path)}
			file, err := task.Kernel().VFS().OpenAt(anonymousContext{task}, task.Credentials(), pop, &vfs.OpenOptions{Flags: linux.O_WRONLY})
			if err != nil {
				return -1, err
			}
			defer file.DecRef(task)
			return task.NewFDFrom(0, file, kernel.FDFlags{})
		}
		limit, err := open("/cg/box/pids.max")
		if err != nil {
			return err
		}
		procs, err := open("/cg/box/in/cgroup.procs")
		if err != nil {
			return err
		}
		return errors.Join(
			expectErr("write pids.max", writeTaskFD(task, limit, "max"), linuxerr.EPERM),
			expectErr("write cgroup.procs", writeTaskFD(task, procs, "0"), linuxerr.ENOENT),
			expectCgroup(task, "write cgroup.procs", "/box"),
		)
	})
}
