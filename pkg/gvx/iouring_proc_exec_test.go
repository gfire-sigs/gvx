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

package gvx

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/fspath"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/sentry/arch"
	"z.gfire.dev/gvx/pkg/sentry/fsimpl/proc"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/sentry/kernel/auth"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
)

// execPhase says when a worker resumes a path walk relative to an execve of
// the submitter.
type execPhase string

const (
	// phaseNoExec resumes the walk without an execve.
	phaseNoExec execPhase = "no-exec"
	// phaseMidExec resumes the walk in PrepareExecve. The old credentials and
	// the old MemoryManager are still in place.
	phaseMidExec execPhase = "mid-exec"
	// phaseAfterExec resumes the walk once the new image runs.
	phaseAfterExec execPhase = "after-exec"
)

// procExecEnv is a runner that submits an OPENAT of /slow/link, and a peer that
// shares its ring. Both have user ID 1000.
type procExecEnv struct {
	h, runner, peer *ckptTaskHarness
	started         <-chan struct{}
	release         func()

	params    linux.IOUringParams
	peerRings hostarch.Addr
}

// procExecPath returns a path operation for p in the root of task.
func procExecPath(task *kernel.Task, p string) (*vfs.PathOperation, func()) {
	root := task.FSContext().RootDirectory()
	pop := &vfs.PathOperation{Root: root, Start: root, Path: fspath.Parse(p)}
	return pop, func() { root.DecRef(task) }
}

// newProcExecEnv mounts proc, links /slow/link to target, and sets the mode of
// the root-owned /init. TGID in target stands for the runner.
func newProcExecEnv(t *testing.T, target string, initMode uint16) *procExecEnv {
	t.Helper()
	h := bootCkptIOUringKernel(t, "iouring-proc-exec")
	h.k.AllowSUID = true
	env := &procExecEnv{h: h}
	env.started, env.release = mountBlockingOpenFS(t, h)
	user := auth.NewUserCredentials(1000, 1000, nil, &auth.TaskCapabilities{}, h.k.RootUserNamespace())
	env.runner = spawnCkptPeerTaskWithCreds(t, h, user)
	env.peer = spawnCkptPeerTaskWithCreds(t, h, user)
	target = strings.ReplaceAll(target, "TGID", fmt.Sprint(env.runner.task.ThreadGroup().ID()))
	h.run(t, func(task *kernel.Task) error {
		v, creds := task.Kernel().VFS(), task.Credentials()
		v.MustRegisterFilesystemType("proc", proc.FilesystemType{}, &vfs.RegisterFilesystemTypeOptions{AllowUserMount: true})
		dir, putDir := procExecPath(task, "/proc")
		defer putDir()
		if err := v.MkdirAt(task, creds, dir, &vfs.MkdirOptions{Mode: 0o755}); err != nil {
			return fmt.Errorf("mkdir /proc: %w", err)
		}
		if _, err := v.MountAt(task, creds, "proc", dir, "proc", &vfs.MountOptions{}); err != nil {
			return fmt.Errorf("mount /proc: %w", err)
		}
		link, putLink := procExecPath(task, "/slow/link")
		defer putLink()
		if err := v.SymlinkAt(task, creds, link, target); err != nil {
			return fmt.Errorf("symlink /slow/link: %w", err)
		}
		image, putImage := procExecPath(task, "/init")
		defer putImage()
		return v.SetStatAt(task, creds, image, &vfs.SetStatOptions{
			Stat: linux.Statx{Mask: linux.STATX_MODE, Mode: initMode},
		})
	})
	return env
}

// submitOpen opens /init as descriptor 9 of the runner and submits an OPENAT of
// /slow/link into slot 0 of the file table of a ring with setup flags. It
// returns once the worker holds the walk.
func (env *procExecEnv) submitOpen(t *testing.T, flags uint32) {
	t.Helper()
	var ringFile *vfs.FileDescription
	env.runner.run(t, func(task *kernel.Task) error {
		scratch := env.runner.scratch
		ringFD, params, rings, sqes, err := ckptSetupRing(task, scratch, 8, linux.IORING_SETUP_NO_SQARRAY|flags)
		if err != nil {
			return err
		}
		env.params, ringFile = params, task.GetFile(ringFD)
		reg := linux.IOUringRsrcRegister{Nr: 4, Flags: linux.IORING_RSRC_REGISTER_SPARSE}
		regBuf := make([]byte, reg.SizeBytes())
		reg.MarshalBytes(regBuf)
		if _, err := task.CopyOutBytes(scratch+256, regBuf); err != nil {
			return err
		}
		if _, err := ckptInvokeSyscall(task, 427, arch.SyscallArguments{
			{Value: uintptr(ringFD)},
			{Value: linux.IORING_REGISTER_FILES2},
			{Value: uintptr(scratch + 256)},
			{Value: uintptr(len(regBuf))},
		}); err != nil {
			return fmt.Errorf("IORING_REGISTER_FILES2: %w", err)
		}
		if err := openInitAs(task, 9); err != nil {
			return err
		}
		if _, err := task.CopyOutBytes(scratch+512, []byte("/slow/link\x00")); err != nil {
			return err
		}
		if err := ckptPutSQEOpt(task, sqes, 0, linux.IOUringSqe{
			Opcode:          linux.IORING_OP_OPENAT,
			Fd:              linux.AT_FDCWD,
			AddrOrSpliceOff: uint64(scratch + 512),
			UserData:        7,
		}, linux.O_RDONLY, 1 /* slot 0 */); err != nil {
			return err
		}
		if err := ckptPutU32(task, rings+hostarch.Addr(params.SqOff.Tail), 1); err != nil {
			return err
		}
		if _, err := ckptInvokeSyscall(task, 426, arch.SyscallArguments{
			{Value: uintptr(ringFD)}, {Value: 1}, {Value: 0}, {Value: linux.IORING_ENTER_SQ_WAKEUP},
		}); err != nil {
			return fmt.Errorf("io_uring_enter: %w", err)
		}
		return nil
	})
	env.peer.run(t, func(task *kernel.Task) error {
		defer ringFile.DecRef(task)
		var err error
		env.peerRings, err = mapRingFile(task, ringFile)
		return err
	})
	awaitOpenStarted(t, env.started)
}

// openInitAs opens /init read-only as descriptor fd of task.
func openInitAs(task *kernel.Task, fd int32) error {
	pop, put := procExecPath(task, "/init")
	defer put()
	f, err := task.Kernel().VFS().OpenAt(task, task.Credentials(), pop, &vfs.OpenOptions{Flags: linux.O_RDONLY})
	if err != nil {
		return fmt.Errorf("open /init: %w", err)
	}
	defer f.DecRef(task)
	got, err := task.NewFDFrom(fd, f, kernel.FDFlags{})
	if err == nil && got != fd {
		return fmt.Errorf("descriptor of /init = %d, want %d", got, fd)
	}
	return err
}

// finishOpen resumes the walk in phase and returns the CQE that the peer sees.
func (env *procExecEnv) finishOpen(t *testing.T, phase execPhase) linux.IOUringCqe {
	t.Helper()
	var cqe linux.IOUringCqe
	reap := func(task *kernel.Task) error {
		var err error
		cqe, err = waitRingCQE(task, env.params, env.peerRings)
		return err
	}
	switch phase {
	case phaseMidExec:
		// The exec continues only after the peer has the CQE.
		reaped := make(chan error, 1)
		hook := func() {
			env.release()
			select {
			case err := <-env.peer.sqpollTestRunAsync(reap):
				reaped <- err
			case <-time.After(10 * time.Second):
				reaped <- fmt.Errorf("the peer did not run during execve")
			}
		}
		env.runner.pctx.onPrepareExecve.Store(&hook)
		execInit(t, env.runner)
		env.runner.pctx.onPrepareExecve.Store(nil)
		if err := <-reaped; err != nil {
			t.Fatalf("reap during execve: %v", err)
		}
		return cqe
	case phaseAfterExec:
		execInit(t, env.runner)
	}
	env.release()
	env.peer.run(t, reap)
	return cqe
}

// peerOpen opens path with open(2) as the peer.
func (env *procExecEnv) peerOpen(t *testing.T, path string) error {
	t.Helper()
	var openErr error
	env.peer.run(t, func(task *kernel.Task) error {
		pop, put := procExecPath(task, path)
		defer put()
		pop.FollowFinalSymlink = true
		f, err := task.Kernel().VFS().OpenAt(task, task.Credentials(), pop, &vfs.OpenOptions{Flags: linux.O_RDONLY})
		if err == nil {
			f.DecRef(task)
		}
		openErr = err
		return nil
	})
	return openErr
}

// TestIOUringProcOpenAcrossExec holds the path walk of an OPENAT while the
// submitter calls execve on a set-user-ID root image. The walk then must not
// reach the new image through /proc, and the request must not install a file
// into the table of the ring, which another process shares.
func TestIOUringProcOpenAcrossExec(t *testing.T) {
	sites := []struct {
		name  string
		flags uint32
	}{{"worker", 0}, {"SQPOLL", linux.IORING_SETUP_SQPOLL}}
	for _, tc := range []struct {
		target string
		want   error
	}{
		// The identity names no thread group for /proc/self.
		{"/proc/self/maps", linuxerr.ENOENT},
		{"/proc/thread-self/maps", linuxerr.ENOENT},
		// The ptrace access check refuses the group.
		{"/proc/TGID/maps", linuxerr.EACCES},
		{"/proc/TGID/exe", linuxerr.EACCES},
		{"/proc/TGID/cwd", linuxerr.EACCES},
		{"/proc/TGID/fd/9", linuxerr.EACCES},
		// The walk succeeds, and the install refuses the request.
		{"/slow/target", linuxerr.ECANCELED},
	} {
		for _, site := range sites {
			for _, phase := range []execPhase{phaseNoExec, phaseMidExec, phaseAfterExec} {
				t.Run(strings.Join([]string{strings.ReplaceAll(tc.target[1:], "/", "_"), site.name, string(phase)}, "/"), func(t *testing.T) {
					env := newProcExecEnv(t, tc.target, 0o4755)
					env.submitOpen(t, site.flags)
					cqe := env.finishOpen(t, phase)
					want := int32(0)
					if phase != phaseNoExec {
						want = -int32(kernel.ExtractErrno(tc.want, -1))
					}
					if cqe.UserData != 7 || cqe.Res != want {
						t.Fatalf("CQE = %+v, want result %d", cqe, want)
					}
				})
			}
		}
	}
}

// TestIOUringProcOpenAcrossPlainExec is TestIOUringProcOpenAcrossExec for an
// execve that keeps the credentials. It also ends the identity.
func TestIOUringProcOpenAcrossPlainExec(t *testing.T) {
	env := newProcExecEnv(t, "/proc/self/maps", 0o755)
	env.submitOpen(t, 0)
	cqe := env.finishOpen(t, phaseAfterExec)
	if want := -int32(kernel.ExtractErrno(linuxerr.ENOENT, -1)); cqe.Res != want {
		t.Fatalf("CQE = %+v, want result %d", cqe, want)
	}
}

// execAfterAccess is a context whose first ptrace access check passes and is
// followed by exec.
type execAfterAccess struct {
	context.Context
	exec func()
}

// Value implements context.Context.Value.
func (c *execAfterAccess) Value(key any) any {
	if key != kernel.CtxCanTrace {
		return c.Context.Value(key)
	}
	return func(*kernel.Task, bool) bool {
		c.exec()
		return true
	}
}

// TestProcExeNeverShowsImageAfterAccessCheck runs an execve right after the
// access check of /proc/[pid]/exe. The link then must not lead to the new image.
func TestProcExeNeverShowsImageAfterAccessCheck(t *testing.T) {
	env := newProcExecEnv(t, "/init", 0o4755)
	var pop *vfs.PathOperation
	env.h.run(t, func(task *kernel.Task) error {
		pop, _ = procExecPath(task, fmt.Sprintf("/proc/%d/exe", env.runner.task.ThreadGroup().ID()))
		pop.FollowFinalSymlink = true
		return nil
	})
	sctx := env.h.k.SupervisorContext()
	defer pop.Root.DecRef(sctx)
	execs := 0
	ctx := &execAfterAccess{Context: sctx, exec: func() {
		execs++
		execInit(t, env.runner)
	}}
	vd, err := env.h.k.VFS().GetDentryAt(ctx, auth.CredentialsFromContext(sctx), pop, &vfs.GetDentryOptions{})
	if err == nil {
		vd.DecRef(sctx)
	}
	if execs != 1 {
		t.Fatalf("access checks = %d, want 1", execs)
	}
	// The old MemoryManager has no executable once the process left it.
	if !linuxerr.Equals(linuxerr.ESRCH, err) {
		t.Errorf("walk through exe: err = %v, want ESRCH", err)
	}
}

// TestProcOpenOfSetUIDImageRefused is the control for
// TestIOUringProcOpenAcrossExec: open(2)
// by the same user fails for the new image, and works before the execve.
func TestProcOpenOfSetUIDImageRefused(t *testing.T) {
	env := newProcExecEnv(t, "/init", 0o4755)
	env.runner.run(t, func(task *kernel.Task) error { return openInitAs(task, 9) })
	dir := fmt.Sprintf("/proc/%d/", env.runner.task.ThreadGroup().ID())
	files := []string{"maps", "exe", "cwd", "fd/9"}
	for _, f := range files {
		if err := env.peerOpen(t, dir+f); err != nil {
			t.Errorf("open(%s) before execve: %v", f, err)
		}
	}
	execInit(t, env.runner)
	if euid := env.runner.task.Credentials().EffectiveKUID; euid != auth.RootKUID {
		t.Fatalf("effective user ID after execve = %d, want 0", euid)
	}
	for _, f := range files {
		if err := env.peerOpen(t, dir+f); !linuxerr.Equals(linuxerr.EACCES, err) {
			t.Errorf("open(%s) of the set-user-ID image: err = %v, want EACCES", f, err)
		}
	}
}
