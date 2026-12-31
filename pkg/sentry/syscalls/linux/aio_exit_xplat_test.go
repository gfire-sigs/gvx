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
	"sync"
	"testing"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/fspath"
	"z.gfire.dev/gvx/pkg/sentry/fsimpl/cgroup2fs"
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

func withoutIOUring(opts *ioUringBootOptions) {
	opts.disableIOUring = true
}

func openPathVFS(task *kernel.Task, path string) (*vfs.FileDescription, error) {
	root := task.FSContext().RootDirectory()
	defer root.DecRef(task)
	pop := &vfs.PathOperation{
		Root:               root,
		Start:              root,
		Path:               fspath.Parse(path),
		FollowFinalSymlink: true,
	}
	return task.Kernel().VFS().OpenAt(task, task.Credentials(), pop, &vfs.OpenOptions{Flags: linux.O_RDONLY})
}

func preadFile(ctx context.Context, fd *vfs.FileDescription) (string, error) {
	buf := make([]byte, 256)
	n, err := fd.PRead(ctx, usermem.BytesIOSequence(buf), 0, vfs.ReadOptions{})
	if err != nil {
		return "", err
	}
	return string(buf[:n]), nil
}

// TestAIOContextPinsNamespacesAcrossTaskExit verifies that QueueAIO pins the
// submitting task's namespaces, root/cwd dentries, and credentials so an
// asynchronous I/O callback still completes with the submit-time identity after
// the submitting task exits, and drops all references when the callback ends.
func TestAIOContextPinsNamespacesAcrossTaskExit(t *testing.T) {
	h := bootIOUringTestTask(t, "aio-exit-pins", withIOUringTestNetwork(t), withoutIOUring)
	h.k.VFS().MustRegisterFilesystemType("sysfs", sys.FilesystemType{}, &vfs.RegisterFilesystemTypeOptions{AllowUserMount: true})
	h.k.VFS().MustRegisterFilesystemType("cgroup2", cgroup2fs.FilesystemType{}, &vfs.RegisterFilesystemTypeOptions{AllowUserMount: true})
	h.run(t, func(task *kernel.Task) error {
		if err := mountTestProc(task); err != nil {
			return err
		}
		if err := mountTaskFS(task, "sysfs", "/sys", ""); err != nil {
			return err
		}
		if err := mountTaskFS(task, "cgroup2", "/cg", ""); err != nil {
			return err
		}
		return makeTaskDir(task, "/cg/box", 0o755)
	})

	peer := spawnPeerTaskWithCreds(t, h, auth.NewRootCredentials(h.k.RootUserNamespace()))
	h.run(t, func(task *kernel.Task) error {
		pid := h.k.RootPIDNamespace().IDOfThreadGroup(peer.task.ThreadGroup())
		return openWriteTask(task, "/cg/box/cgroup.procs", fmt.Sprint(pid))
	})

	rules := h.k.VFS().NewLandlockRuleset(linux.LANDLOCK_ACCESS_FS_MAKE_SOCK)
	defer rules.Release(h.k.SupervisorContext())
	landlockDom, err := vfs.StackLandlockDomain(nil, rules)
	if err != nil {
		t.Fatalf("StackLandlockDomain: %v", err)
	}

	type fileCheck struct {
		path string
		want string
		fd   *vfs.FileDescription
	}
	checks := []fileCheck{
		{path: "/sys/class/net/peer0/ifindex", want: "88\n"},
		{path: "/proc/sys/kernel/hostname", want: "aio-host\n"},
		{path: "/proc/sys/kernel/domainname", want: "aio-dom\n"},
		{path: "/proc/sys/kernel/shm_rmid_forced", want: "0\n"},
		{path: "/proc/1/cgroup", want: "0::/..\n"},
	}

	var (
		peerNetNS *inet.Namespace
		peerUTSNS *kernel.UTSNamespace
		peerIPCNS *kernel.IPCNamespace
		peerMntNS *vfs.MountNamespace
		peerCgNS  *kernel.CgroupNamespace
	)
	started := make(chan struct{})
	proceed := make(chan struct{})
	done := make(chan error, 1)

	peer.run(t, func(task *kernel.Task) error {
		if err := task.Unshare(linux.CLONE_NEWNET | linux.CLONE_NEWUTS | linux.CLONE_NEWIPC | linux.CLONE_NEWNS | linux.CLONE_NEWCGROUP); err != nil {
			return fmt.Errorf("Unshare: %w", err)
		}
		task.SetLandlockDomain(landlockDom)
		peerNetNS = task.GetNetworkNamespace()
		peerUTSNS = task.GetUTSNamespace()
		peerIPCNS = task.GetIPCNamespace()
		peerMntNS = task.GetMountNamespace()
		peerCgNS = task.GetCgroupNamespace()

		peerUTSNS.SetHostName(task, "aio-host")
		peerUTSNS.SetDomainName(task, "aio-dom")
		st := peerNetNS.Stack().(*netstack.Stack)
		if err := st.Stack.CreateNICWithOptions(88, loopback.New(), stack.NICOptions{Name: "peer0"}); err != nil {
			return fmt.Errorf("CreateNIC(peer0): %v", err)
		}

		for i := range checks {
			fd, err := openPathVFS(task, checks[i].path)
			if err != nil {
				return fmt.Errorf("open %s: %w", checks[i].path, err)
			}
			checks[i].fd = fd
		}

		task.QueueAIO(func(ctx context.Context) {
			close(started)
			<-proceed

			var errs []error
			for _, tc := range checks {
				got, err := preadFile(ctx, tc.fd)
				if err != nil {
					errs = append(errs, fmt.Errorf("PRead %s: %w", tc.path, err))
				} else if got != tc.want {
					errs = append(errs, fmt.Errorf("PRead %s = %q, want %q", tc.path, got, tc.want))
				}
			}
			if mntns := vfs.MountNamespaceFromContext(ctx); mntns == nil {
				errs = append(errs, errors.New("MountNamespaceFromContext = nil, want non-nil"))
			} else {
				mntns.DecRef(ctx)
			}
			if root := vfs.RootFromContext(ctx); !root.Ok() {
				errs = append(errs, errors.New("RootFromContext not Ok"))
			} else {
				root.DecRef(ctx)
			}
			if wd := vfs.WorkingDirectoryFromContext(ctx); !wd.Ok() {
				errs = append(errs, errors.New("WorkingDirectoryFromContext not Ok"))
			} else {
				wd.DecRef(ctx)
			}
			if dom := vfs.LandlockDomainOf(auth.CredentialsFromContext(ctx)); dom != landlockDom {
				errs = append(errs, fmt.Errorf("LandlockDomainOf = %v, want %v", dom, landlockDom))
			}
			done <- errors.Join(errs...)
		})
		return nil
	})
	defer func() {
		sctx := h.k.SupervisorContext()
		for _, tc := range checks {
			if tc.fd != nil {
				tc.fd.DecRef(sctx)
			}
		}
		if peerNetNS != nil {
			peerNetNS.DecRef(sctx)
		}
		if peerUTSNS != nil {
			peerUTSNS.DecRef(sctx)
		}
		if peerIPCNS != nil {
			peerIPCNS.DecRef(sctx)
		}
		if peerMntNS != nil {
			peerMntNS.DecRef(sctx)
		}
		if peerCgNS != nil {
			peerCgNS.DecRef(sctx)
		}
	}()

	// Join before the deferred descriptor cleanup, even if a check fails
	// while the callback is waiting for the task to exit.
	finish := sync.OnceValue(func() error {
		close(proceed)
		return <-done
	})
	defer finish()
	<-started

	// Exit the submitting task completely before allowing the AIO callback to run.
	_ = peer.k.SendExternalSignalThreadGroup(peer.task.ThreadGroup(), &linux.SignalInfo{Signo: int32(linux.SIGKILL)})
	peer.pctx.Interrupt()
	peer.task.ThreadGroup().WaitExited()

	if ns := peer.task.GetNetworkNamespace(); ns != nil {
		ns.DecRef(h.k.SupervisorContext())
		t.Fatal("exited task still holds network namespace")
	}
	if ns := peer.task.GetUTSNamespace(); ns != nil {
		ns.DecRef(h.k.SupervisorContext())
		t.Fatal("exited task still holds UTS namespace")
	}
	if ns := peer.task.GetIPCNamespace(); ns != nil {
		ns.DecRef(h.k.SupervisorContext())
		t.Fatal("exited task still holds IPC namespace")
	}
	if ns := peer.task.GetMountNamespace(); ns != nil {
		ns.DecRef(h.k.SupervisorContext())
		t.Fatal("exited task still holds mount namespace")
	}
	if ns := peer.task.GetCgroupNamespace(); ns != nil {
		ns.DecRef(h.k.SupervisorContext())
		t.Fatal("exited task still holds cgroup namespace")
	}

	// Each private namespace has exactly two owners: the probe and the
	// callback. A probe alone would mask a missing submit-time reference.
	for name, refs := range map[string]int64{
		"network": peerNetNS.GetInode().ReadRefs(),
		"UTS":     peerUTSNS.GetInode().ReadRefs(),
		"IPC":     peerIPCNS.GetInode().ReadRefs(),
		"mount":   peerMntNS.Refs.(interface{ ReadRefs() int64 }).ReadRefs(),
		"cgroup":  peerCgNS.GetInode().ReadRefs(),
	} {
		if refs != 2 {
			t.Errorf("%s refs after task exit with pending AIO = %d, want 2", name, refs)
		}
	}
	if err := finish(); err != nil {
		t.Fatalf("AIO callback after task exit failed: %v", err)
	}

	// Wait for QueueAIO's deferred release() and wg.Done() via Kernel.Pause/Unpause.
	h.k.Pause()
	h.k.Unpause()

	// Only the test's own probe references should remain on peer's private namespaces.
	if got := peerNetNS.GetInode().ReadRefs(); got != 1 {
		t.Fatalf("peerNetNS refs after AIO completion = %d, want 1", got)
	}
	if got := peerUTSNS.GetInode().ReadRefs(); got != 1 {
		t.Fatalf("peerUTSNS refs after AIO completion = %d, want 1", got)
	}
	if got := peerIPCNS.GetInode().ReadRefs(); got != 1 {
		t.Fatalf("peerIPCNS refs after AIO completion = %d, want 1", got)
	}
	if got := peerMntNS.Refs.(interface{ ReadRefs() int64 }).ReadRefs(); got != 1 {
		t.Fatalf("peerMntNS refs after AIO completion = %d, want 1", got)
	}
	if got := peerCgNS.GetInode().ReadRefs(); got != 1 {
		t.Fatalf("peerCgNS refs after AIO completion = %d, want 1", got)
	}
}

// TestTaskAsyncContextAfterTaskExitReturnsNil verifies that calling
// Task.AsyncContext directly on an exited task returns nil/empty values instead
// of panicking, and that sysfs/procfs readers fail closed with ENOENT.
func TestTaskAsyncContextAfterTaskExitReturnsNil(t *testing.T) {
	h := bootIOUringTestTask(t, "async-ctx-after-exit", withIOUringTestNetwork(t), withoutIOUring)
	h.k.VFS().MustRegisterFilesystemType("sysfs", sys.FilesystemType{}, &vfs.RegisterFilesystemTypeOptions{AllowUserMount: true})
	h.run(t, func(task *kernel.Task) error {
		if err := mountTestProc(task); err != nil {
			return err
		}
		return mountTaskFS(task, "sysfs", "/sys", "")
	})

	peer := spawnPeerTaskWithCreds(t, h, auth.NewRootCredentials(h.k.RootUserNamespace()))
	_ = peer.k.SendExternalSignalThreadGroup(peer.task.ThreadGroup(), &linux.SignalInfo{Signo: int32(linux.SIGKILL)})
	peer.pctx.Interrupt()
	peer.task.ThreadGroup().WaitExited()

	ctx := peer.task.AsyncContext()
	if ns := kernel.UTSNamespaceFromContext(ctx); ns != nil {
		ns.DecRef(h.k.SupervisorContext())
		t.Fatalf("UTSNamespaceFromContext on exited task = %v, want nil", ns)
	}
	if ns := kernel.IPCNamespaceFromContext(ctx); ns != nil {
		ns.DecRef(h.k.SupervisorContext())
		t.Fatalf("IPCNamespaceFromContext on exited task = %v, want nil", ns)
	}
	if ns := vfs.MountNamespaceFromContext(ctx); ns != nil {
		ns.DecRef(h.k.SupervisorContext())
		t.Fatalf("MountNamespaceFromContext on exited task = %v, want nil", ns)
	}
	if st := inet.StackFromContext(ctx); st != nil {
		t.Fatalf("StackFromContext on exited task = %v, want nil", st)
	}
	if root := vfs.RootFromContext(ctx); root.Ok() {
		root.DecRef(h.k.SupervisorContext())
		t.Fatal("RootFromContext on exited task = Ok, want zero VirtualDentry")
	}
	if wd := vfs.WorkingDirectoryFromContext(ctx); wd.Ok() {
		wd.DecRef(h.k.SupervisorContext())
		t.Fatal("WorkingDirectoryFromContext on exited task = Ok, want zero VirtualDentry")
	}

	paths := []string{
		"/sys/class/net/lo/mtu",
		"/proc/sys/kernel/hostname",
		"/proc/sys/kernel/domainname",
		"/proc/sys/kernel/shm_rmid_forced",
	}
	var fds []*vfs.FileDescription
	h.run(t, func(task *kernel.Task) error {
		for _, p := range paths {
			fd, err := openPathVFS(task, p)
			if err != nil {
				return fmt.Errorf("open %s: %w", p, err)
			}
			fds = append(fds, fd)
		}
		return nil
	})
	defer func() {
		sctx := h.k.SupervisorContext()
		for _, fd := range fds {
			fd.DecRef(sctx)
		}
	}()

	for i, p := range paths {
		_, err := preadFile(ctx, fds[i])
		if !linuxerr.Equals(linuxerr.ENOENT, err) {
			t.Errorf("PRead %s with exited task AsyncContext = %v, want ENOENT", p, err)
		}
	}
}

// TestAIOContextRefcountsReturnToBaseline verifies that QueueAIO leaves
// FSContext.ReadRefs unchanged while a callback is in flight (required by
// setns(CLONE_NEWNS) and execve privilege checks) and returns all namespace
// refcounts to baseline after completion.
func TestAIOContextRefcountsReturnToBaseline(t *testing.T) {
	h := bootIOUringTestTask(t, "aio-refcounts", withIOUringTestNetwork(t), withoutIOUring)
	h.k.VFS().MustRegisterFilesystemType("sysfs", sys.FilesystemType{}, &vfs.RegisterFilesystemTypeOptions{AllowUserMount: true})
	h.run(t, func(task *kernel.Task) error {
		if err := mountTestProc(task); err != nil {
			return err
		}
		return mountTaskFS(task, "sysfs", "/sys", "")
	})

	type snapshot struct {
		net, uts, ipc, mnt, cg, fs int64
	}
	snap := func() snapshot {
		sctx := h.k.SupervisorContext()
		netns := h.task.GetNetworkNamespace()
		defer netns.DecRef(sctx)
		utsns := h.task.GetUTSNamespace()
		defer utsns.DecRef(sctx)
		ipcns := h.task.GetIPCNamespace()
		defer ipcns.DecRef(sctx)
		mntns := h.task.GetMountNamespace()
		defer mntns.DecRef(sctx)
		cgns := h.task.GetCgroupNamespace()
		defer cgns.DecRef(sctx)
		return snapshot{
			net: netns.GetInode().ReadRefs(),
			uts: utsns.GetInode().ReadRefs(),
			ipc: ipcns.GetInode().ReadRefs(),
			mnt: mntns.Refs.(interface{ ReadRefs() int64 }).ReadRefs(),
			cg:  cgns.GetInode().ReadRefs(),
			fs:  h.task.FSContext().ReadRefs(),
		}
	}

	base := snap()
	for round := range 3 {
		started := make(chan struct{})
		proceed := make(chan struct{})
		closeProceed := sync.OnceFunc(func() { close(proceed) })
		defer closeProceed()
		done := make(chan error, 1)
		h.run(t, func(task *kernel.Task) error {
			fd, err := openPathVFS(task, "/sys/class/net/lo/mtu")
			if err != nil {
				return err
			}
			task.QueueAIO(func(ctx context.Context) {
				defer fd.DecRef(ctx)
				close(started)
				<-proceed
				_, err := preadFile(ctx, fd)
				done <- err
			})
			return nil
		})
		<-started
		if got := h.task.FSContext().ReadRefs(); got != base.fs {
			closeProceed()
			t.Fatalf("round %d FSContext refs during in-flight AIO = %d, want %d", round, got, base.fs)
		}
		closeProceed()
		if err := <-done; err != nil {
			t.Fatalf("round %d PRead: %v", round, err)
		}
		h.k.Pause()
		h.k.Unpause()
		if got := snap(); got != base {
			t.Fatalf("round %d refcounts = %+v, want baseline %+v", round, got, base)
		}
	}
}
