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
	"fmt"
	"maps"
	"testing"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/fspath"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
)

// errRes returns the CQE result of a request that fails with err.
func errRes(err error) int32 {
	return -int32(kernel.ExtractErrno(err, -1))
}

// ringStep is one request and the CQE result that it must produce.
type ringStep struct {
	name string
	sqe  rawIOUringSQE
	want int32
}

// expect submits sqe, waits for its CQE, and reports a result other than want.
func (r *taskRingHelper) expect(step string, sqe rawIOUringSQE, want int32) error {
	cqe, err := r.submitAndWait(sqe)
	if err != nil {
		return fmt.Errorf("%s: %w", step, err)
	}
	if cqe.UserData != sqe.userData || cqe.Res != want {
		return fmt.Errorf("%s: CQE = %+v, want user_data %d and res %d", step, cqe, sqe.userData, want)
	}
	return nil
}

// expectFD submits sqe, waits for its CQE, and returns the descriptor in it.
func (r *taskRingHelper) expectFD(step string, sqe rawIOUringSQE) (int32, error) {
	cqe, err := r.submitAndWait(sqe)
	if err != nil {
		return -1, fmt.Errorf("%s: %w", step, err)
	}
	if cqe.UserData != sqe.userData || cqe.Res < 0 {
		return -1, fmt.Errorf("%s: CQE = %+v, want user_data %d and a descriptor", step, cqe, sqe.userData)
	}
	return cqe.Res, nil
}

// expectSteps runs steps in order and numbers their user data from 1.
func (r *taskRingHelper) expectSteps(steps []ringStep) error {
	for i, s := range steps {
		s.sqe.userData = uint64(i) + 1
		if err := r.expect(s.name, s.sqe, s.want); err != nil {
			return err
		}
	}
	return nil
}

// registerStep is one io_uring_register call and the error that it must return,
// or nil for success.
type registerStep struct {
	name   string
	op     uint32
	arg    hostarch.Addr
	nrArgs uint32
	want   error
}

// expectRegisters runs steps in order.
func (r *taskRingHelper) expectRegisters(steps []registerStep) error {
	for _, s := range steps {
		err := registerIOUringOp(r.task, r.ringFD, s.op, s.arg, s.nrArgs)
		if got, want := kernel.ExtractErrno(err, -1), kernel.ExtractErrno(s.want, -1); got != want {
			return fmt.Errorf("%s: errno = %d, want %d", s.name, got, want)
		}
	}
	return nil
}

// expectStatx runs the STATX request sqe and returns the buffer at sqe.off.
func (r *taskRingHelper) expectStatx(step string, sqe rawIOUringSQE) (linux.Statx, error) {
	if err := r.expect(step, sqe, 0); err != nil {
		return linux.Statx{}, err
	}
	return getUserStatx(r.task, hostarch.Addr(sqe.off))
}

// expectBatch submits sqes with one enter call that waits for every CQE, and
// reports results by user data other than want.
func (r *taskRingHelper) expectBatch(step string, sqes []rawIOUringSQE, want map[uint64]int32) error {
	cqes, err := submitBatchAndWait(r, sqes, len(want))
	if err != nil {
		return fmt.Errorf("%s: %w", step, err)
	}
	got := make(map[uint64]int32, len(cqes))
	for _, cqe := range cqes {
		got[cqe.UserData] = cqe.Res
	}
	if !maps.Equal(got, want) {
		return fmt.Errorf("%s: CQEs = %+v, want results %v", step, cqes, want)
	}
	return nil
}

// sqpollBatch queues sqes on a fresh SQPOLL ring, wakes the poller, and returns
// every result by user data.
func (r *taskRingHelper) sqpollBatch(sqes []rawIOUringSQE) (map[uint64]int32, error) {
	for i, sqe := range sqes {
		if err := putUserSQERaw(r.task, r.sqesAddr, uint32(i), sqe); err != nil {
			return nil, err
		}
	}
	n := uint32(len(sqes))
	if err := putUserU32(r.task, r.ringsAddr+hostarch.Addr(r.params.SqOff.Tail), n); err != nil {
		return nil, err
	}
	if _, err := ioUringEnterBounded(r.task, r.ringFD, 0, n, linux.IORING_ENTER_SQ_WAKEUP); err != nil {
		return nil, fmt.Errorf("SQPOLL enter: %w", err)
	}
	return cqeResultsByUserData(r.task, r.ringsAddr, r.params, n)
}

// newTaskSQPollRing creates an SQPOLL ring whose poller idles after idleMS.
func newTaskSQPollRing(task *kernel.Task, scratch hostarch.Addr, entries, idleMS uint32) (*taskRingHelper, error) {
	ringFD, params, ringsAddr, sqesAddr, err := setupSQPollRingForTask(task, scratch, entries, linux.IOUringParams{
		Flags:        linux.IORING_SETUP_SQPOLL | linux.IORING_SETUP_NO_SQARRAY,
		SqThreadIdle: idleMS,
	})
	if err != nil {
		return nil, err
	}
	return &taskRingHelper{task: task, ringFD: ringFD, params: params, ringsAddr: ringsAddr, sqesAddr: sqesAddr}, nil
}

// attachTaskRing installs ringFile in the descriptor table of task and maps the
// ring there.
func attachTaskRing(task *kernel.Task, ringFile *vfs.FileDescription, params linux.IOUringParams) (*taskRingHelper, error) {
	ringFD, err := task.NewFDFrom(0, ringFile, kernel.FDFlags{})
	if err != nil {
		return nil, err
	}
	ringsAddr, sqesAddr, err := mapExistingRingForTask(task, ringFD, &params)
	if err != nil {
		return nil, err
	}
	return &taskRingHelper{task: task, ringFD: ringFD, params: params, ringsAddr: ringsAddr, sqesAddr: sqesAddr}, nil
}

// shareRing returns a reference on the file of r that lives until t ends, so
// that another task can attach the ring.
func shareRing(t *testing.T, h *ioUringTaskHarness, r *taskRingHelper) *vfs.FileDescription {
	t.Helper()
	var file *vfs.FileDescription
	h.run(t, func(task *kernel.Task) error {
		file = task.GetFile(r.ringFD)
		if file == nil {
			return fmt.Errorf("GetFile(ring fd %d) returned nil", r.ringFD)
		}
		return nil
	})
	return file
}

// registerPersonality registers the credentials of the task of h with the ring
// behind ringFile.
func registerPersonality(t *testing.T, h *ioUringTaskHarness, ringFile *vfs.FileDescription) uint16 {
	t.Helper()
	var id int
	h.run(t, func(task *kernel.Task) error {
		fd, err := task.NewFDFrom(0, ringFile, kernel.FDFlags{})
		if err != nil {
			return err
		}
		id, err = registerIOUringOpN(task, fd, linux.IORING_REGISTER_PERSONALITY, 0, 0)
		return err
	})
	return uint16(id)
}

// userArena places test data in the scratch page of a task. It keeps the first
// error, so a caller checks err once after it places all of its data.
type userArena struct {
	task *kernel.Task
	next hostarch.Addr
	end  hostarch.Addr
	err  error
}

// newUserArena returns an arena that starts after the ring parameters.
func newUserArena(task *kernel.Task, scratch hostarch.Addr) *userArena {
	return &userArena{task: task, next: scratch + 512, end: scratch + hostarch.Addr(hostarch.PageSize)}
}

// reserve returns the address of n unused bytes.
func (a *userArena) reserve(n int) uint64 {
	addr := a.next
	a.next += hostarch.Addr((n + 63) &^ 63)
	if a.next > a.end && a.err == nil {
		a.err = fmt.Errorf("test arena has no room for %d bytes", n)
	}
	return uint64(addr)
}

// put copies data to unused memory and returns its address.
func (a *userArena) put(data []byte) uint64 {
	addr := a.reserve(len(data))
	a.overwrite(addr, data)
	return addr
}

// overwrite replaces the bytes at addr.
func (a *userArena) overwrite(addr uint64, data []byte) {
	if a.err == nil {
		_, a.err = a.task.CopyOutBytes(hostarch.Addr(addr), data)
	}
}

// str places the C string s.
func (a *userArena) str(s string) uint64 {
	return a.put(append([]byte(s), 0))
}

// openHow places an open_how.
func (a *userArena) openHow(how linux.OpenHow) uint64 {
	return a.put(marshalOpenHow(how))
}

func marshalOpenHow(how linux.OpenHow) []byte {
	buf := make([]byte, linux.OPEN_HOW_SIZE_LATEST)
	how.MarshalBytes(buf)
	return buf
}

// expectUserBytes reports guest memory at addr other than want.
func expectUserBytes(task *kernel.Task, step string, addr uint64, want string) error {
	got := make([]byte, len(want))
	if _, err := task.CopyInBytes(hostarch.Addr(addr), got); err != nil {
		return fmt.Errorf("%s: %w", step, err)
	}
	if string(got) != want {
		return fmt.Errorf("%s: data = %q, want %q", step, got, want)
	}
	return nil
}

// expectCloseOnExec reports a descriptor whose FD_CLOEXEC state is not want.
func expectCloseOnExec(task *kernel.Task, fd int32, want bool) error {
	f, flags := task.FDTable().Get(fd)
	if f == nil {
		return fmt.Errorf("descriptor %d is not in the FDTable", fd)
	}
	defer f.DecRef(task)
	if flags.CloseOnExec != want {
		return fmt.Errorf("descriptor %d CloseOnExec = %v, want %v", fd, flags.CloseOnExec, want)
	}
	return nil
}

// expectFileMode reports a file whose permission bits are not want.
func expectFileMode(task *kernel.Task, fd int32, want uint16) error {
	f := task.GetFile(fd)
	if f == nil {
		return fmt.Errorf("descriptor %d is not in the FDTable", fd)
	}
	defer f.DecRef(task)
	st, err := f.Stat(task, vfs.StatOptions{Mask: linux.STATX_MODE})
	if err != nil {
		return fmt.Errorf("stat descriptor %d: %w", fd, err)
	}
	if got := st.Mode & 0o777; got != want {
		return fmt.Errorf("descriptor %d mode = %#o, want %#o", fd, got, want)
	}
	return nil
}

// makeTaskDir creates the directory path.
func makeTaskDir(task *kernel.Task, path string, mode linux.FileMode) error {
	root := task.FSContext().RootDirectory()
	defer root.DecRef(task)
	pop := &vfs.PathOperation{Root: root, Start: root, Path: fspath.Parse(path)}
	if err := task.Kernel().VFS().MkdirAt(task, task.Credentials(), pop, &vfs.MkdirOptions{Mode: mode}); err != nil {
		return fmt.Errorf("mkdir %s: %w", path, err)
	}
	return nil
}

// taskChdir sets the working directory of task and, with chroot, its root.
func taskChdir(task *kernel.Task, path string, chroot bool) error {
	root := task.FSContext().RootDirectory()
	defer root.DecRef(task)
	pop := &vfs.PathOperation{Root: root, Start: root, Path: fspath.Parse(path)}
	vd, err := task.Kernel().VFS().GetDentryAt(task, task.Credentials(), pop, &vfs.GetDentryOptions{CheckSearchable: true})
	if err != nil {
		return fmt.Errorf("look up %s: %w", path, err)
	}
	defer vd.DecRef(task)
	if chroot {
		task.FSContext().SetRootDirectory(task, vd)
	}
	task.FSContext().SetWorkingDirectory(task, vd)
	return nil
}
